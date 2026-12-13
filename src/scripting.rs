use crate::scanner::HostResult;
use anyhow::{Context, Result};
use rhai::{Array, Dynamic, Engine, Map, Scope};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
// NB: `AtomicBool`/`Ordering` are imported once at module scope near SCRIPT_TRACE.
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

// ── 1.7 Finding v2 ────────────────────────────────────────────────────────

/// Finding severity. Serialised lowercase; ordered Info < … < Critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
impl Severity {
    /// Lenient parse of a script-supplied severity string.
    pub(crate) fn parse_lenient(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
    fn rank(self) -> u8 {
        self as u8
    }
    fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// How sure we are of a finding. Serialised lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}
impl Confidence {
    pub(crate) fn parse_lenient(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tentative" => Some(Confidence::Tentative),
            "firm" => Some(Confidence::Firm),
            "certain" => Some(Confidence::Certain),
            _ => None,
        }
    }
    fn rank(self) -> u8 {
        self as u8
    }
}

/// What kind of thing a finding is. Serialised lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Banner,
    Detect,
    Exposure,
    Misconfig,
    Vuln,
    Verify,
}
impl Kind {
    pub(crate) fn parse_lenient(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "banner" => Some(Kind::Banner),
            "detect" => Some(Kind::Detect),
            "exposure" => Some(Kind::Exposure),
            "misconfig" => Some(Kind::Misconfig),
            "vuln" => Some(Kind::Vuln),
            "verify" => Some(Kind::Verify),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub script: String,
    pub host: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub kind: Kind,
    /// Short, stable — the deduplication key together with (host, port).
    pub title: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cpe: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub cves: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub remediation: Option<String>,
    /// Scripts that produced this finding (after dedup); starts as [script].
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub scripts: Vec<String>,
}

// ── 0.2 per-script network statistics ────────────────────────────────────
// Counters attributed to the currently-running script via a thread-local, so a
// `--script-stats` run shows where the script phase spends its time and how
// many requests hit each web port (the ~380/port figure the refactor must cut).
// Phase 1 (D2) will fold this into `ScanCtx`; for now it is a module global.
static STATS_ON: AtomicBool = AtomicBool::new(false);
static SCRIPT_STATS: once_cell::sync::Lazy<Mutex<Stats>> =
    once_cell::sync::Lazy::new(|| Mutex::new(Stats::default()));

#[derive(Default, Clone)]
pub struct ScriptStat {
    pub http_requests: u64,
    pub tcp_connections: u64,
    pub bytes_received: u64,
    pub net_ms: u64,
    pub total_ms: u64,
    pub errors: u64,
    pub timeouts: u64,
}

#[derive(Default)]
struct Stats {
    per_script: HashMap<String, ScriptStat>,
    per_port: HashMap<u16, u64>,
}

thread_local! {
    static CUR_SCRIPT: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// RAII guard: binds the current-script name for the duration of one script
/// execution and clears it on drop — even if the script panics.
struct ScriptGuard;
impl ScriptGuard {
    /// Bind the current script name and the host under exam (for scope_check)
    /// for one script execution; both are cleared on drop (even on panic).
    fn enter(name: &str, host: Option<IpAddr>) -> Self {
        CUR_SCRIPT.with(|c| *c.borrow_mut() = Some(name.to_string()));
        CUR_HOST.with(|c| *c.borrow_mut() = host);
        CUR_DEADLINE.with(|c| c.set(Some(Instant::now() + script_timeout())));
        ScriptGuard
    }
}
impl Drop for ScriptGuard {
    fn drop(&mut self) {
        CUR_SCRIPT.with(|c| *c.borrow_mut() = None);
        CUR_HOST.with(|c| *c.borrow_mut() = None);
        CUR_DEADLINE.with(|c| c.set(None));
    }
}

/// Enable stats collection and clear any previous run's counters.
pub fn stats_reset_and_enable() {
    if let Ok(mut s) = SCRIPT_STATS.lock() {
        *s = Stats::default();
    }
    STATS_ON.store(true, Ordering::Relaxed);
}

#[inline]
fn stats_on() -> bool {
    STATS_ON.load(Ordering::Relaxed)
}

/// Record one network operation against the current script + target port.
fn record_net(is_http: bool, port: Option<u16>, bytes: u64, net: Duration, err: bool, timeout: bool) {
    if !stats_on() {
        return;
    }
    let name = CUR_SCRIPT.with(|c| c.borrow().clone()).unwrap_or_else(|| "-".to_string());
    if let Ok(mut s) = SCRIPT_STATS.lock() {
        let e = s.per_script.entry(name).or_default();
        if is_http {
            e.http_requests += 1;
        } else {
            e.tcp_connections += 1;
        }
        e.bytes_received += bytes;
        e.net_ms += net.as_millis() as u64;
        if err {
            e.errors += 1;
        }
        if timeout {
            e.timeouts += 1;
        }
        if let Some(p) = port {
            *s.per_port.entry(p).or_default() += 1;
        }
    }
}

/// Record a script's total wall-clock time (set by the runner).
fn record_total(name: &str, total: Duration) {
    if !stats_on() {
        return;
    }
    if let Ok(mut s) = SCRIPT_STATS.lock() {
        s.per_script.entry(name.to_string()).or_default().total_ms += total.as_millis() as u64;
    }
}

/// Port implied by an `http(s)://host:port/...` URL (defaulting 80/443).
fn url_port(url: &str) -> Option<u16> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?; // drop userinfo
    if let Some(p) = hostport.rsplit(':').next().and_then(|s| s.parse::<u16>().ok()) {
        // Only treat as a port if there was actually a ':' after the host.
        if hostport.contains(':') && !hostport.ends_with(']') {
            return Some(p);
        }
    }
    if url.starts_with("https://") {
        Some(443)
    } else if url.starts_with("http://") {
        Some(80)
    } else {
        None
    }
}

/// Print the collected per-script network statistics (`--script-stats`).
pub fn print_script_stats() {
    let s = match SCRIPT_STATS.lock() {
        Ok(s) => s,
        Err(_) => return,
    };
    if s.per_script.is_empty() {
        println!("\n[script-stats] nessuna attivita' di rete registrata");
        return;
    }
    let mut rows: Vec<(&String, &ScriptStat)> = s.per_script.iter().collect();
    rows.sort_by_key(|(_, st)| std::cmp::Reverse(st.total_ms));
    println!("\n── script-stats (per script, ordinato per tempo totale) ──");
    println!(
        "{:<36} {:>5} {:>5} {:>9} {:>8} {:>8} {:>4} {:>4}",
        "script", "http", "tcp", "bytes", "net_ms", "tot_ms", "err", "to"
    );
    let (mut th, mut tt, mut tb) = (0u64, 0u64, 0u64);
    for (name, st) in &rows {
        println!(
            "{:<36} {:>5} {:>5} {:>9} {:>8} {:>8} {:>4} {:>4}",
            name,
            st.http_requests,
            st.tcp_connections,
            st.bytes_received,
            st.net_ms,
            st.total_ms,
            st.errors,
            st.timeouts
        );
        th += st.http_requests;
        tt += st.tcp_connections;
        tb += st.bytes_received;
    }
    println!("{:<36} {:>5} {:>5} {:>9}", "TOTALE", th, tt, tb);
    let mut ports: Vec<(&u16, &u64)> = s.per_port.iter().collect();
    ports.sort_by_key(|(p, _)| **p);
    let ptxt = ports
        .iter()
        .map(|(p, c)| format!("{p}={c}"))
        .collect::<Vec<_>>()
        .join("  ");
    if !ptxt.is_empty() {
        println!("richieste per porta: {ptxt}");
    }
}

/// Test-only: counters recorded for a given script.
#[cfg(test)]
fn stat_for(name: &str) -> Option<ScriptStat> {
    SCRIPT_STATS
        .lock()
        .ok()
        .and_then(|s| s.per_script.get(name).cloned())
}

// ── 1.3a scope (perimeter), shared HTTP client, manual redirects ──────────
// D1/D2/1.5. All network ops (HTTP every redirect hop, TCP, UDP) pass through
// `scope_check`. The only allowed destinations are the IP of the host under
// exam (thread-local, set by the runner) and hostnames that resolve to that IP
// per the scope table (built from the scan targets). `--script-unsafe-scope`
// disables the check. Full consolidation into an Arc<ScanCtx> (D2) lands with
// the single runner in 1.6; until the runner is sequential these read-mostly
// globals + a per-exec thread-local are correct and forward-compatible.

#[derive(Default)]
struct ScopeState {
    /// hostname (lowercased) -> IP, from the scan targets' initial resolution.
    table: HashMap<String, IpAddr>,
    unsafe_scope: bool,
}
static SCOPE: once_cell::sync::Lazy<RwLock<ScopeState>> =
    once_cell::sync::Lazy::new(|| RwLock::new(ScopeState::default()));

thread_local! {
    /// IP of the host the current script is running against (set per host).
    static CUR_HOST: RefCell<Option<IpAddr>> = const { RefCell::new(None) };
}

/// Why a destination was refused by the perimeter.
struct ScopeError(String);

/// Build the scope table from the scan targets (hostname -> initial IP).
/// Preserves the `unsafe_scope` flag (set separately by [`set_unsafe_scope`]).
pub fn scope_init(hosts: &[HostResult]) {
    if let Ok(mut s) = SCOPE.write() {
        s.table.clear();
        for h in hosts {
            if let Some(name) = &h.target.hostname {
                s.table.insert(name.to_ascii_lowercase(), h.target.ip);
            }
        }
    }
}

/// Disable the perimeter check (`--script-unsafe-scope`). Prints no warning
/// itself; the caller warns at scan start and records it in the report.
pub fn set_unsafe_scope(on: bool) {
    if let Ok(mut s) = SCOPE.write() {
        s.unsafe_scope = on;
    }
}

#[inline]
fn scope_is_unsafe() -> bool {
    SCOPE.read().map(|s| s.unsafe_scope).unwrap_or(false)
}

/// The single perimeter check. `host` is an IP literal or a hostname. Every
/// exposed network function calls this before touching the network.
fn scope_check(host: &str) -> Result<(), ScopeError> {
    if scope_is_unsafe() {
        return Ok(());
    }
    let cur = CUR_HOST.with(|c| *c.borrow());
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match cur {
            Some(c) if c == ip => Ok(()),
            Some(c) => Err(ScopeError(format!("{ip} != host in esame {c}"))),
            None => Err(ScopeError(format!("{ip}: nessun host in esame"))),
        };
    }
    // hostname: must be in the table AND resolve to the host under exam.
    let key = host.to_ascii_lowercase();
    let mapped = SCOPE.read().ok().and_then(|s| s.table.get(&key).copied());
    match (mapped, cur) {
        (Some(ip), Some(c)) if ip == c => Ok(()),
        (Some(ip), Some(c)) => Err(ScopeError(format!("{host} -> {ip} != host in esame {c}"))),
        (Some(_), None) => Err(ScopeError(format!("{host}: nessun host in esame"))),
        (None, _) => Err(ScopeError(format!("{host}: fuori perimetro"))),
    }
}

/// Record a perimeter denial in the trace and the stats (as an error).
fn trace_scope_denied(dest: &str, reason: &str) {
    let script = CUR_SCRIPT.with(|c| c.borrow().clone()).unwrap_or_else(|| "-".into());
    let host = CUR_HOST.with(|c| *c.borrow()).map(|i| i.to_string()).unwrap_or_else(|| "-".into());
    trace_event(&script, &host, "scope_denied", &format!("{dest}: {reason}"));
}

// ── HTTP configuration (set from --script-args before the script phase) ───
struct HttpCfg {
    user_agent: String,
    max_body: usize,
    follow_default: bool,
    connect_timeout: Duration,
    soft404_threshold: f64,
}
impl Default for HttpCfg {
    fn default() -> Self {
        HttpCfg {
            user_agent: "rustymap/script".to_string(),
            max_body: 256 * 1024, // 256 KiB
            follow_default: true, // http_get keeps following redirects (D1 compat)
            connect_timeout: Duration::from_secs(10),
            soft404_threshold: 0.9, // 1.4 body-similarity cutoff
        }
    }
}
static HTTP_CFG: once_cell::sync::Lazy<RwLock<HttpCfg>> =
    once_cell::sync::Lazy::new(|| RwLock::new(HttpCfg::default()));

/// Apply `http.*` script-args to the HTTP config. Call before the first HTTP
/// request (the client bakes the user-agent/connect-timeout once, lazily).
pub fn http_cfg_from_args(args: &[(String, String)]) {
    if let Ok(mut c) = HTTP_CFG.write() {
        for (k, v) in args {
            match k.as_str() {
                "http.useragent" => c.user_agent = v.clone(),
                "http.max_body" => {
                    if let Some(n) = parse_size(v) {
                        c.max_body = n;
                    }
                }
                "http.follow" => c.follow_default = !matches!(v.as_str(), "false" | "0" | "no"),
                "http.soft404_threshold" => {
                    if let Ok(t) = v.parse::<f64>() {
                        c.soft404_threshold = t.clamp(0.0, 1.0);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Parse a byte size: plain integer, or with a `k`/`m` suffix (KiB/MiB).
fn parse_size(s: &str) -> Option<usize> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('k') | Some('K') => (&s[..s.len() - 1], 1024),
        Some('m') | Some('M') => (&s[..s.len() - 1], 1024 * 1024),
        _ => (s, 1),
    };
    num.trim().parse::<usize>().ok().map(|n| n * mult)
}

fn http_max_body() -> usize {
    HTTP_CFG.read().map(|c| c.max_body).unwrap_or(256 * 1024)
}
fn http_follow_default() -> bool {
    HTTP_CFG.read().map(|c| c.follow_default).unwrap_or(true)
}
fn soft404_threshold() -> f64 {
    HTTP_CFG.read().map(|c| c.soft404_threshold).unwrap_or(0.9)
}

// ── Scope-bound DNS resolver ──────────────────────────────────────────────
// Hostnames resolve only via the scope table (to the target IP), so neither a
// vhost request nor a redirect can send a DNS query outside the perimeter.
// Under --script-unsafe-scope, unknown names fall back to the system resolver.
struct ScopeResolver;
impl reqwest::dns::Resolve for ScopeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let (mapped, unsafe_scope) = SCOPE
            .read()
            .map(|s| (s.table.get(&host).copied(), s.unsafe_scope))
            .unwrap_or((None, false));
        if let Some(ip) = mapped {
            let addrs: Box<dyn Iterator<Item = SocketAddr> + Send> =
                Box::new(std::iter::once(SocketAddr::new(ip, 0)));
            return Box::pin(std::future::ready(Ok(addrs)));
        }
        if unsafe_scope {
            return match (host.as_str(), 0u16).to_socket_addrs() {
                Ok(it) => {
                    let v: Vec<SocketAddr> = it.collect();
                    let addrs: Box<dyn Iterator<Item = SocketAddr> + Send> = Box::new(v.into_iter());
                    Box::pin(std::future::ready(Ok(addrs)))
                }
                Err(e) => {
                    let err: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
                    Box::pin(std::future::ready(Err(err)))
                }
            };
        }
        let err: Box<dyn std::error::Error + Send + Sync> =
            format!("scope: {host} fuori perimetro").into();
        Box::pin(std::future::ready(Err(err)))
    }
}

/// The one shared blocking client for the whole scan (D1/1.3a): connection
/// pooling, `redirect::Policy::none()` (we follow by hand), invalid certs
/// accepted, scope-bound DNS. Per-request timeout is set on each request.
static HTTP_CLIENT: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
fn http_client() -> Option<&'static reqwest::blocking::Client> {
    HTTP_CLIENT
        .get_or_init(|| {
            let (ua, connect) = HTTP_CFG
                .read()
                .map(|c| (c.user_agent.clone(), c.connect_timeout))
                .unwrap_or_else(|_| ("rustymap/script".to_string(), Duration::from_secs(10)));
            reqwest::blocking::Client::builder()
                .danger_accept_invalid_certs(true)
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(4)
                .user_agent(ua)
                .connect_timeout(connect)
                .dns_resolver(Arc::new(ScopeResolver))
                .build()
                .ok()
        })
        .as_ref()
}

/// Hostname (no port, IPv6 unbracketed) from an `http(s)://` URL.
fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?; // drop userinfo
    if let Some(after) = hostport.strip_prefix('[') {
        return after.split(']').next().map(|s| s.to_string()); // [ipv6]:port
    }
    match hostport.rfind(':') {
        Some(i) if !hostport[i + 1..].is_empty() && hostport[i + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            Some(hostport[..i].to_string())
        }
        _ => Some(hostport.to_string()),
    }
}

/// Resolve a redirect `Location` against the current URL (no `url` crate).
/// Handles absolute URLs, scheme-relative (`//host/..`), absolute-path
/// (`/path`) and simple relative paths.
fn join_url(base: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Some(loc.to_string());
    }
    let scheme = base.split("://").next()?;
    let rest = base.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if let Some(sr) = loc.strip_prefix("//") {
        return Some(format!("{scheme}://{sr}"));
    }
    if loc.starts_with('/') {
        return Some(format!("{scheme}://{authority}{loc}"));
    }
    // relative path: replace the last path segment of the base.
    let path = &rest[authority.len()..];
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    Some(format!("{scheme}://{authority}{dir}{loc}"))
}

/// Normalised HTML `<title>` (collapsed whitespace, trimmed, capped).
fn extract_title(body: &str) -> String {
    let lo = body.to_ascii_lowercase();
    let start = match lo.find("<title") {
        Some(i) => i,
        None => return String::new(),
    };
    let after = match lo[start..].find('>') {
        Some(i) => start + i + 1,
        None => return String::new(),
    };
    let end = lo[after..].find("</title>").map(|i| after + i).unwrap_or(body.len());
    let raw = &body[after..end.min(body.len())];
    let title: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    title.chars().take(256).collect()
}

/// Outcome of an HTTP exchange, converted to the Rhai response map.
#[derive(Clone)]
struct HttpOutcome {
    status: i64,
    headers_string: String,
    headers_map: Map,
    raw_headers: String,
    body: String,
    truncated: bool,
    title: String,
    location: String,
    redirects: Array,
    final_url: String,
    elapsed_ms: i64,
    from_cache: bool,
}
impl HttpOutcome {
    fn fail() -> Self {
        HttpOutcome {
            status: 0,
            headers_string: String::new(),
            headers_map: Map::new(),
            raw_headers: String::new(),
            body: String::new(),
            truncated: false,
            title: String::new(),
            location: String::new(),
            redirects: Array::new(),
            final_url: String::new(),
            elapsed_ms: 0,
            from_cache: false,
        }
    }
    fn into_map(self) -> Map {
        let mut m = Map::new();
        m.insert("status".into(), Dynamic::from(self.status));
        m.insert("body".into(), Dynamic::from(self.body)); // compat (string)
        m.insert("headers".into(), Dynamic::from(self.headers_string)); // compat (string)
        m.insert("headers_map".into(), Dynamic::from(self.headers_map)); // new (lowercased map)
        m.insert("raw_headers".into(), Dynamic::from(self.raw_headers));
        m.insert("truncated".into(), Dynamic::from(self.truncated));
        m.insert("title".into(), Dynamic::from(self.title));
        m.insert("location".into(), Dynamic::from(self.location));
        m.insert("redirects".into(), Dynamic::from(self.redirects));
        m.insert("final_url".into(), Dynamic::from(self.final_url));
        m.insert("elapsed_ms".into(), Dynamic::from(self.elapsed_ms));
        m.insert("from_cache".into(), Dynamic::from(self.from_cache));
        m
    }
}

/// Build the header String (compat), the lowercased map (repeated headers
/// joined with `, `, `set-cookie` as an array) and the raw header block.
fn headers_to_views(headers: &reqwest::header::HeaderMap) -> (String, Map, String) {
    let mut lines = Vec::new();
    let mut map: Map = Map::new();
    let mut cookies: Array = Array::new();
    for (k, v) in headers.iter() {
        let val = v.to_str().unwrap_or("");
        lines.push(format!("{k}: {val}"));
        let key = k.as_str().to_ascii_lowercase();
        if key == "set-cookie" {
            cookies.push(Dynamic::from(val.to_string()));
            continue;
        }
        let entry = map.entry(key.clone().into()).or_insert_with(|| Dynamic::from(String::new()));
        let cur = entry.clone().into_string().unwrap_or_default();
        *entry = if cur.is_empty() {
            Dynamic::from(val.to_string())
        } else {
            Dynamic::from(format!("{cur}, {val}"))
        };
    }
    if !cookies.is_empty() {
        map.insert("set-cookie".into(), Dynamic::from(cookies));
    }
    let joined = lines.join("\r\n");
    (joined.clone(), map, joined)
}

// ── 1.3b per-scan HTTP cache with single-flight ──────────────────────────
// Dedups safe requests (GET/HEAD/OPTIONS) so a URL hit by many scripts costs
// one network request. Errors/timeouts are cached too (a dead port isn't
// probed 200 times). Single-flight via a per-key OnceLock cell: concurrent
// callers (once 1.6 parallelises) wait on one response. Memory is capped.
type CacheCell = Arc<OnceLock<Arc<HttpOutcome>>>;
struct CacheState {
    cells: HashMap<String, CacheCell>,
    bytes: usize,
    cap: usize,
}
static HTTP_CACHE: once_cell::sync::Lazy<Mutex<CacheState>> = once_cell::sync::Lazy::new(|| {
    Mutex::new(CacheState { cells: HashMap::new(), bytes: 0, cap: 256 * 1024 * 1024 })
});

/// Clear the HTTP cache (called at the start of each script phase). The
/// per-host freeing the roadmap describes arrives with the host-major runner
/// in 1.6; until then the cache lives for the phase, bounded by `cap`.
pub fn http_cache_clear() {
    if let Ok(mut st) = HTTP_CACHE.lock() {
        st.cells.clear();
        st.bytes = 0;
    }
    soft404_clear();
}

/// Exact cache key: method, URL, the script-set headers (sorted) and a digest
/// of the body. Only safe methods are ever cached (see `http_exchange`).
fn cache_key(method: &reqwest::Method, url: &str, headers: &[(String, String)], body: Option<&str>) -> String {
    use sha2::Digest;
    let mut hs: Vec<String> = headers.iter().map(|(k, v)| format!("{}:{v}", k.to_ascii_lowercase())).collect();
    hs.sort();
    let body_digest = body.map(|b| {
        let mut h = sha2::Sha256::new();
        h.update(b.as_bytes());
        h.finalize().iter().map(|x| format!("{x:02x}")).collect::<String>()
    });
    format!("{method}\n{url}\n{}\n{}", hs.join("|"), body_digest.unwrap_or_default())
}

/// The core HTTP exchange: shared client, scope-checked, manual redirects
/// (D1). `follow` follows up to 5 in-scope hops; an out-of-scope redirect is
/// not followed and is recorded. Returns a `status: 0` outcome on any error.
fn http_exchange_uncached(
    method: reqwest::Method,
    start_url: &str,
    extra_headers: &[(String, String)],
    body: Option<&str>,
    content_type: Option<&str>,
    follow: bool,
    timeout: Duration,
) -> HttpOutcome {
    let client = match http_client() {
        Some(c) => c,
        None => return HttpOutcome::fail(),
    };
    let max_body = http_max_body();
    let timeout = clamp_to_deadline(timeout); // 1.6: never exceed the script deadline
    let deadline = Instant::now() + timeout;
    let mut url = start_url.to_string();
    let mut redirects = Array::new();
    let mut hops = 0usize;

    loop {
        let host = match url_host(&url) {
            Some(h) => h,
            None => return HttpOutcome::fail(),
        };
        let rec_port = url_port(&url);
        if let Err(e) = scope_check(&host) {
            trace_scope_denied(&url, &e.0);
            record_net(true, rec_port, 0, Duration::ZERO, true, false);
            return HttpOutcome::fail();
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            record_net(true, rec_port, 0, Duration::ZERO, true, true);
            return HttpOutcome::fail();
        }

        let mut req = client.request(method.clone(), &url).timeout(remaining);
        for (k, v) in extra_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(b) = body {
            if let Some(ct) = content_type {
                if !ct.is_empty() {
                    req = req.header("Content-Type", ct);
                }
            }
            req = req.body(b.to_string());
        }

        let t0 = Instant::now();
        let resp = match req.send() {
            Ok(r) => r,
            Err(e) => {
                record_net(true, rec_port, 0, t0.elapsed(), true, e.is_timeout());
                return HttpOutcome::fail();
            }
        };
        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);

        if follow && is_redirect && hops < 5 {
            if let Some(loc) = &location {
                if let Some(next) = join_url(&url, loc) {
                    // Follow only if the next hop is inside the perimeter.
                    let next_ok = url_host(&next).map(|h| scope_check(&h).is_ok()).unwrap_or(false);
                    if next_ok {
                        // Count this hop (no body read); record the followed link.
                        record_net(true, rec_port, 0, t0.elapsed(), false, false);
                        let mut rm = Map::new();
                        rm.insert("status".into(), Dynamic::from(status as i64));
                        rm.insert("location".into(), Dynamic::from(loc.clone()));
                        redirects.push(Dynamic::from(rm));
                        url = next;
                        hops += 1;
                        continue;
                    }
                    trace_scope_denied(&next, "redirect fuori perimetro");
                    // Not followed: fall through and return THIS 3xx response.
                }
            }
        }
        return finish_response(resp, status, location, redirects, &url, max_body, t0, rec_port);
    }
}

/// Read the terminal response body (streaming, capped) and assemble the outcome.
#[allow(clippy::too_many_arguments)]
fn finish_response(
    resp: reqwest::blocking::Response,
    status: u16,
    location: Option<String>,
    redirects: Array,
    final_url: &str,
    max_body: usize,
    t0: Instant,
    rec_port: Option<u16>,
) -> HttpOutcome {
    let (headers_string, headers_map, raw_headers) = headers_to_views(resp.headers());
    // Stream up to max_body + 1 bytes to detect truncation without downloading
    // an unbounded body.
    let mut buf: Vec<u8> = Vec::new();
    let mut truncated = false;
    {
        use std::io::Read as _;
        let mut limited = resp.take((max_body as u64) + 1);
        let _ = limited.read_to_end(&mut buf);
        if buf.len() > max_body {
            buf.truncate(max_body);
            truncated = true;
        }
    }
    record_net(true, rec_port, buf.len() as u64, t0.elapsed(), false, false);
    let body = String::from_utf8_lossy(&buf).into_owned();
    let title = extract_title(&body);
    HttpOutcome {
        status: status as i64,
        headers_string,
        headers_map,
        raw_headers,
        body,
        truncated,
        title,
        location: location.unwrap_or_default(),
        redirects,
        final_url: final_url.to_string(),
        elapsed_ms: t0.elapsed().as_millis() as i64,
        from_cache: false,
    }
}

/// Caching front for [`http_exchange_uncached`]. Safe methods (GET/HEAD/OPTIONS)
/// are deduped per scan with single-flight; everything else goes straight
/// through. POST is not cached (the read-only marker arrives with @safety in
/// Fase 4). The `follow` flag is part of the behaviour, so it is folded into
/// the key via the method line.
fn http_exchange(
    method: reqwest::Method,
    start_url: &str,
    extra_headers: &[(String, String)],
    body: Option<&str>,
    content_type: Option<&str>,
    follow: bool,
    timeout: Duration,
) -> HttpOutcome {
    let cacheable = matches!(method, reqwest::Method::GET | reqwest::Method::HEAD | reqwest::Method::OPTIONS);
    if !cacheable {
        return http_exchange_uncached(method, start_url, extra_headers, body, content_type, follow, timeout);
    }
    // Key includes the host under exam: scope_check depends on CUR_HOST, so a
    // hostname URL must not share a cache entry across different target hosts.
    let host_part = CUR_HOST.with(|c| *c.borrow()).map(|i| i.to_string()).unwrap_or_default();
    let key = format!(
        "{host_part}|{}{}",
        if follow { "F:" } else { "N:" },
        cache_key(&method, start_url, extra_headers, body)
    );

    // Under lock: take or insert the key's cell (unless the cache is full and
    // the key is new), then release the lock before doing any network I/O.
    let cell: Option<CacheCell> = {
        match HTTP_CACHE.lock() {
            Ok(mut st) => {
                if !st.cells.contains_key(&key) && st.bytes >= st.cap {
                    None // cache full: bypass, don't grow it
                } else {
                    Some(st.cells.entry(key.clone()).or_insert_with(|| Arc::new(OnceLock::new())).clone())
                }
            }
            Err(_) => None,
        }
    };

    let Some(cell) = cell else {
        return http_exchange_uncached(method, start_url, extra_headers, body, content_type, follow, timeout);
    };

    let was_cached = cell.get().is_some();
    let resp = cell.get_or_init(|| {
        let outcome = http_exchange_uncached(method, start_url, extra_headers, body, content_type, follow, timeout);
        // Account the body size once (this closure runs once per key).
        if let Ok(mut st) = HTTP_CACHE.lock() {
            st.bytes = st.bytes.saturating_add(outcome.body.len());
        }
        Arc::new(outcome)
    });
    let mut out = (**resp).clone();
    out.from_cache = was_cached;
    out
}

// ── 1.4 soft-404 baseline (one place, lazy, single-flight) ────────────────
// A server that answers 200 to everything (or a custom "not found" page with
// status 200) must not trigger path-based detections. Once per web port we
// probe two random paths and record a reference {status, simhash}; a response
// that matches the reference (or is a real 404/410) is `looks_like_404`.

struct Soft404 {
    status: i64,
    simhash: u64,
}
/// Single-flight cell for one port's soft-404 reference (`None` = no response).
type Soft404Cell = Arc<OnceLock<Option<Soft404>>>;
static SOFT404: once_cell::sync::Lazy<Mutex<HashMap<String, Soft404Cell>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(HashMap::new()));

/// Clear the soft-404 baselines (called with the HTTP cache at phase start).
fn soft404_clear() {
    if let Ok(mut m) = SOFT404.lock() {
        m.clear();
    }
}

/// FNV-1a 64-bit of a token.
fn fnv1a64(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// 64-bit simhash over whitespace tokens of `text`.
fn simhash64(text: &str) -> u64 {
    let mut v = [0i32; 64];
    for tok in text.split_whitespace() {
        let h = fnv1a64(tok);
        for (i, cell) in v.iter_mut().enumerate() {
            if (h >> i) & 1 == 1 {
                *cell += 1;
            } else {
                *cell -= 1;
            }
        }
    }
    let mut out = 0u64;
    for (i, &c) in v.iter().enumerate() {
        if c > 0 {
            out |= 1u64 << i;
        }
    }
    out
}

fn simhash_similarity(a: u64, b: u64) -> f64 {
    1.0 - ((a ^ b).count_ones() as f64 / 64.0)
}

/// Normalise a body for similarity: lowercase, drop the probed random token (a
/// 404 page often echoes it), drop digit runs, collapse whitespace.
fn normalize_body(body: &str, strip: Option<&str>) -> String {
    let mut s = body.to_ascii_lowercase();
    if let Some(tok) = strip {
        s = s.replace(&tok.to_ascii_lowercase(), " ");
    }
    let mut out = String::with_capacity(s.len());
    let mut last_space = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            continue;
        }
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

/// A process-unique, unlikely-to-exist path token.
fn nx_token() -> String {
    use std::sync::atomic::AtomicU64;
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("rustymap_nx_{t:x}{n:x}")
}

/// Build the soft-404 reference for a `scheme://host:port` base: probe two
/// random paths (follow:false, then following redirects) and record the
/// reference {status, simhash}. `None` if the port didn't respond.
fn build_soft404(base: &str) -> Option<Soft404> {
    let timeout = Duration::from_millis(3000);
    for suffix in ["", ".php"] {
        let tok = nx_token();
        let url = format!("{base}/{tok}{suffix}");
        // follow:false captures the raw server behaviour; if it redirects
        // in-scope, a second follow:true pass lands on the handler page.
        let mut r = http_exchange(reqwest::Method::GET, &url, &[], None, None, false, timeout);
        if r.status == 0 {
            continue;
        }
        if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            r = http_exchange(reqwest::Method::GET, &url, &[], None, None, true, timeout);
        }
        let norm = normalize_body(&r.body, Some(&tok));
        return Some(Soft404 { status: r.status, simhash: simhash64(&norm) });
    }
    None
}

/// `scheme://host:port` origin of a URL (no path).
fn base_of_url(url: &str) -> Option<String> {
    let (scheme, authority) = origin_of(url)?;
    Some(format!("{scheme}://{authority}"))
}

/// looks_like_404(resp) — true if the response is a real 404/410, or matches
/// the port's soft-404 reference (status + body similarity over threshold).
fn looks_like_404_impl(resp: &Map, threshold: f64) -> bool {
    let status = map_int(resp, "status").unwrap_or(0);
    if status == 404 || status == 410 {
        return true;
    }
    if status == 0 {
        return false;
    }
    let base = match map_str(resp, "final_url").as_deref().and_then(base_of_url) {
        Some(b) => b,
        None => return false,
    };
    // Lazy, single-flight baseline per port (reuses the cache phase lifecycle).
    let cell = {
        match SOFT404.lock() {
            Ok(mut m) => m.entry(base.clone()).or_insert_with(|| Arc::new(OnceLock::new())).clone(),
            Err(_) => return false,
        }
    };
    let baseline = cell.get_or_init(|| build_soft404(&base));
    match baseline {
        Some(bl) if bl.status == status => {
            let body = map_str(resp, "body").unwrap_or_default();
            simhash_similarity(simhash64(&normalize_body(&body, None)), bl.simhash) >= threshold
        }
        _ => false,
    }
}

// ── favicon_hash (Shodan-compatible mmh3) ─────────────────────────────────

/// Binary-safe GET through the shared client + perimeter. No redirect follow
/// (Policy::none), body capped at 256 KiB. Used for favicon bytes.
fn fetch_bytes(url: &str, timeout: Duration) -> Option<Vec<u8>> {
    let client = http_client()?;
    let host = url_host(url)?;
    if scope_check(&host).is_err() {
        trace_scope_denied(url, "favicon");
        return None;
    }
    let rec_port = url_port(url);
    let t0 = Instant::now();
    let resp = client.get(url).timeout(timeout).send().ok()?;
    if !resp.status().is_success() {
        record_net(true, rec_port, 0, t0.elapsed(), false, false);
        return None;
    }
    let mut buf = Vec::new();
    {
        use std::io::Read as _;
        let mut limited = resp.take(256 * 1024);
        limited.read_to_end(&mut buf).ok()?;
    }
    record_net(true, rec_port, buf.len() as u64, t0.elapsed(), false, false);
    Some(buf)
}

/// Base64 with a newline every 76 chars and a trailing newline — exactly like
/// Python's `base64.encodebytes` (what Shodan hashes). Empty input -> empty.
fn base64_encodebytes(data: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let enc = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(enc.len() + enc.len() / 76 + 1);
    for chunk in enc.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.into_bytes()
}

/// MurmurHash3 x86_32 (seed 0) of `data`, as a signed i32 — matches Python's
/// `mmh3.hash` (e.g. `mmh3.hash("foo") == -156908512`).
fn mmh3_i32(data: &[u8]) -> i32 {
    let mut cur = std::io::Cursor::new(data);
    murmur3::murmur3_32(&mut cur, 0).map(|h| h as i32).unwrap_or(0)
}

/// scheme + authority of a URL (for same-origin checks).
fn origin_of(url: &str) -> Option<(String, String)> {
    let scheme = url.split("://").next()?.to_string();
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?.to_string();
    Some((scheme, authority))
}

/// The `href` of the first `<link rel="...icon...">` in an HTML page.
fn find_icon_href(html: &str) -> Option<String> {
    let link_re = regex::Regex::new(r#"(?is)<link\b[^>]*>"#).ok()?;
    let href_re = regex::Regex::new(r#"(?is)href\s*=\s*["']([^"']+)["']"#).ok()?;
    for m in link_re.find_iter(html) {
        let tag = m.as_str();
        let low = tag.to_ascii_lowercase();
        if low.contains("rel=") && low.contains("icon") {
            if let Some(c) = href_re.captures(tag) {
                return c.get(1).map(|x| x.as_str().to_string());
            }
        }
    }
    None
}

/// Shodan-style favicon hash of a host:port web service. Tries `/favicon.ico`,
/// then the `<link rel="icon">` on `/` (same origin only). Returns 0 if none.
fn favicon_hash_impl(base: &str) -> i64 {
    let timeout = Duration::from_millis(4000);
    let bytes = fetch_bytes(&format!("{base}/favicon.ico"), timeout)
        .filter(|b| !b.is_empty())
        .or_else(|| {
            let root = http_exchange(reqwest::Method::GET, &format!("{base}/"), &[], None, None, true, timeout);
            let href = find_icon_href(&root.body)?;
            let url = join_url(&format!("{base}/"), &href)?;
            if origin_of(base) != origin_of(&url) {
                return None;
            }
            fetch_bytes(&url, timeout).filter(|b| !b.is_empty())
        });
    match bytes {
        Some(b) => mmh3_i32(&base64_encodebytes(&b)) as i64,
        None => 0,
    }
}

// ── 1.2 native helpers over the host/port maps (pure, no network) ─────────

fn map_str(m: &Map, k: &str) -> Option<String> {
    m.get(k).and_then(|d| d.clone().into_string().ok()).filter(|s| !s.is_empty())
}
fn map_submap(m: &Map, k: &str) -> Option<Map> {
    m.get(k).and_then(|d| d.clone().try_cast::<Map>())
}
fn map_int(m: &Map, k: &str) -> Option<i64> {
    m.get(k).and_then(|d| d.as_int().ok())
}

/// Reached over TLS? tunnel=ssl, name=https, or a cert is present.
fn svc_is_tls(svc: &Map) -> bool {
    map_str(svc, "tunnel").as_deref() == Some("ssl")
        || map_str(svc, "name").as_deref() == Some("https")
        || svc.contains_key("tls")
}

/// Web service? name in {http,https,http-proxy,http-alt,https-alt}.
fn is_web_service(p: &Map) -> bool {
    match map_submap(p, "service") {
        Some(svc) => {
            let name = map_str(&svc, "name").unwrap_or_default().to_ascii_lowercase();
            matches!(name.as_str(), "http" | "https" | "http-proxy" | "http-alt" | "https-alt")
        }
        None => false,
    }
}

/// base_url(p): scheme from the service (tunnel/TLS), not the port number;
/// host is the hostname if present else the IP (IPv6 bracketed).
fn base_url_of(p: &Map) -> String {
    let port = map_int(p, "port").unwrap_or(0);
    let scheme = match map_submap(p, "service") {
        Some(svc) if svc_is_tls(&svc) => "https",
        _ => "http",
    };
    let mut host = map_str(p, "hostname").or_else(|| map_str(p, "ip")).unwrap_or_default();
    if host.contains(':') && !host.starts_with('[') {
        host = format!("[{host}]"); // IPv6 literal
    }
    format!("{scheme}://{host}:{port}")
}

/// svc_text(p): lowercased product + version + extra + banner — the single
/// searchable string hundreds of scripts build by hand.
fn svc_text_of(p: &Map) -> String {
    let svc = match map_submap(p, "service") {
        Some(s) => s,
        None => return String::new(),
    };
    let mut parts = Vec::new();
    for k in ["product", "version", "extra", "banner"] {
        if let Some(v) = map_str(&svc, k) {
            parts.push(v);
        }
    }
    parts.join(" ").to_ascii_lowercase()
}

/// port_is(p, "80,443,8000-8010") membership test.
fn port_in_list(port: i64, list: &str) -> bool {
    for part in list.split(',') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>()) {
                if port >= a.min(b) && port <= a.max(b) {
                    return true;
                }
            }
        } else if let Ok(n) = part.parse::<i64>() {
            if n == port {
                return true;
            }
        }
    }
    false
}

fn host_to_map(h: &HostResult) -> Map {
    let mut m = Map::new();
    m.insert("ip".into(), Dynamic::from(h.target.ip.to_string()));
    m.insert(
        "hostname".into(),
        match &h.target.hostname {
            Some(n) => Dynamic::from(n.clone()),
            None => Dynamic::UNIT,
        },
    );
    m.insert("up".into(), Dynamic::from(h.up));

    let ports: Array = h
        .ports
        .iter()
        .map(|p| {
            let mut pm = Map::new();
            pm.insert("port".into(), Dynamic::from(p.port as i64));
            pm.insert("state".into(), Dynamic::from(p.state.as_str().to_string()));
            // 1.2: carry the host identity on each port so base_url(p) is
            // self-contained (scheme from service, host from hostname-or-ip).
            pm.insert("ip".into(), Dynamic::from(h.target.ip.to_string()));
            pm.insert(
                "hostname".into(),
                match &h.target.hostname {
                    Some(n) => Dynamic::from(n.clone()),
                    None => Dynamic::UNIT,
                },
            );
            if let Some(svc) = &p.service {
                let mut sm = Map::new();
                sm.insert(
                    "product".into(),
                    svc.product.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                sm.insert(
                    "version".into(),
                    svc.version.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                sm.insert(
                    "banner".into(),
                    svc.banner.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                // 1.1: service name + tunnel + extra (kept inside `service` so
                // existing `p.service.product/version/banner/tls` stay intact).
                sm.insert(
                    "name".into(),
                    svc.name.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                sm.insert(
                    "tunnel".into(),
                    svc.tunnel.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                sm.insert(
                    "extra".into(),
                    svc.extra.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                );
                if let Some(tls) = &svc.tls {
                    let mut tm = Map::new();
                    tm.insert(
                        "negotiated".into(),
                        tls.negotiated.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                    );
                    tm.insert(
                        "subject".into(),
                        tls.subject.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                    );
                    tm.insert(
                        "issuer".into(),
                        tls.issuer.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                    );
                    tm.insert(
                        "not_after".into(),
                        tls.not_after.clone().map(Dynamic::from).unwrap_or(Dynamic::UNIT),
                    );
                    tm.insert("self_signed".into(), Dynamic::from(tls.self_signed));
                    tm.insert("expired".into(), Dynamic::from(tls.expired));
                    if let Some(b) = tls.key_bits {
                        tm.insert("key_bits".into(), Dynamic::from(b as i64));
                    }
                    let sans: Array = tls.san.iter().cloned().map(Dynamic::from).collect();
                    tm.insert("san".into(), Dynamic::from(sans));
                    sm.insert("tls".into(), Dynamic::from(tm));
                }
                pm.insert("service".into(), Dynamic::from(sm));
            }
            Dynamic::from(pm)
        })
        .collect();
    m.insert("ports".into(), Dynamic::from(ports));

    if let Some(os) = &h.os {
        let mut om = Map::new();
        om.insert("family".into(), Dynamic::from(os.family.clone()));
        om.insert("confidence".into(), Dynamic::from(os.confidence as i64));
        m.insert("os".into(), Dynamic::from(om));
    }
    m
}

fn discover_scripts(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(path).with_context(|| format!("read_dir {:?}", path))? {
        let e = entry?;
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) == Some("rhai") {
            out.push(p);
        }
    }
    out.sort();
    Ok(out)
}

/// Extract the first non-empty comment line from a rhai script — used as
/// the "description" in --script-help. Comments start with `//`.
fn description_of(src: &str) -> String {
    for line in src.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("//") {
            let cleaned = rest.trim().trim_end_matches('.').to_string();
            if !cleaned.is_empty() {
                return cleaned;
            }
        } else if !l.is_empty() {
            // First non-comment line — no description available.
            return "(no description)".into();
        }
    }
    "(no description)".into()
}

/// Print the catalog of built-in and (optionally) user scripts.
pub fn print_help(user_path: Option<&str>) {
    use colored::*;
    println!(
        "\n{}\n",
        "RustyMap rhai scripts".bold().cyan()
    );
    println!("{}", "Built-in:".bold());
    for (name, src) in builtin_scripts() {
        println!(
            "  {:<22} {}",
            name.green().bold(),
            description_of(src)
        );
    }
    if let Some(path) = user_path {
        let p = Path::new(path);
        match discover_scripts(p) {
            Ok(scripts) if !scripts.is_empty() => {
                println!("\n{}", "User scripts:".bold());
                for sp in scripts {
                    let name = sp
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("script")
                        .to_string();
                    let desc = std::fs::read_to_string(&sp)
                        .map(|src| description_of(&src))
                        .unwrap_or_else(|_| "(unreadable)".into());
                    println!("  {:<22} {}", name.yellow().bold(), desc);
                }
            }
            _ => {}
        }
    }
    println!(
        "\n{}",
        "Run with --script PATH (or rely on built-ins, --no-builtin-scripts to opt out).".dimmed()
    );
}

/// Scripts baked into the binary at build time. Returns (name, source) pairs.
pub fn builtin_scripts() -> Vec<(&'static str, &'static str)> {
    vec![
        ("active-anonymous-ftp", include_str!("../scripts/active-anonymous-ftp.rhai")),
        ("active-elasticsearch-version", include_str!("../scripts/active-elasticsearch-version.rhai")),
        ("active-http-title", include_str!("../scripts/active-http-title.rhai")),
        ("active-redis-info", include_str!("../scripts/active-redis-info.rhai")),
        ("android-adb-exposed", include_str!("../scripts/android-adb-exposed.rhai")),
        ("anonymous-ftp", include_str!("../scripts/anonymous-ftp.rhai")),
        ("backup-exposed", include_str!("../scripts/backup-exposed.rhai")),
        ("cleartext-protocols", include_str!("../scripts/cleartext-protocols.rhai")),
        ("clickhouse-no-auth", include_str!("../scripts/clickhouse-no-auth.rhai")),
        ("cookie-flags-audit", include_str!("../scripts/cookie-flags-audit.rhai")),
        ("couchdb-no-auth", include_str!("../scripts/couchdb-no-auth.rhai")),
        ("default-cred-likely", include_str!("../scripts/default-cred-likely.rhai")),
        ("dns-zone-transfer-hint", include_str!("../scripts/dns-zone-transfer-hint.rhai")),
        ("docker-api-exposed", include_str!("../scripts/docker-api-exposed.rhai")),
        ("elasticsearch-open", include_str!("../scripts/elasticsearch-open.rhai")),
        ("etcd-v3-no-auth", include_str!("../scripts/etcd-v3-no-auth.rhai")),
        ("exposed-management", include_str!("../scripts/exposed-management.rhai")),
        ("flink-dashboard-exposed", include_str!("../scripts/flink-dashboard-exposed.rhai")),
        ("gitea-public-signup", include_str!("../scripts/gitea-public-signup.rhai")),
        ("graphql-introspection", include_str!("../scripts/graphql-introspection.rhai")),
        ("hashicorp-exposed", include_str!("../scripts/hashicorp-exposed.rhai")),
        ("http-admin-paths", include_str!("../scripts/http-admin-paths.rhai")),
        ("http-cors-wildcard", include_str!("../scripts/http-cors-wildcard.rhai")),
        ("http-missing-security-headers", include_str!("../scripts/http-missing-security-headers.rhai")),
        ("influxdb-no-auth", include_str!("../scripts/influxdb-no-auth.rhai")),
        ("ipmi-exposed", include_str!("../scripts/ipmi-exposed.rhai")),
        ("jenkins-anonymous", include_str!("../scripts/jenkins-anonymous.rhai")),
        ("jwt-alg-none", include_str!("../scripts/jwt-alg-none.rhai")),
        ("k8s-api-exposed", include_str!("../scripts/k8s-api-exposed.rhai")),
        ("kafka-no-auth", include_str!("../scripts/kafka-no-auth.rhai")),
        ("kibana-no-auth", include_str!("../scripts/kibana-no-auth.rhai")),
        ("memcached-info", include_str!("../scripts/memcached-info.rhai")),
        ("modern-auth-exposed", include_str!("../scripts/modern-auth-exposed.rhai")),
        ("mongodb-no-auth", include_str!("../scripts/mongodb-no-auth.rhai")),
        ("mqtt-anonymous", include_str!("../scripts/mqtt-anonymous.rhai")),
        ("mssql-default", include_str!("../scripts/mssql-default.rhai")),
        ("nfs-exposed", include_str!("../scripts/nfs-exposed.rhai")),
        ("old-openssh", include_str!("../scripts/old-openssh.rhai")),
        ("openldap-exposed", include_str!("../scripts/openldap-exposed.rhai")),
        ("portainer-exposed", include_str!("../scripts/portainer-exposed.rhai")),
        ("prometheus-no-auth", include_str!("../scripts/prometheus-no-auth.rhai")),
        ("prometheus-pushgateway-exposed", include_str!("../scripts/prometheus-pushgateway-exposed.rhai")),
        ("rabbitmq-management", include_str!("../scripts/rabbitmq-management.rhai")),
        ("redis-no-auth", include_str!("../scripts/redis-no-auth.rhai")),
        ("rsync-exposed", include_str!("../scripts/rsync-exposed.rhai")),
        ("smb-exposed", include_str!("../scripts/smb-exposed.rhai")),
        ("smtp-open-relay", include_str!("../scripts/smtp-open-relay.rhai")),
        ("snmp-public", include_str!("../scripts/snmp-public.rhai")),
        ("spark-master-ui-exposed", include_str!("../scripts/spark-master-ui-exposed.rhai")),
        ("tls-cert-issues", include_str!("../scripts/tls-cert-issues.rhai")),
        ("tls-deprecated", include_str!("../scripts/tls-deprecated.rhai")),
        ("vault-no-auth", include_str!("../scripts/vault-no-auth.rhai")),
        ("vnc-no-auth", include_str!("../scripts/vnc-no-auth.rhai")),
        // ── v0.72.0 NSE-equivalent batch ──
        ("ftp-banner-info", include_str!("../scripts/ftp-banner-info.rhai")),
        ("http-git-exposed", include_str!("../scripts/http-git-exposed.rhai")),
        ("http-robots", include_str!("../scripts/http-robots.rhai")),
        ("http-security-txt", include_str!("../scripts/http-security-txt.rhai")),
        ("http-server-tech", include_str!("../scripts/http-server-tech.rhai")),
        ("mysql-greeting", include_str!("../scripts/mysql-greeting.rhai")),
        ("rdp-exposed", include_str!("../scripts/rdp-exposed.rhai")),
        ("sip-options", include_str!("../scripts/sip-options.rhai")),
        ("smtp-banner", include_str!("../scripts/smtp-banner.rhai")),
        ("ssdp-upnp-info", include_str!("../scripts/ssdp-upnp-info.rhai")),
        // ── v0.73.0 batch: modern services (2020–2026) + web exposures ──
        ("ollama-exposed", include_str!("../scripts/ollama-exposed.rhai")),
        ("qdrant-exposed", include_str!("../scripts/qdrant-exposed.rhai")),
        ("meilisearch-exposed", include_str!("../scripts/meilisearch-exposed.rhai")),
        ("weaviate-exposed", include_str!("../scripts/weaviate-exposed.rhai")),
        ("typesense-exposed", include_str!("../scripts/typesense-exposed.rhai")),
        ("pocketbase-exposed", include_str!("../scripts/pocketbase-exposed.rhai")),
        ("supabase-exposed", include_str!("../scripts/supabase-exposed.rhai")),
        ("jellyfin-exposed", include_str!("../scripts/jellyfin-exposed.rhai")),
        ("immich-exposed", include_str!("../scripts/immich-exposed.rhai")),
        ("n8n-exposed", include_str!("../scripts/n8n-exposed.rhai")),
        ("uptime-kuma-exposed", include_str!("../scripts/uptime-kuma-exposed.rhai")),
        ("minio-console-exposed", include_str!("../scripts/minio-console-exposed.rhai")),
        ("seaweedfs-exposed", include_str!("../scripts/seaweedfs-exposed.rhai")),
        ("modern-redis-fork-info", include_str!("../scripts/modern-redis-fork-info.rhai")),
        ("redpanda-admin-exposed", include_str!("../scripts/redpanda-admin-exposed.rhai")),
        ("coolify-exposed", include_str!("../scripts/coolify-exposed.rhai")),
        ("traefik-dashboard-exposed", include_str!("../scripts/traefik-dashboard-exposed.rhai")),
        ("openobserve-exposed", include_str!("../scripts/openobserve-exposed.rhai")),
        ("signoz-exposed", include_str!("../scripts/signoz-exposed.rhai")),
        ("jaeger-ui-exposed", include_str!("../scripts/jaeger-ui-exposed.rhai")),
        ("loki-exposed", include_str!("../scripts/loki-exposed.rhai")),
        ("victoriametrics-exposed", include_str!("../scripts/victoriametrics-exposed.rhai")),
        ("node-exporter-exposed", include_str!("../scripts/node-exporter-exposed.rhai")),
        ("cadvisor-exposed", include_str!("../scripts/cadvisor-exposed.rhai")),
        ("grafana-alloy-exposed", include_str!("../scripts/grafana-alloy-exposed.rhai")),
        ("http-env-exposed", include_str!("../scripts/http-env-exposed.rhai")),
        ("http-open-dir", include_str!("../scripts/http-open-dir.rhai")),
        ("http-swagger-exposed", include_str!("../scripts/http-swagger-exposed.rhai")),
        ("http-actuator-exposed", include_str!("../scripts/http-actuator-exposed.rhai")),
        ("http-server-status", include_str!("../scripts/http-server-status.rhai")),
        ("http-laravel-debug", include_str!("../scripts/http-laravel-debug.rhai")),
        ("http-ds-store", include_str!("../scripts/http-ds-store.rhai")),
        ("http-adminer", include_str!("../scripts/http-adminer.rhai")),
        ("http-phpmyadmin", include_str!("../scripts/http-phpmyadmin.rhai")),
        ("http-wordpress-detect", include_str!("../scripts/http-wordpress-detect.rhai")),
        ("http-wp-user-enum", include_str!("../scripts/http-wp-user-enum.rhai")),
        ("http-nextjs-detect", include_str!("../scripts/http-nextjs-detect.rhai")),
        ("http-vite-dev", include_str!("../scripts/http-vite-dev.rhai")),
        ("clamav-clamd", include_str!("../scripts/clamav-clamd.rhai")),
        ("zookeeper-ruok", include_str!("../scripts/zookeeper-ruok.rhai")),
        ("nats-info", include_str!("../scripts/nats-info.rhai")),
        ("telnet-exposed", include_str!("../scripts/telnet-exposed.rhai")),
        ("rtsp-options", include_str!("../scripts/rtsp-options.rhai")),
        ("http-trace-enabled", include_str!("../scripts/http-trace-enabled.rhai")),
        ("sonarqube-exposed", include_str!("../scripts/sonarqube-exposed.rhai")),
        ("mongo-express-exposed", include_str!("../scripts/mongo-express-exposed.rhai")),
        ("arangodb-exposed", include_str!("../scripts/arangodb-exposed.rhai")),
        ("couchbase-exposed", include_str!("../scripts/couchbase-exposed.rhai")),
        ("jupyter-no-auth", include_str!("../scripts/jupyter-no-auth.rhai")),
        ("smtp-starttls-check", include_str!("../scripts/smtp-starttls-check.rhai")),
        ("http-xmlrpc-exposed", include_str!("../scripts/http-xmlrpc-exposed.rhai")),
        ("http-phpinfo", include_str!("../scripts/http-phpinfo.rhai")),
        ("docker-registry-exposed", include_str!("../scripts/docker-registry-exposed.rhai")),
        ("nacos-exposed", include_str!("../scripts/nacos-exposed.rhai")),
        ("activemq-openwire", include_str!("../scripts/activemq-openwire.rhai")),
        ("afp-exposed", include_str!("../scripts/afp-exposed.rhai")),
        ("amqp-rabbitmq", include_str!("../scripts/amqp-rabbitmq.rhai")),
        ("bacnet-exposed", include_str!("../scripts/bacnet-exposed.rhai")),
        ("bmc-redfish", include_str!("../scripts/bmc-redfish.rhai")),
        ("cassandra-exposed", include_str!("../scripts/cassandra-exposed.rhai")),
        ("chargen-service", include_str!("../scripts/chargen-service.rhai")),
        ("clickhouse-native", include_str!("../scripts/clickhouse-native.rhai")),
        ("coap-exposed", include_str!("../scripts/coap-exposed.rhai")),
        ("cockpit-exposed", include_str!("../scripts/cockpit-exposed.rhai")),
        ("cockroachdb-exposed", include_str!("../scripts/cockroachdb-exposed.rhai")),
        ("couchdb-native-exp", include_str!("../scripts/couchdb-native-exp.rhai")),
        ("cups-admin-exposed", include_str!("../scripts/cups-admin-exposed.rhai")),
        ("daytime-service", include_str!("../scripts/daytime-service.rhai")),
        ("db2-exposed", include_str!("../scripts/db2-exposed.rhai")),
        ("discard-service", include_str!("../scripts/discard-service.rhai")),
        ("dnp3-exposed", include_str!("../scripts/dnp3-exposed.rhai")),
        ("dot-exposed", include_str!("../scripts/dot-exposed.rhai")),
        ("echo-service", include_str!("../scripts/echo-service.rhai")),
        ("es-transport-exposed", include_str!("../scripts/es-transport-exposed.rhai")),
        ("ethernetip-exposed", include_str!("../scripts/ethernetip-exposed.rhai")),
        ("finger-exposed", include_str!("../scripts/finger-exposed.rhai")),
        ("firebird-exposed", include_str!("../scripts/firebird-exposed.rhai")),
        ("ftp-filezilla", include_str!("../scripts/ftp-filezilla.rhai")),
        ("ftp-microsoft", include_str!("../scripts/ftp-microsoft.rhai")),
        ("ftp-proftpd-detect", include_str!("../scripts/ftp-proftpd-detect.rhai")),
        ("ftp-pureftpd-detect", include_str!("../scripts/ftp-pureftpd-detect.rhai")),
        ("ftp-vsftpd-detect", include_str!("../scripts/ftp-vsftpd-detect.rhai")),
        ("git-daemon-exposed", include_str!("../scripts/git-daemon-exposed.rhai")),
        ("global-catalog-exp", include_str!("../scripts/global-catalog-exp.rhai")),
        ("grafana-3000-exposed", include_str!("../scripts/grafana-3000-exposed.rhai")),
        ("graylog-gelf-exposed", include_str!("../scripts/graylog-gelf-exposed.rhai")),
        ("hbase-master-exposed", include_str!("../scripts/hbase-master-exposed.rhai")),
        ("http-actuator-beans", include_str!("../scripts/http-actuator-beans.rhai")),
        ("http-actuator-loggers", include_str!("../scripts/http-actuator-loggers.rhai")),
        ("http-actuator-mappings", include_str!("../scripts/http-actuator-mappings.rhai")),
        ("http-airflow-detect", include_str!("../scripts/http-airflow-detect.rhai")),
        ("http-apidocs-v3", include_str!("../scripts/http-apidocs-v3.rhai")),
        ("http-app-properties", include_str!("../scripts/http-app-properties.rhai")),
        ("http-app-yml", include_str!("../scripts/http-app-yml.rhai")),
        ("http-apple-site-assoc", include_str!("../scripts/http-apple-site-assoc.rhai")),
        ("http-appsettings", include_str!("../scripts/http-appsettings.rhai")),
        ("http-artifactory", include_str!("../scripts/http-artifactory.rhai")),
        ("http-assetlinks", include_str!("../scripts/http-assetlinks.rhai")),
        ("http-aws-credentials", include_str!("../scripts/http-aws-credentials.rhai")),
        ("http-axis2-admin", include_str!("../scripts/http-axis2-admin.rhai")),
        ("http-bash-history", include_str!("../scripts/http-bash-history.rhai")),
        ("http-cacti-detect", include_str!("../scripts/http-cacti-detect.rhai")),
        ("http-citrix-detect", include_str!("../scripts/http-citrix-detect.rhai")),
        ("http-clientaccess", include_str!("../scripts/http-clientaccess.rhai")),
        ("http-coldfusion", include_str!("../scripts/http-coldfusion.rhai")),
        ("http-composer-json", include_str!("../scripts/http-composer-json.rhai")),
        ("http-consul-ui", include_str!("../scripts/http-consul-ui.rhai")),
        ("http-cpanel-detect", include_str!("../scripts/http-cpanel-detect.rhai")),
        ("http-crossdomain", include_str!("../scripts/http-crossdomain.rhai")),
        ("http-django-admin", include_str!("../scripts/http-django-admin.rhai")),
        ("http-dockerfile", include_str!("../scripts/http-dockerfile.rhai")),
        ("http-druid-console", include_str!("../scripts/http-druid-console.rhai")),
        ("http-drupal-detect", include_str!("../scripts/http-drupal-detect.rhai")),
        ("http-elastichead", include_str!("../scripts/http-elastichead.rhai")),
        ("http-elasticsearch-cat", include_str!("../scripts/http-elasticsearch-cat.rhai")),
        ("http-exchange-ews", include_str!("../scripts/http-exchange-ews.rhai")),
        ("http-flask-debug", include_str!("../scripts/http-flask-debug.rhai")),
        ("http-fortinet-detect", include_str!("../scripts/http-fortinet-detect.rhai")),
        ("http-git-config-file", include_str!("../scripts/http-git-config-file.rhai")),
        ("http-gitlab-detect", include_str!("../scripts/http-gitlab-detect.rhai")),
        ("http-graphql-playground", include_str!("../scripts/http-graphql-playground.rhai")),
        ("http-harbor-detect", include_str!("../scripts/http-harbor-detect.rhai")),
        ("http-hg-exposed", include_str!("../scripts/http-hg-exposed.rhai")),
        ("http-hystrix", include_str!("../scripts/http-hystrix.rhai")),
        ("http-idea-config", include_str!("../scripts/http-idea-config.rhai")),
        ("http-jboss-console", include_str!("../scripts/http-jboss-console.rhai")),
        ("http-jenkins-script", include_str!("../scripts/http-jenkins-script.rhai")),
        ("http-jolokia", include_str!("../scripts/http-jolokia.rhai")),
        ("http-joomla-detect", include_str!("../scripts/http-joomla-detect.rhai")),
        ("http-keycloak-detect", include_str!("../scripts/http-keycloak-detect.rhai")),
        ("http-magento-detect", include_str!("../scripts/http-magento-detect.rhai")),
        ("http-nagios-detect", include_str!("../scripts/http-nagios-detect.rhai")),
        ("http-netrc-exposed", include_str!("../scripts/http-netrc-exposed.rhai")),
        ("http-nexus-detect", include_str!("../scripts/http-nexus-detect.rhai")),
        ("http-npmrc", include_str!("../scripts/http-npmrc.rhai")),
        ("http-oidc-config", include_str!("../scripts/http-oidc-config.rhai")),
        ("http-owa-detect", include_str!("../scripts/http-owa-detect.rhai")),
        ("http-package-json", include_str!("../scripts/http-package-json.rhai")),
        ("http-plesk-detect", include_str!("../scripts/http-plesk-detect.rhai")),
        ("http-prometheus-fed", include_str!("../scripts/http-prometheus-fed.rhai")),
        ("http-pulse-vpn", include_str!("../scripts/http-pulse-vpn.rhai")),
        ("http-rancher-detect", include_str!("../scripts/http-rancher-detect.rhai")),
        ("http-sharepoint", include_str!("../scripts/http-sharepoint.rhai")),
        ("http-solr-admin", include_str!("../scripts/http-solr-admin.rhai")),
        ("http-spring-h2", include_str!("../scripts/http-spring-h2.rhai")),
        ("http-struts-devmode", include_str!("../scripts/http-struts-devmode.rhai")),
        ("http-struts-showcase", include_str!("../scripts/http-struts-showcase.rhai")),
        ("http-superset-detect", include_str!("../scripts/http-superset-detect.rhai")),
        ("http-svn-wcdb", include_str!("../scripts/http-svn-wcdb.rhai")),
        ("http-swagger-ui-html", include_str!("../scripts/http-swagger-ui-html.rhai")),
        ("http-tomcat-examples", include_str!("../scripts/http-tomcat-examples.rhai")),
        ("http-tomcat-manager", include_str!("../scripts/http-tomcat-manager.rhai")),
        ("http-vcenter-detect", include_str!("../scripts/http-vcenter-detect.rhai")),
        ("http-vscode-sftp", include_str!("../scripts/http-vscode-sftp.rhai")),
        ("http-webconfig", include_str!("../scripts/http-webconfig.rhai")),
        ("http-webinf-webxml", include_str!("../scripts/http-webinf-webxml.rhai")),
        ("http-weblogic-console", include_str!("../scripts/http-weblogic-console.rhai")),
        ("http-webmin-detect", include_str!("../scripts/http-webmin-detect.rhai")),
        ("http-wp-debug-log", include_str!("../scripts/http-wp-debug-log.rhai")),
        ("http-wp-login", include_str!("../scripts/http-wp-login.rhai")),
        ("http-wp-xmlrpc-pingback", include_str!("../scripts/http-wp-xmlrpc-pingback.rhai")),
        ("http-wso2-detect", include_str!("../scripts/http-wso2-detect.rhai")),
        ("http-zabbix-detect", include_str!("../scripts/http-zabbix-detect.rhai")),
        ("ident-service", include_str!("../scripts/ident-service.rhai")),
        ("iec104-exposed", include_str!("../scripts/iec104-exposed.rhai")),
        ("imap-courier", include_str!("../scripts/imap-courier.rhai")),
        ("imap-dovecot", include_str!("../scripts/imap-dovecot.rhai")),
        ("ipp-cups-exposed", include_str!("../scripts/ipp-cups-exposed.rhai")),
        ("irc-ngircd", include_str!("../scripts/irc-ngircd.rhai")),
        ("irc-unrealircd", include_str!("../scripts/irc-unrealircd.rhai")),
        ("isakmp-exposed", include_str!("../scripts/isakmp-exposed.rhai")),
        ("iscsi-exposed", include_str!("../scripts/iscsi-exposed.rhai")),
        ("jetdirect-exposed", include_str!("../scripts/jetdirect-exposed.rhai")),
        ("kerberos-exposed", include_str!("../scripts/kerberos-exposed.rhai")),
        ("kibana-5601-exposed", include_str!("../scripts/kibana-5601-exposed.rhai")),
        ("l2tp-exposed", include_str!("../scripts/l2tp-exposed.rhai")),
        ("ldaps-exposed", include_str!("../scripts/ldaps-exposed.rhai")),
        ("logstash-beats-exp", include_str!("../scripts/logstash-beats-exp.rhai")),
        ("lpd-exposed", include_str!("../scripts/lpd-exposed.rhai")),
        ("modbus-exposed", include_str!("../scripts/modbus-exposed.rhai")),
        ("mongodb-banner", include_str!("../scripts/mongodb-banner.rhai")),
        ("mqtt-mosquitto", include_str!("../scripts/mqtt-mosquitto.rhai")),
        ("msrpc-epmap-exposed", include_str!("../scripts/msrpc-epmap-exposed.rhai")),
        ("mysql-mariadb", include_str!("../scripts/mysql-mariadb.rhai")),
        ("mysql-version-bnr", include_str!("../scripts/mysql-version-bnr.rhai")),
        ("netbios-dgram-exp", include_str!("../scripts/netbios-dgram-exp.rhai")),
        ("netbios-name-svc", include_str!("../scripts/netbios-name-svc.rhai")),
        ("niagara-fox-exposed", include_str!("../scripts/niagara-fox-exposed.rhai")),
        ("nrpe-exposed", include_str!("../scripts/nrpe-exposed.rhai")),
        ("nsq-exposed", include_str!("../scripts/nsq-exposed.rhai")),
        ("ntp-banner-detect", include_str!("../scripts/ntp-banner-detect.rhai")),
        ("openvpn-exposed", include_str!("../scripts/openvpn-exposed.rhai")),
        ("oracle-tns-exposed", include_str!("../scripts/oracle-tns-exposed.rhai")),
        ("pcanywhere-exposed", include_str!("../scripts/pcanywhere-exposed.rhai")),
        ("pop3-dovecot", include_str!("../scripts/pop3-dovecot.rhai")),
        ("portmap-service", include_str!("../scripts/portmap-service.rhai")),
        ("postgres-banner", include_str!("../scripts/postgres-banner.rhai")),
        ("pptp-exposed", include_str!("../scripts/pptp-exposed.rhai")),
        ("profinet-exposed", include_str!("../scripts/profinet-exposed.rhai")),
        ("proxmox-exposed", include_str!("../scripts/proxmox-exposed.rhai")),
        ("pulsar-exposed", include_str!("../scripts/pulsar-exposed.rhai")),
        ("rdp-banner-detect", include_str!("../scripts/rdp-banner-detect.rhai")),
        ("rdp-gateway-exposed", include_str!("../scripts/rdp-gateway-exposed.rhai")),
        ("redis-cluster-bus", include_str!("../scripts/redis-cluster-bus.rhai")),
        ("redis-sentinel-exp", include_str!("../scripts/redis-sentinel-exp.rhai")),
        ("redis-version-bnr", include_str!("../scripts/redis-version-bnr.rhai")),
        ("rethinkdb-exposed", include_str!("../scripts/rethinkdb-exposed.rhai")),
        ("rexec-service", include_str!("../scripts/rexec-service.rhai")),
        ("rlogin-service", include_str!("../scripts/rlogin-service.rhai")),
        ("rsh-service", include_str!("../scripts/rsh-service.rhai")),
        ("s7comm-exposed", include_str!("../scripts/s7comm-exposed.rhai")),
        ("sip-asterisk", include_str!("../scripts/sip-asterisk.rhai")),
        ("sip-freeswitch", include_str!("../scripts/sip-freeswitch.rhai")),
        ("sip-tls-exposed", include_str!("../scripts/sip-tls-exposed.rhai")),
        ("smtp-exchange-bnr", include_str!("../scripts/smtp-exchange-bnr.rhai")),
        ("smtp-exim-detect", include_str!("../scripts/smtp-exim-detect.rhai")),
        ("smtp-open-helo", include_str!("../scripts/smtp-open-helo.rhai")),
        ("smtp-postfix", include_str!("../scripts/smtp-postfix.rhai")),
        ("smtp-sendmail", include_str!("../scripts/smtp-sendmail.rhai")),
        ("snmptrap-service", include_str!("../scripts/snmptrap-service.rhai")),
        ("splunkd-mgmt-exposed", include_str!("../scripts/splunkd-mgmt-exposed.rhai")),
        ("ssh-cisco-detect", include_str!("../scripts/ssh-cisco-detect.rhai")),
        ("ssh-dropbear-detect", include_str!("../scripts/ssh-dropbear-detect.rhai")),
        ("ssh-huawei-detect", include_str!("../scripts/ssh-huawei-detect.rhai")),
        ("ssh-libssh", include_str!("../scripts/ssh-libssh.rhai")),
        ("ssh-mikrotik-detect", include_str!("../scripts/ssh-mikrotik-detect.rhai")),
        ("ssh-paramiko", include_str!("../scripts/ssh-paramiko.rhai")),
        ("svn-exposed", include_str!("../scripts/svn-exposed.rhai")),
        ("telnet-busybox", include_str!("../scripts/telnet-busybox.rhai")),
        ("telnet-cisco-detect", include_str!("../scripts/telnet-cisco-detect.rhai")),
        ("telnet-linux-login", include_str!("../scripts/telnet-linux-login.rhai")),
        ("tftp-service", include_str!("../scripts/tftp-service.rhai")),
        ("upnp-exposed", include_str!("../scripts/upnp-exposed.rhai")),
        ("vmware-authd", include_str!("../scripts/vmware-authd.rhai")),
        ("vmware-vsphere-8443", include_str!("../scripts/vmware-vsphere-8443.rhai")),
        ("vnc-http-exposed", include_str!("../scripts/vnc-http-exposed.rhai")),
        ("vnc-version-bnr", include_str!("../scripts/vnc-version-bnr.rhai")),
        ("winbox-exposed", include_str!("../scripts/winbox-exposed.rhai")),
        ("winrm-http-exposed", include_str!("../scripts/winrm-http-exposed.rhai")),
        ("winrm-https-exposed", include_str!("../scripts/winrm-https-exposed.rhai")),
        ("x11-6001-exposed", include_str!("../scripts/x11-6001-exposed.rhai")),
        ("x11-open-detect", include_str!("../scripts/x11-open-detect.rhai")),
        ("zabbix-agent-exposed", include_str!("../scripts/zabbix-agent-exposed.rhai")),
        ("zeromq-exposed", include_str!("../scripts/zeromq-exposed.rhai")),
        ("http-phpmyadmin-detect", include_str!("../scripts/http-phpmyadmin-detect.rhai")),
        ("http-adminer-detect", include_str!("../scripts/http-adminer-detect.rhai")),
        ("http-grafana-login", include_str!("../scripts/http-grafana-login.rhai")),
        ("http-kibana-app", include_str!("../scripts/http-kibana-app.rhai")),
        ("http-rundeck-detect", include_str!("../scripts/http-rundeck-detect.rhai")),
        ("http-artifactory-detect", include_str!("../scripts/http-artifactory-detect.rhai")),
        ("http-sonarqube-detect", include_str!("../scripts/http-sonarqube-detect.rhai")),
        ("http-confluence-detect", include_str!("../scripts/http-confluence-detect.rhai")),
        ("http-jira-detect", include_str!("../scripts/http-jira-detect.rhai")),
        ("http-bamboo-detect", include_str!("../scripts/http-bamboo-detect.rhai")),
        ("http-bitbucket-detect", include_str!("../scripts/http-bitbucket-detect.rhai")),
        ("http-teamcity-detect", include_str!("../scripts/http-teamcity-detect.rhai")),
        ("http-gocd-detect", include_str!("../scripts/http-gocd-detect.rhai")),
        ("http-nomad-detect", include_str!("../scripts/http-nomad-detect.rhai")),
        ("http-traefik-dashboard", include_str!("../scripts/http-traefik-dashboard.rhai")),
        ("http-haproxy-stats", include_str!("../scripts/http-haproxy-stats.rhai")),
        ("http-librenms-detect", include_str!("../scripts/http-librenms-detect.rhai")),
        ("http-netdata-detect", include_str!("../scripts/http-netdata-detect.rhai")),
        ("http-cockpit-detect", include_str!("../scripts/http-cockpit-detect.rhai")),
        ("http-ispconfig-detect", include_str!("../scripts/http-ispconfig-detect.rhai")),
        ("http-directadmin-detect", include_str!("../scripts/http-directadmin-detect.rhai")),
        ("http-virtualmin-detect", include_str!("../scripts/http-virtualmin-detect.rhai")),
        ("http-phpinfo-exposed", include_str!("../scripts/http-phpinfo-exposed.rhai")),
        ("http-prestashop-detect", include_str!("../scripts/http-prestashop-detect.rhai")),
        ("http-opencart-detect", include_str!("../scripts/http-opencart-detect.rhai")),
        ("http-moodle-detect", include_str!("../scripts/http-moodle-detect.rhai")),
        ("http-mediawiki-detect", include_str!("../scripts/http-mediawiki-detect.rhai")),
        ("http-dokuwiki-detect", include_str!("../scripts/http-dokuwiki-detect.rhai")),
        ("http-nextcloud-detect", include_str!("../scripts/http-nextcloud-detect.rhai")),
        ("http-owncloud-detect", include_str!("../scripts/http-owncloud-detect.rhai")),
        ("http-seafile-detect", include_str!("../scripts/http-seafile-detect.rhai")),
        ("http-rocketchat-detect", include_str!("../scripts/http-rocketchat-detect.rhai")),
        ("http-mattermost-detect", include_str!("../scripts/http-mattermost-detect.rhai")),
        ("http-discourse-detect", include_str!("../scripts/http-discourse-detect.rhai")),
        ("http-phpbb-detect", include_str!("../scripts/http-phpbb-detect.rhai")),
        ("http-roundcube-detect", include_str!("../scripts/http-roundcube-detect.rhai")),
        ("http-horde-detect", include_str!("../scripts/http-horde-detect.rhai")),
        ("http-zimbra-detect", include_str!("../scripts/http-zimbra-detect.rhai")),
        ("http-pfsense-detect", include_str!("../scripts/http-pfsense-detect.rhai")),
        ("http-opnsense-detect", include_str!("../scripts/http-opnsense-detect.rhai")),
        ("http-mikrotik-webfig", include_str!("../scripts/http-mikrotik-webfig.rhai")),
        ("http-unifi-detect", include_str!("../scripts/http-unifi-detect.rhai")),
        ("http-synology-dsm", include_str!("../scripts/http-synology-dsm.rhai")),
        ("http-qnap-detect", include_str!("../scripts/http-qnap-detect.rhai")),
        ("http-truenas-detect", include_str!("../scripts/http-truenas-detect.rhai")),
        ("http-proxmox-detect", include_str!("../scripts/http-proxmox-detect.rhai")),
        ("http-minio-console", include_str!("../scripts/http-minio-console.rhai")),
        ("http-vault-ui", include_str!("../scripts/http-vault-ui.rhai")),
        ("http-nacos-detect", include_str!("../scripts/http-nacos-detect.rhai")),
        ("http-swagger-ui-detect", include_str!("../scripts/http-swagger-ui-detect.rhai")),
        ("http-graphiql-detect", include_str!("../scripts/http-graphiql-detect.rhai")),
        ("http-prometheus-ui", include_str!("../scripts/http-prometheus-ui.rhai")),
        ("http-alertmanager-ui", include_str!("../scripts/http-alertmanager-ui.rhai")),
        ("http-jaeger-ui", include_str!("../scripts/http-jaeger-ui.rhai")),
        ("http-argocd-detect", include_str!("../scripts/http-argocd-detect.rhai")),
        ("http-vmware-vcenter", include_str!("../scripts/http-vmware-vcenter.rhai")),
        ("http-citrix-adc", include_str!("../scripts/http-citrix-adc.rhai")),
        ("http-f5-bigip", include_str!("../scripts/http-f5-bigip.rhai")),
        ("http-paloalto-gp", include_str!("../scripts/http-paloalto-gp.rhai")),
        ("http-sonicwall-detect", include_str!("../scripts/http-sonicwall-detect.rhai")),
        ("http-hikvision-detect", include_str!("../scripts/http-hikvision-detect.rhai")),
        ("http-dahua-detect", include_str!("../scripts/http-dahua-detect.rhai")),
        ("http-axis-camera", include_str!("../scripts/http-axis-camera.rhai")),
        ("http-metabase-detect", include_str!("../scripts/http-metabase-detect.rhai")),
        ("http-redash-detect", include_str!("../scripts/http-redash-detect.rhai")),
        ("http-n8n-detect", include_str!("../scripts/http-n8n-detect.rhai")),
        ("http-nodered-detect", include_str!("../scripts/http-nodered-detect.rhai")),
        ("http-homeassistant-detect", include_str!("../scripts/http-homeassistant-detect.rhai")),
        ("http-openhab-detect", include_str!("../scripts/http-openhab-detect.rhai")),
        ("http-pihole-admin", include_str!("../scripts/http-pihole-admin.rhai")),
        ("http-observium-detect", include_str!("../scripts/http-observium-detect.rhai")),
        ("http-zoneminder-detect", include_str!("../scripts/http-zoneminder-detect.rhai")),
        ("http-emby-detect", include_str!("../scripts/http-emby-detect.rhai")),
        ("http-jellyfin-detect", include_str!("../scripts/http-jellyfin-detect.rhai")),
        ("http-plex-detect", include_str!("../scripts/http-plex-detect.rhai")),
        ("http-sonarr-detect", include_str!("../scripts/http-sonarr-detect.rhai")),
        ("http-radarr-detect", include_str!("../scripts/http-radarr-detect.rhai")),
        ("http-transmission-rpc", include_str!("../scripts/http-transmission-rpc.rhai")),
        ("http-qbittorrent-detect", include_str!("../scripts/http-qbittorrent-detect.rhai")),
        ("http-sabnzbd-detect", include_str!("../scripts/http-sabnzbd-detect.rhai")),
        ("http-gitea-detect", include_str!("../scripts/http-gitea-detect.rhai")),
        ("http-gogs-detect", include_str!("../scripts/http-gogs-detect.rhai")),
        ("http-woodpecker-ci", include_str!("../scripts/http-woodpecker-ci.rhai")),
        ("http-codeserver-detect", include_str!("../scripts/http-codeserver-detect.rhai")),
        ("http-jupyter-detect", include_str!("../scripts/http-jupyter-detect.rhai")),
        ("http-jupyterhub-detect", include_str!("../scripts/http-jupyterhub-detect.rhai")),
        ("http-rstudio-detect", include_str!("../scripts/http-rstudio-detect.rhai")),
        ("http-zeppelin-detect", include_str!("../scripts/http-zeppelin-detect.rhai")),
        ("http-mlflow-detect", include_str!("../scripts/http-mlflow-detect.rhai")),
        ("http-ray-dashboard", include_str!("../scripts/http-ray-dashboard.rhai")),
        ("http-nifi-detect", include_str!("../scripts/http-nifi-detect.rhai")),
        ("http-airflow-login", include_str!("../scripts/http-airflow-login.rhai")),
        ("http-camunda-detect", include_str!("../scripts/http-camunda-detect.rhai")),
        ("http-keycloak-admin", include_str!("../scripts/http-keycloak-admin.rhai")),
        ("http-authentik-detect", include_str!("../scripts/http-authentik-detect.rhai")),
        ("http-authelia-detect", include_str!("../scripts/http-authelia-detect.rhai")),
        ("http-casdoor-detect", include_str!("../scripts/http-casdoor-detect.rhai")),
        ("http-zitadel-detect", include_str!("../scripts/http-zitadel-detect.rhai")),
        ("http-wekan-detect", include_str!("../scripts/http-wekan-detect.rhai")),
        ("http-focalboard-detect", include_str!("../scripts/http-focalboard-detect.rhai")),
        ("http-vikunja-detect", include_str!("../scripts/http-vikunja-detect.rhai")),
        ("http-bookstack-detect", include_str!("../scripts/http-bookstack-detect.rhai")),
        ("http-wikijs-detect", include_str!("../scripts/http-wikijs-detect.rhai")),
        ("http-outline-detect", include_str!("../scripts/http-outline-detect.rhai")),
        ("http-paperless-detect", include_str!("../scripts/http-paperless-detect.rhai")),
        ("http-vaultwarden-detect", include_str!("../scripts/http-vaultwarden-detect.rhai")),
        ("http-bitwarden-detect", include_str!("../scripts/http-bitwarden-detect.rhai")),
        ("http-firefly-detect", include_str!("../scripts/http-firefly-detect.rhai")),
        ("http-grocy-detect", include_str!("../scripts/http-grocy-detect.rhai")),
        ("http-uptime-kuma", include_str!("../scripts/http-uptime-kuma.rhai")),
        ("http-statping-detect", include_str!("../scripts/http-statping-detect.rhai")),
        ("http-healthchecks-detect", include_str!("../scripts/http-healthchecks-detect.rhai")),
        ("http-gotify-detect", include_str!("../scripts/http-gotify-detect.rhai")),
        ("http-ntfy-detect", include_str!("../scripts/http-ntfy-detect.rhai")),
        ("http-changedetection-detect", include_str!("../scripts/http-changedetection-detect.rhai")),
        ("ssh-libssh-banner", include_str!("../scripts/ssh-libssh-banner.rhai")),
        ("ssh-paramiko-banner", include_str!("../scripts/ssh-paramiko-banner.rhai")),
        ("ssh-cisco-banner", include_str!("../scripts/ssh-cisco-banner.rhai")),
        ("ssh-mikrotik-banner", include_str!("../scripts/ssh-mikrotik-banner.rhai")),
        ("ssh-tectia-banner", include_str!("../scripts/ssh-tectia-banner.rhai")),
        ("ssh-bitvise-banner", include_str!("../scripts/ssh-bitvise-banner.rhai")),
        ("ssh-gitlab-shell-banner", include_str!("../scripts/ssh-gitlab-shell-banner.rhai")),
        ("ftp-filezilla-banner", include_str!("../scripts/ftp-filezilla-banner.rhai")),
        ("ftp-msftpd-banner", include_str!("../scripts/ftp-msftpd-banner.rhai")),
        ("ftp-servu-banner", include_str!("../scripts/ftp-servu-banner.rhai")),
        ("ftp-bftpd-banner", include_str!("../scripts/ftp-bftpd-banner.rhai")),
        ("ftp-pyftpdlib-banner", include_str!("../scripts/ftp-pyftpdlib-banner.rhai")),
        ("smtp-postfix-banner", include_str!("../scripts/smtp-postfix-banner.rhai")),
        ("smtp-exim-banner", include_str!("../scripts/smtp-exim-banner.rhai")),
        ("smtp-sendmail-banner", include_str!("../scripts/smtp-sendmail-banner.rhai")),
        ("smtp-exchange-banner", include_str!("../scripts/smtp-exchange-banner.rhai")),
        ("smtp-opensmtpd-banner", include_str!("../scripts/smtp-opensmtpd-banner.rhai")),
        ("smtp-haraka-banner", include_str!("../scripts/smtp-haraka-banner.rhai")),
        ("smtp-submission-postfix", include_str!("../scripts/smtp-submission-postfix.rhai")),
        ("imap-dovecot-banner", include_str!("../scripts/imap-dovecot-banner.rhai")),
        ("imap-courier-banner", include_str!("../scripts/imap-courier-banner.rhai")),
        ("imap-cyrus-banner", include_str!("../scripts/imap-cyrus-banner.rhai")),
        ("imap-exchange-banner", include_str!("../scripts/imap-exchange-banner.rhai")),
        ("pop3-dovecot-banner", include_str!("../scripts/pop3-dovecot-banner.rhai")),
        ("pop3-courier-banner", include_str!("../scripts/pop3-courier-banner.rhai")),
        ("pop3-qpopper-banner", include_str!("../scripts/pop3-qpopper-banner.rhai")),
        ("dns-bind-banner", include_str!("../scripts/dns-bind-banner.rhai")),
        ("dns-powerdns-banner", include_str!("../scripts/dns-powerdns-banner.rhai")),
        ("dns-unbound-banner", include_str!("../scripts/dns-unbound-banner.rhai")),
        ("dns-knot-banner", include_str!("../scripts/dns-knot-banner.rhai")),
        ("dns-nsd-banner", include_str!("../scripts/dns-nsd-banner.rhai")),
        ("dns-coredns-banner", include_str!("../scripts/dns-coredns-banner.rhai")),
        ("telnet-cisco-banner", include_str!("../scripts/telnet-cisco-banner.rhai")),
        ("telnet-linux-banner", include_str!("../scripts/telnet-linux-banner.rhai")),
        ("telnet-busybox-banner", include_str!("../scripts/telnet-busybox-banner.rhai")),
        ("telnet-hp-banner", include_str!("../scripts/telnet-hp-banner.rhai")),
        ("db-mariadb-banner", include_str!("../scripts/db-mariadb-banner.rhai")),
        ("db-percona-banner", include_str!("../scripts/db-percona-banner.rhai")),
        ("db-postgres-banner", include_str!("../scripts/db-postgres-banner.rhai")),
        ("db-mongodb-banner", include_str!("../scripts/db-mongodb-banner.rhai")),
        ("db-redis-banner", include_str!("../scripts/db-redis-banner.rhai")),
        ("db-memcached-banner", include_str!("../scripts/db-memcached-banner.rhai")),
        ("db-cassandra-banner", include_str!("../scripts/db-cassandra-banner.rhai")),
        ("db-couchdb-banner", include_str!("../scripts/db-couchdb-banner.rhai")),
        ("db-influxdb-banner", include_str!("../scripts/db-influxdb-banner.rhai")),
        ("db-elasticsearch-banner", include_str!("../scripts/db-elasticsearch-banner.rhai")),
        ("db-oracle-tns-banner", include_str!("../scripts/db-oracle-tns-banner.rhai")),
        ("db-mssql-banner", include_str!("../scripts/db-mssql-banner.rhai")),
        ("db-db2-banner", include_str!("../scripts/db-db2-banner.rhai")),
        ("db-cockroach-banner", include_str!("../scripts/db-cockroach-banner.rhai")),
        ("db-neo4j-banner", include_str!("../scripts/db-neo4j-banner.rhai")),
        ("db-arangodb-banner", include_str!("../scripts/db-arangodb-banner.rhai")),
        ("db-rethinkdb-banner", include_str!("../scripts/db-rethinkdb-banner.rhai")),
        ("db-clickhouse-native", include_str!("../scripts/db-clickhouse-native.rhai")),
        ("ldap-openldap-banner", include_str!("../scripts/ldap-openldap-banner.rhai")),
        ("ldap-ad-banner", include_str!("../scripts/ldap-ad-banner.rhai")),
        ("rdp-banner-info", include_str!("../scripts/rdp-banner-info.rhai")),
        ("vnc-realvnc-banner", include_str!("../scripts/vnc-realvnc-banner.rhai")),
        ("vnc-tightvnc-banner", include_str!("../scripts/vnc-tightvnc-banner.rhai")),
        ("vnc-tigervnc-banner", include_str!("../scripts/vnc-tigervnc-banner.rhai")),
        ("ntp-banner-info", include_str!("../scripts/ntp-banner-info.rhai")),
        ("sip-asterisk-banner", include_str!("../scripts/sip-asterisk-banner.rhai")),
        ("sip-freeswitch-banner", include_str!("../scripts/sip-freeswitch-banner.rhai")),
        ("sip-kamailio-banner", include_str!("../scripts/sip-kamailio-banner.rhai")),
        ("mqtt-mosquitto-banner", include_str!("../scripts/mqtt-mosquitto-banner.rhai")),
        ("amqp-rabbitmq-banner", include_str!("../scripts/amqp-rabbitmq-banner.rhai")),
        ("amqp-activemq-banner", include_str!("../scripts/amqp-activemq-banner.rhai")),
        ("nats-banner-info", include_str!("../scripts/nats-banner-info.rhai")),
        ("kafka-banner-info", include_str!("../scripts/kafka-banner-info.rhai")),
        ("zookeeper-banner-info", include_str!("../scripts/zookeeper-banner-info.rhai")),
        ("rpcbind-banner-info", include_str!("../scripts/rpcbind-banner-info.rhai")),
        ("rsync-banner-info", include_str!("../scripts/rsync-banner-info.rhai")),
        ("x11-banner-info", include_str!("../scripts/x11-banner-info.rhai")),
        ("irc-ircd-banner", include_str!("../scripts/irc-ircd-banner.rhai")),
        ("irc-unrealircd-banner", include_str!("../scripts/irc-unrealircd-banner.rhai")),
        ("xmpp-ejabberd-banner", include_str!("../scripts/xmpp-ejabberd-banner.rhai")),
        ("xmpp-prosody-banner", include_str!("../scripts/xmpp-prosody-banner.rhai")),
        ("http-apache-banner", include_str!("../scripts/http-apache-banner.rhai")),
        ("http-nginx-banner", include_str!("../scripts/http-nginx-banner.rhai")),
        ("http-iis-banner", include_str!("../scripts/http-iis-banner.rhai")),
        ("http-lighttpd-banner", include_str!("../scripts/http-lighttpd-banner.rhai")),
        ("http-caddy-banner", include_str!("../scripts/http-caddy-banner.rhai")),
        ("http-openresty-banner", include_str!("../scripts/http-openresty-banner.rhai")),
        ("http-tomcat-banner", include_str!("../scripts/http-tomcat-banner.rhai")),
        ("http-jetty-banner", include_str!("../scripts/http-jetty-banner.rhai")),
        ("http-gunicorn-banner", include_str!("../scripts/http-gunicorn-banner.rhai")),
        ("http-uvicorn-banner", include_str!("../scripts/http-uvicorn-banner.rhai")),
        ("http-kestrel-banner", include_str!("../scripts/http-kestrel-banner.rhai")),
        ("http-werkzeug-banner", include_str!("../scripts/http-werkzeug-banner.rhai")),
        ("coap-banner-info", include_str!("../scripts/coap-banner-info.rhai")),
        ("modbus-banner-info", include_str!("../scripts/modbus-banner-info.rhai")),
        ("bacnet-banner-info", include_str!("../scripts/bacnet-banner-info.rhai")),
        ("s7-banner-info", include_str!("../scripts/s7-banner-info.rhai")),
        ("dnp3-banner-info", include_str!("../scripts/dnp3-banner-info.rhai")),
        ("ethernetip-banner-info", include_str!("../scripts/ethernetip-banner-info.rhai")),
        ("iec104-banner-info", include_str!("../scripts/iec104-banner-info.rhai")),
        ("pjl-printer-banner", include_str!("../scripts/pjl-printer-banner.rhai")),
        ("ipp-printer-banner", include_str!("../scripts/ipp-printer-banner.rhai")),
        ("winrm-banner-info", include_str!("../scripts/winrm-banner-info.rhai")),
        ("docker-registry-banner", include_str!("../scripts/docker-registry-banner.rhai")),
        ("git-daemon-banner", include_str!("../scripts/git-daemon-banner.rhai")),
        ("svn-banner-info", include_str!("../scripts/svn-banner-info.rhai")),
        ("mumble-banner-info", include_str!("../scripts/mumble-banner-info.rhai")),
        ("teamspeak-banner-info", include_str!("../scripts/teamspeak-banner-info.rhai")),
        ("minecraft-banner-info", include_str!("../scripts/minecraft-banner-info.rhai")),
        ("rtsp-banner-info", include_str!("../scripts/rtsp-banner-info.rhai")),
        ("srt-banner-info", include_str!("../scripts/srt-banner-info.rhai")),
        ("sphinx-banner-info", include_str!("../scripts/sphinx-banner-info.rhai")),
        ("riak-banner-info", include_str!("../scripts/riak-banner-info.rhai")),
        ("scylla-banner-info", include_str!("../scripts/scylla-banner-info.rhai")),
        ("tarantool-banner-info", include_str!("../scripts/tarantool-banner-info.rhai")),
        ("aerospike-banner-info", include_str!("../scripts/aerospike-banner-info.rhai")),
        ("vertica-banner-info", include_str!("../scripts/vertica-banner-info.rhai")),
        ("greenplum-banner-info", include_str!("../scripts/greenplum-banner-info.rhai")),
        ("timescaledb-banner", include_str!("../scripts/timescaledb-banner.rhai")),
        ("questdb-banner-info", include_str!("../scripts/questdb-banner-info.rhai")),
        ("victoriametrics-banner", include_str!("../scripts/victoriametrics-banner.rhai")),
        ("http-typo3-detect", include_str!("../scripts/http-typo3-detect.rhai")),
        ("http-craftcms-detect", include_str!("../scripts/http-craftcms-detect.rhai")),
        ("http-strapi-detect", include_str!("../scripts/http-strapi-detect.rhai")),
        ("http-directus-detect", include_str!("../scripts/http-directus-detect.rhai")),
        ("http-ghost-admin", include_str!("../scripts/http-ghost-admin.rhai")),
        ("http-matomo-detect", include_str!("../scripts/http-matomo-detect.rhai")),
        ("http-plausible-detect", include_str!("../scripts/http-plausible-detect.rhai")),
        ("http-umami-detect", include_str!("../scripts/http-umami-detect.rhai")),
        ("http-posthog-detect", include_str!("../scripts/http-posthog-detect.rhai")),
        ("http-openproject-detect", include_str!("../scripts/http-openproject-detect.rhai")),
        ("http-taiga-detect", include_str!("../scripts/http-taiga-detect.rhai")),
        ("http-redmine-detect", include_str!("../scripts/http-redmine-detect.rhai")),
        ("http-kanboard-detect", include_str!("../scripts/http-kanboard-detect.rhai")),
        ("http-planka-detect", include_str!("../scripts/http-planka-detect.rhai")),
        ("http-kimai-detect", include_str!("../scripts/http-kimai-detect.rhai")),
        ("http-invoiceninja-detect", include_str!("../scripts/http-invoiceninja-detect.rhai")),
        ("http-akaunting-detect", include_str!("../scripts/http-akaunting-detect.rhai")),
        ("http-monica-detect", include_str!("../scripts/http-monica-detect.rhai")),
        ("http-snipeit-detect", include_str!("../scripts/http-snipeit-detect.rhai")),
        ("http-listmonk-detect", include_str!("../scripts/http-listmonk-detect.rhai")),
        ("http-mautic-detect", include_str!("../scripts/http-mautic-detect.rhai")),
        ("http-wallabag-detect", include_str!("../scripts/http-wallabag-detect.rhai")),
        ("http-freshrss-detect", include_str!("../scripts/http-freshrss-detect.rhai")),
        ("http-miniflux-detect", include_str!("../scripts/http-miniflux-detect.rhai")),
        ("http-searxng-detect", include_str!("../scripts/http-searxng-detect.rhai")),
        ("http-invidious-detect", include_str!("../scripts/http-invidious-detect.rhai")),
        ("http-filebrowser-detect", include_str!("../scripts/http-filebrowser-detect.rhai")),
        ("http-filestash-detect", include_str!("../scripts/http-filestash-detect.rhai")),
        ("http-pydio-detect", include_str!("../scripts/http-pydio-detect.rhai")),
        ("http-photoprism-detect", include_str!("../scripts/http-photoprism-detect.rhai")),
        ("http-immich-detect", include_str!("../scripts/http-immich-detect.rhai")),
        ("http-stirlingpdf-detect", include_str!("../scripts/http-stirlingpdf-detect.rhai")),
        ("http-cryptpad-detect", include_str!("../scripts/http-cryptpad-detect.rhai")),
        ("http-etherpad-detect", include_str!("../scripts/http-etherpad-detect.rhai")),
        ("http-hedgedoc-detect", include_str!("../scripts/http-hedgedoc-detect.rhai")),
        ("http-trilium-detect", include_str!("../scripts/http-trilium-detect.rhai")),
        ("http-memos-detect", include_str!("../scripts/http-memos-detect.rhai")),
        ("http-excalidraw-detect", include_str!("../scripts/http-excalidraw-detect.rhai")),
        ("http-drawio-detect", include_str!("../scripts/http-drawio-detect.rhai")),
        ("http-penpot-detect", include_str!("../scripts/http-penpot-detect.rhai")),
        ("http-plane-detect", include_str!("../scripts/http-plane-detect.rhai")),
        ("http-appsmith-detect", include_str!("../scripts/http-appsmith-detect.rhai")),
        ("http-budibase-detect", include_str!("../scripts/http-budibase-detect.rhai")),
        ("http-tooljet-detect", include_str!("../scripts/http-tooljet-detect.rhai")),
        ("http-nocodb-detect", include_str!("../scripts/http-nocodb-detect.rhai")),
        ("http-baserow-detect", include_str!("../scripts/http-baserow-detect.rhai")),
        ("http-grist-detect", include_str!("../scripts/http-grist-detect.rhai")),
        ("http-formbricks-detect", include_str!("../scripts/http-formbricks-detect.rhai")),
        ("http-uptrace-detect", include_str!("../scripts/http-uptrace-detect.rhai")),
        ("http-signoz-detect", include_str!("../scripts/http-signoz-detect.rhai")),
        ("http-sentry-detect", include_str!("../scripts/http-sentry-detect.rhai")),
        ("http-glitchtip-detect", include_str!("../scripts/http-glitchtip-detect.rhai")),
        ("http-coolify-detect", include_str!("../scripts/http-coolify-detect.rhai")),
        ("http-dokploy-detect", include_str!("../scripts/http-dokploy-detect.rhai")),
        ("http-caprover-detect", include_str!("../scripts/http-caprover-detect.rhai")),
        ("http-yacht-detect", include_str!("../scripts/http-yacht-detect.rhai")),
        ("http-dockge-detect", include_str!("../scripts/http-dockge-detect.rhai")),
        ("http-whatsupdocker-detect", include_str!("../scripts/http-whatsupdocker-detect.rhai")),
        ("http-watchtower-detect", include_str!("../scripts/http-watchtower-detect.rhai")),
        ("http-semaphore-detect", include_str!("../scripts/http-semaphore-detect.rhai")),
        ("http-rundeck-login", include_str!("../scripts/http-rundeck-login.rhai")),
        ("http-awx-detect", include_str!("../scripts/http-awx-detect.rhai")),
        ("http-foreman-detect", include_str!("../scripts/http-foreman-detect.rhai")),
        ("http-cobbler-detect", include_str!("../scripts/http-cobbler-detect.rhai")),
        ("http-netbox-detect", include_str!("../scripts/http-netbox-detect.rhai")),
        ("http-nautobot-detect", include_str!("../scripts/http-nautobot-detect.rhai")),
        ("http-phpipam-detect", include_str!("../scripts/http-phpipam-detect.rhai")),
        ("http-librecmc-detect", include_str!("../scripts/http-librecmc-detect.rhai")),
    ]
}

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
static SCRIPT_TRACE: AtomicBool = AtomicBool::new(false);

// ── 1.6 per-script wall-clock timeout + parallelism config ────────────────
static SCRIPT_TIMEOUT_MS: AtomicU64 = AtomicU64::new(30_000); // --script-timeout, default 30s
static SCRIPT_CONCURRENCY: AtomicUsize = AtomicUsize::new(0); // 0 = auto; --script-concurrency

/// `--script-timeout` in seconds (0 → keep default 30s). Real wall-clock bound.
pub fn set_script_timeout_secs(s: u64) {
    if s > 0 {
        SCRIPT_TIMEOUT_MS.store(s.saturating_mul(1000), Ordering::Relaxed);
    }
}
/// `--script-concurrency` (0 → auto = min(cpus*4, 32)).
pub fn set_script_concurrency(n: usize) {
    SCRIPT_CONCURRENCY.store(n, Ordering::Relaxed);
}
fn script_timeout() -> Duration {
    Duration::from_millis(SCRIPT_TIMEOUT_MS.load(Ordering::Relaxed).max(1))
}
fn script_concurrency() -> usize {
    let n = SCRIPT_CONCURRENCY.load(Ordering::Relaxed);
    if n > 0 {
        return n;
    }
    let cpus = std::thread::available_parallelism().map(|p| p.get()).unwrap_or(4);
    (cpus * 4).clamp(1, 32)
}

thread_local! {
    /// Wall-clock deadline for the current script (set by ScriptGuard).
    static CUR_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// Clamp a requested network timeout into the time left before the current
/// script's deadline (so one script can't exceed `--script-timeout`).
fn clamp_to_deadline(requested: Duration) -> Duration {
    CUR_DEADLINE.with(|c| match c.get() {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            requested.min(rem).max(Duration::from_millis(1))
        }
        None => requested,
    })
}

pub fn set_trace(on: bool) {
    SCRIPT_TRACE.store(on, Ordering::Relaxed);
}

fn trace_event(script: &str, host: &str, status: &str, detail: &str) {
    if !SCRIPT_TRACE.load(Ordering::Relaxed) {
        return;
    }
    // JSON Lines so the user can pipe stderr into jq.
    let now = chrono::Utc::now().to_rfc3339();
    eprintln!(
        "{{\"ts\":\"{}\",\"script\":\"{}\",\"host\":\"{}\",\"status\":\"{}\",\"detail\":{}}}",
        now,
        script,
        host,
        status,
        serde_json::to_string(detail).unwrap_or_else(|_| "\"\"".into())
    );
}

/// Recursively convert a parsed `serde_json::Value` into a Rhai `Dynamic`
/// (objects → Map, arrays → Array, null → unit). Used by `json_parse` so
/// scripts can walk an HTTP/JSON API response as native maps/arrays rather
/// than hand-rolling string scraping on the raw body.
fn json_to_dynamic(v: &serde_json::Value) -> Dynamic {
    match v {
        serde_json::Value::Null => Dynamic::UNIT,
        serde_json::Value::Bool(b) => Dynamic::from(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Dynamic::from(i)
            } else if let Some(f) = n.as_f64() {
                Dynamic::from(f)
            } else {
                Dynamic::UNIT
            }
        }
        serde_json::Value::String(s) => Dynamic::from(s.clone()),
        serde_json::Value::Array(a) => {
            let arr: Array = a.iter().map(json_to_dynamic).collect();
            Dynamic::from(arr)
        }
        serde_json::Value::Object(o) => {
            let mut m = Map::new();
            for (k, val) in o {
                m.insert(k.clone().into(), json_to_dynamic(val));
            }
            Dynamic::from(m)
        }
    }
}

/// Inverse of [`json_to_dynamic`]: serialise a Rhai value back to
/// `serde_json::Value` so scripts can build a JSON request body from a
/// native `#{...}` map and hand it to `http_post`.
fn dynamic_to_json(d: &Dynamic) -> serde_json::Value {
    if d.is_unit() {
        serde_json::Value::Null
    } else if d.is_bool() {
        serde_json::Value::Bool(d.as_bool().unwrap_or(false))
    } else if d.is_int() {
        serde_json::Value::from(d.as_int().unwrap_or(0))
    } else if d.is_float() {
        serde_json::Number::from_f64(d.as_float().unwrap_or(0.0))
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null)
    } else if d.is_string() {
        serde_json::Value::String(d.clone().into_string().unwrap_or_default())
    } else if d.is_array() {
        let arr = d.clone().cast::<Array>();
        serde_json::Value::Array(arr.iter().map(dynamic_to_json).collect())
    } else if d.is_map() {
        let m = d.clone().cast::<Map>();
        let mut obj = serde_json::Map::new();
        for (k, v) in m.iter() {
            obj.insert(k.to_string(), dynamic_to_json(v));
        }
        serde_json::Value::Object(obj)
    } else {
        serde_json::Value::Null
    }
}

/// IEEE-802.3 CRC-32 (zlib/PNG/Ethernet polynomial 0xEDB88320), table-free.
/// Self-contained so the script helper carries no extra dependency surface.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg(); // 0xFFFFFFFF if LSB set, else 0
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Build a rhai Engine with our network/probe primitives registered.
/// Used by both run_inline and run_scripts so file-based scripts get
/// the same active-probe API as the built-ins.
fn build_engine() -> Engine {
    let mut engine = Engine::new();
    // The default expression depth (64/32) trips on our larger built-ins
    // (cookie-flags-audit, etc.) when string interpolation nests deeply.
    engine.set_max_expr_depths(128, 64);
    // Resource guards so a buggy or hostile --script can't wedge the scan: the
    // operation counter resets per eval, so a runaway loop aborts after ~5M ops
    // instead of spinning forever; string/array sizes are bounded too (review #4).
    engine.set_max_operations(5_000_000);
    engine.set_max_string_size(1 << 20); // 1 MiB
    engine.set_max_array_size(100_000);
    // 1.6: real wall-clock timeout. on_progress fires periodically while a
    // script runs; past the per-script deadline (thread-local, set by the
    // runner) it terminates the script. Network calls additionally clamp their
    // own timeout to the time left, so an I/O-blocked script is bounded too.
    engine.on_progress(|_ops| {
        let expired = CUR_DEADLINE.with(|c| matches!(c.get(), Some(dl) if Instant::now() >= dl));
        expired.then_some(Dynamic::UNIT)
    });

    // tcp_send(host, port, payload_string, timeout_ms) -> reply_string
    // Truncates the reply to 8 KiB. Returns "" on any failure.
    engine.register_fn("tcp_send", |host: &str, port: i64, payload: &str, timeout_ms: i64| -> String {
        let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
        let port = port.clamp(1, 65535) as u16;
        let t0 = Instant::now();
        if let Err(e) = scope_check(host) {
            trace_scope_denied(&format!("tcp://{host}:{port}"), &e.0);
            record_net(false, Some(port), 0, t0.elapsed(), true, false);
            return String::new();
        }
        let mut addrs = match (host, port).to_socket_addrs() {
            Ok(a) => a,
            Err(_) => return String::new(),
        };
        let addr = match addrs.next() {
            Some(a) => a,
            None => return String::new(),
        };
        let mut s = match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => s,
            Err(e) => {
                record_net(false, Some(port), 0, t0.elapsed(), true, e.kind() == std::io::ErrorKind::TimedOut);
                return String::new();
            }
        };
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        if !payload.is_empty() && s.write_all(payload.as_bytes()).is_err() {
            record_net(false, Some(port), 0, t0.elapsed(), true, false);
            return String::new();
        }
        let mut buf = [0u8; 8192];
        match s.read(&mut buf) {
            Ok(n) => {
                record_net(false, Some(port), n as u64, t0.elapsed(), false, false);
                String::from_utf8_lossy(&buf[..n]).into_owned()
            }
            Err(e) => {
                record_net(false, Some(port), 0, t0.elapsed(), true, e.kind() == std::io::ErrorKind::TimedOut);
                String::new()
            }
        }
    });

    // udp_send(host, port, payload_string, timeout_ms) -> reply_string
    // Truncates the reply to 8 KiB. Returns "" on any failure.
    engine.register_fn("udp_send", |host: &str, port: i64, payload: &str, timeout_ms: i64| -> String {
        let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
        let port = port.clamp(1, 65535) as u16;
        let t0 = Instant::now();
        if let Err(e) = scope_check(host) {
            trace_scope_denied(&format!("udp://{host}:{port}"), &e.0);
            record_net(false, Some(port), 0, t0.elapsed(), true, false);
            return String::new();
        }
        let mut addrs = match (host, port).to_socket_addrs() {
            Ok(a) => a,
            Err(_) => return String::new(),
        };
        let addr = match addrs.next() {
            Some(a) => a,
            None => return String::new(),
        };
        let sock = match std::net::UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }) {
            Ok(s) => s,
            Err(_) => return String::new(),
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        if sock.send_to(payload.as_bytes(), addr).is_err() {
            record_net(false, Some(port), 0, t0.elapsed(), true, false);
            return String::new();
        }
        let mut buf = [0u8; 8192];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                record_net(false, Some(port), n as u64, t0.elapsed(), false, false);
                String::from_utf8_lossy(&buf[..n]).into_owned()
            }
            Err(e) => {
                record_net(false, Some(port), 0, t0.elapsed(), true, e.kind() == std::io::ErrorKind::TimedOut);
                String::new()
            }
        }
    });

    // hex_encode(s) / hex_decode(s) — operate on raw bytes of s
    engine.register_fn("hex_encode", |s: &str| -> String {
        s.as_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    });
    engine.register_fn("hex_decode", |s: &str| -> String {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16);
            let lo = (bytes[i + 1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
                _ => return String::new(),
            }
            i += 2;
        }
        String::from_utf8_lossy(&out).into_owned()
    });

    // base64_encode / base64_decode
    engine.register_fn("base64_encode", |s: &str| -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    });
    engine.register_fn("base64_decode", |s: &str| -> String {
        use base64::Engine as _;
        match base64::engine::general_purpose::STANDARD.decode(s) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => String::new(),
        }
    });

    // Hash helpers — return lowercase-hex digests.
    engine.register_fn("md5", |s: &str| -> String {
        use md5::Digest;
        let mut h = md5::Md5::new();
        h.update(s.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    });
    engine.register_fn("sha1", |s: &str| -> String {
        use sha1::Digest;
        let mut h = sha1::Sha1::new();
        h.update(s.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    });
    engine.register_fn("sha256", |s: &str| -> String {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(s.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    });
    engine.register_fn("hmac_sha256", |key: &str, msg: &str| -> String {
        use hmac::Mac;
        let mut mac = match hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()) {
            Ok(m) => m,
            Err(_) => return String::new(),
        };
        mac.update(msg.as_bytes());
        mac.finalize().into_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    });

    // Regex helpers — failed compiles return false/empty as appropriate.
    engine.register_fn("regex_match", |pattern: &str, text: &str| -> bool {
        regex::Regex::new(pattern).map(|r| r.is_match(text)).unwrap_or(false)
    });
    engine.register_fn("regex_capture", |pattern: &str, text: &str| -> String {
        let r = match regex::Regex::new(pattern) {
            Ok(r) => r,
            Err(_) => return String::new(),
        };
        r.captures(text)
            .and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
            .unwrap_or_default()
    });
    engine.register_fn("regex_find_all", |pattern: &str, text: &str| -> Array {
        let r = match regex::Regex::new(pattern) {
            Ok(r) => r,
            Err(_) => return Array::new(),
        };
        r.find_iter(text)
            .map(|m| Dynamic::from(m.as_str().to_string()))
            .collect()
    });

    // sleep_ms(ms) — clamped to 5s so a runaway script can't stall the run.
    engine.register_fn("sleep_ms", |ms: i64| {
        let dur = Duration::from_millis(ms.clamp(0, 5_000) as u64);
        std::thread::sleep(dur);
    });

    // is_private_ip(s) — checks RFC1918 / link-local / loopback / ULA.
    engine.register_fn("is_private_ip", |s: &str| -> bool {
        match s.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => {
                a.is_private() || a.is_loopback() || a.is_link_local()
            }
            Ok(std::net::IpAddr::V6(a)) => {
                a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
            }
            Err(_) => false,
        }
    });

    // http_get(url, timeout_ms) -> response map.
    // D1 compat: still follows redirects (within the perimeter) and keeps the
    // old fields unchanged (status:i64, body:string, headers:string). Adds the
    // rich fields: headers_map (lowercased), raw_headers, truncated, title,
    // location, redirects, final_url, elapsed_ms, from_cache. All network ops
    // go through the shared client + scope_check.
    engine.register_fn("http_get", |url: &str, timeout_ms: i64| -> Map {
        let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
        http_exchange(reqwest::Method::GET, url, &[], None, None, http_follow_default(), timeout).into_map()
    });

    // http_post(url, body, content_type, timeout_ms) -> response map.
    // POST-based checks (form auth, JSON APIs, SOAP). Same response shape as
    // http_get; follows redirects (within scope) for compat.
    engine.register_fn(
        "http_post",
        |url: &str, body: &str, content_type: &str, timeout_ms: i64| -> Map {
            let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
            let ct = if content_type.is_empty() { None } else { Some(content_type) };
            http_exchange(reqwest::Method::POST, url, &[], Some(body), ct, http_follow_default(), timeout).into_map()
        },
    );

    // http_request(#{method, url, headers, body, content_type, follow, timeout_ms})
    // Flexible request (CORS via a custom Origin header, follow:false probes,
    // POST JSON). Methods allowed: GET, HEAD, OPTIONS, POST — all scope-checked.
    // Unknown method or missing url -> status 0.
    engine.register_fn("http_request", |req: Map| -> Map {
        let get_str = |m: &Map, k: &str| -> Option<String> {
            m.get(k).and_then(|d| d.clone().into_string().ok())
        };
        let url = match get_str(&req, "url") {
            Some(u) if !u.is_empty() => u,
            _ => return HttpOutcome::fail().into_map(),
        };
        let method = match get_str(&req, "method").unwrap_or_else(|| "GET".into()).to_ascii_uppercase().as_str() {
            "GET" => reqwest::Method::GET,
            "HEAD" => reqwest::Method::HEAD,
            "OPTIONS" => reqwest::Method::OPTIONS,
            "POST" => reqwest::Method::POST,
            _ => return HttpOutcome::fail().into_map(),
        };
        let follow = req.get("follow").and_then(|d| d.as_bool().ok()).unwrap_or_else(http_follow_default);
        let timeout_ms = req.get("timeout_ms").and_then(|d| d.as_int().ok()).unwrap_or(10_000);
        let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
        let body = get_str(&req, "body");
        let content_type = get_str(&req, "content_type");
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(h) = req.get("headers").and_then(|d| d.clone().try_cast::<Map>()) {
            for (k, v) in h.iter() {
                if let Ok(vs) = v.clone().into_string() {
                    headers.push((k.to_string(), vs));
                }
            }
        }
        http_exchange(method, &url, &headers, body.as_deref(), content_type.as_deref(), follow, timeout).into_map()
    });

    // favicon_hash(host, port) -> i64 (Shodan-compatible mmh3 of the base64-
    // encoded favicon bytes). 0 if no favicon. Scope-checked; scheme from port
    // for now (uses tunnel once 1.1 lands). http(s)://host:port/favicon.ico,
    // falling back to the <link rel="icon"> on / (same origin).
    engine.register_fn("favicon_hash", |host: &str, port: i64| -> i64 {
        let port = port.clamp(1, 65535) as u16;
        let scheme = if port == 443 || port == 8443 { "https" } else { "http" };
        favicon_hash_impl(&format!("{scheme}://{host}:{port}"))
    });

    // 1.2 native helpers over the host/port maps (pure, no network). These let
    // scripts stop hard-coding ports and http/https from the port number.
    engine.register_fn("base_url", |p: Map| -> String { base_url_of(&p) });
    engine.register_fn("svc_text", |p: Map| -> String { svc_text_of(&p) });
    engine.register_fn("has_service", |p: Map, name: &str| -> bool {
        map_submap(&p, "service")
            .and_then(|s| map_str(&s, "name"))
            .map(|n| n.eq_ignore_ascii_case(name))
            .unwrap_or(false)
    });
    engine.register_fn("port_is", |p: Map, list: &str| -> bool {
        map_int(&p, "port").map(|port| port_in_list(port, list)).unwrap_or(false)
    });
    // 1.4: soft-404 check. True for a real 404/410 or a response matching the
    // port's answers-to-everything baseline (built lazily, single-flight).
    engine.register_fn("looks_like_404", |resp: Map| -> bool {
        looks_like_404_impl(&resp, soft404_threshold())
    });
    engine.register_fn("web_ports", |host: Map| -> Array {
        let mut out = Array::new();
        if let Some(ports) = host.get("ports").and_then(|d| d.clone().try_cast::<Array>()) {
            for pd in ports {
                if let Some(pm) = pd.try_cast::<Map>() {
                    if map_str(&pm, "state").as_deref() == Some("open") && is_web_service(&pm) {
                        out.push(Dynamic::from(pm));
                    }
                }
            }
        }
        out
    });

    // 1.2 shared Rhai modules (pure helpers). Loaded statically; scripts use
    // `import "rm/util" as util;`. Anything that touches the network stays in
    // the native functions above.
    {
        use rhai::module_resolvers::StaticModuleResolver;
        let mut resolver = StaticModuleResolver::new();
        for (name, src) in [
            ("rm/util", include_str!("../scripts/modules/rm_util.rhai")),
            ("rm/http", include_str!("../scripts/modules/rm_http.rhai")),
            ("rm/banner", include_str!("../scripts/modules/rm_banner.rhai")),
        ] {
            if let Ok(ast) = engine.compile(src) {
                if let Ok(module) = rhai::Module::eval_ast_as_new(Scope::new(), &ast, &engine) {
                    resolver.insert(name, module);
                }
            }
        }
        engine.set_module_resolver(resolver);
    }

    // Percent-encode / decode for building request parameters (improvement C).
    engine.register_fn("url_encode", |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        for &b in s.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    });
    engine.register_fn("url_decode", |s: &str| -> String {
        let bytes = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' if i + 2 < bytes.len() => {
                    let hi = (bytes[i + 1] as char).to_digit(16);
                    let lo = (bytes[i + 2] as char).to_digit(16);
                    if let (Some(h), Some(l)) = (hi, lo) {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                        continue;
                    }
                    out.push(b'%');
                    i += 1;
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    });

    // Random lowercase-hex (nonces / tokens / cache-busters in probes).
    engine.register_fn("rand_hex", |n_bytes: i64| -> String {
        use rand::Rng;
        let n = n_bytes.clamp(1, 1024) as usize;
        let mut rng = rand::thread_rng();
        (0..n).map(|_| format!("{:02x}", rng.gen::<u8>())).collect()
    });

    // --- SDK round 2 (v0.113.0) ---

    // json_parse(s) -> map/array/scalar (unit on error). Lets a script walk an
    // HTTP/JSON API response natively instead of regex-scraping the raw body.
    engine.register_fn("json_parse", |s: &str| -> Dynamic {
        match serde_json::from_str::<serde_json::Value>(s) {
            Ok(v) => json_to_dynamic(&v),
            Err(_) => Dynamic::UNIT,
        }
    });
    // to_json(value) -> string ("" on error). Build a JSON body from a #{...}
    // map and feed it to http_post; the inverse of json_parse.
    engine.register_fn("to_json", |v: Dynamic| -> String {
        serde_json::to_string(&dynamic_to_json(&v)).unwrap_or_default()
    });

    // Extra digests to round out md5/sha1/sha256/hmac_sha256.
    engine.register_fn("sha512", |s: &str| -> String {
        use sha2::Digest;
        let mut h = sha2::Sha512::new();
        h.update(s.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    });
    engine.register_fn("md4", |s: &str| -> String {
        use md4::Digest;
        let mut h = md4::Md4::new();
        h.update(s.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    });
    // hmac_sha1 — legacy but still needed (AWS SigV2, TOTP/HOTP, old webhooks).
    engine.register_fn("hmac_sha1", |key: &str, msg: &str| -> String {
        use hmac::Mac;
        let mut mac = match hmac::Hmac::<sha1::Sha1>::new_from_slice(key.as_bytes()) {
            Ok(m) => m,
            Err(_) => return String::new(),
        };
        mac.update(msg.as_bytes());
        mac.finalize().into_bytes().iter().map(|b| format!("{:02x}", b)).collect()
    });
    // crc32(s) -> 8-char lowercase hex (IEEE). Protocol/firmware checksums.
    engine.register_fn("crc32", |s: &str| -> String {
        format!("{:08x}", crc32_ieee(s.as_bytes()))
    });

    // dns_resolve(host) -> first IP string ("" on failure). tcp_send already
    // accepts hostnames, but scripts often need the resolved A/AAAA itself
    // (CDN origin checks, SPF/MX pivots, rDNS correlation).
    engine.register_fn("dns_resolve", |host: &str| -> String {
        match (host, 0u16).to_socket_addrs() {
            Ok(mut addrs) => addrs
                .next()
                .map(|a| a.ip().to_string())
                .unwrap_or_default(),
            Err(_) => String::new(),
        }
    });

    // rand_int(min, max) -> inclusive i64 in range (args auto-ordered).
    // Complements rand_hex for jitter / random selection inside probes.
    engine.register_fn("rand_int", |min: i64, max: i64| -> i64 {
        use rand::Rng;
        let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
        rand::thread_rng().gen_range(lo..=hi)
    });

    // tcp_send_hex / udp_send_hex: hex in, hex out. The UTF-8 tcp_send/udp_send
    // mangle binary protocols (lossy decode on reply, text-only payload), so a
    // raw-bytes variant is the only way to script a binary probe faithfully.
    engine.register_fn(
        "tcp_send_hex",
        |host: &str, port: i64, payload_hex: &str, timeout_ms: i64| -> String {
            let payload = match hex_to_bytes(payload_hex) {
                Some(p) => p,
                None => return String::new(),
            };
            let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
            let port = port.clamp(1, 65535) as u16;
            let addr = match (host, port).to_socket_addrs().ok().and_then(|mut a| a.next()) {
                Some(a) => a,
                None => return String::new(),
            };
            let mut s = match std::net::TcpStream::connect_timeout(&addr, timeout) {
                Ok(s) => s,
                Err(_) => return String::new(),
            };
            let _ = s.set_read_timeout(Some(timeout));
            let _ = s.set_write_timeout(Some(timeout));
            if !payload.is_empty() && s.write_all(&payload).is_err() {
                return String::new();
            }
            let mut buf = [0u8; 8192];
            match s.read(&mut buf) {
                Ok(n) => buf[..n].iter().map(|b| format!("{:02x}", b)).collect(),
                Err(_) => String::new(),
            }
        },
    );
    engine.register_fn(
        "udp_send_hex",
        |host: &str, port: i64, payload_hex: &str, timeout_ms: i64| -> String {
            let payload = match hex_to_bytes(payload_hex) {
                Some(p) => p,
                None => return String::new(),
            };
            let timeout = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
        let timeout = clamp_to_deadline(timeout);
            let port = port.clamp(1, 65535) as u16;
            let addr = match (host, port).to_socket_addrs().ok().and_then(|mut a| a.next()) {
                Some(a) => a,
                None => return String::new(),
            };
            let sock = match std::net::UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }) {
                Ok(s) => s,
                Err(_) => return String::new(),
            };
            let _ = sock.set_read_timeout(Some(timeout));
            let _ = sock.set_write_timeout(Some(timeout));
            if sock.send_to(&payload, addr).is_err() {
                return String::new();
            }
            let mut buf = [0u8; 8192];
            match sock.recv_from(&mut buf) {
                Ok((n, _)) => buf[..n].iter().map(|b| format!("{:02x}", b)).collect(),
                Err(_) => String::new(),
            }
        },
    );

    engine
}

/// Decode a lowercase/uppercase hex string into raw bytes; `None` on any
/// non-hex char or odd length. Shared by `tcp_send_hex` / `udp_send_hex`.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

/// Run a list of (name, source) scripts against a host set.
/// Run one (script, host): binds the per-exec thread-locals (name/host/deadline
/// via ScriptGuard), runs with panic isolation and the wall-clock timeout, and
/// returns the findings (not yet deduped). A runtime error, a timeout, or a
/// native panic is logged + traced and never stops the other tasks (1.6).
fn run_one(engine: &Engine, ast: &rhai::AST, name: &str, h: &HostResult, args_map: &Map) -> Vec<Finding> {
    let host_map = host_to_map(h);
    let mut scope = Scope::new();
    scope.push_dynamic("host", Dynamic::from(host_map));
    scope.push_dynamic("args", Dynamic::from(args_map.clone()));
    scope.push_dynamic("findings", Dynamic::from(Array::new()));
    let host_s = h.target.ip.to_string();
    let _guard = ScriptGuard::enter(name, Some(h.target.ip));
    let run_t0 = Instant::now();
    trace_event(name, &host_s, "start", "");
    let run_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_ast_with_scope(&mut scope, ast)
    }));
    record_total(name, run_t0.elapsed());
    let mut out = Vec::new();
    match run_res {
        Ok(Ok(())) => {
            let mut emitted = 0usize;
            if let Some(arr) = scope.get_value::<Array>("findings") {
                for v in arr {
                    if let Some(m) = v.try_cast::<Map>() {
                        out.push(finding_from_map(&m, name, h.target.ip, h.target.hostname.clone()));
                        emitted += 1;
                    }
                }
            }
            trace_event(name, &host_s, "done", &format!("{emitted} finding(s)"));
        }
        Ok(Err(e)) => {
            let status = if matches!(*e, rhai::EvalAltResult::ErrorTerminated(..)) {
                "timeout"
            } else {
                "runtime_error"
            };
            eprintln!("[script {} host {}] {}: {}", name, h.target.ip, status, e);
            trace_event(name, &host_s, status, &e.to_string());
        }
        Err(_) => {
            eprintln!("[script {} host {}] panic isolated", name, h.target.ip);
            trace_event(name, &host_s, "panic", "native panic isolated");
        }
    }
    out
}

/// The single script runner (1.6). Compiles each script once (shared `Arc<AST>`)
/// and runs every (script, host) across a bounded thread pool
/// (`--script-concurrency`, default min(cpus*4, 32)), with the trace always on.
/// Findings are sorted deterministically then deduped, so the result does not
/// depend on thread timing.
fn run_all(
    scripts: Vec<(String, String)>,
    hosts: &[HostResult],
    script_args: &[(String, String)],
) -> Vec<Finding> {
    if scripts.is_empty() {
        return Vec::new();
    }
    scope_init(hosts);
    http_cfg_from_args(script_args);
    http_cache_clear();
    let engine = build_engine();
    let args_map: Map = script_args
        .iter()
        .map(|(k, v)| (k.clone().into(), Dynamic::from(v.clone())))
        .collect();

    // Compile each script once; the AST is shared across worker threads.
    let compiled: Vec<(String, Arc<rhai::AST>)> = scripts
        .iter()
        .filter_map(|(name, src)| match engine.compile(src.as_str()) {
            Ok(a) => Some((name.clone(), Arc::new(a))),
            Err(e) => {
                eprintln!("[script {}] parse error: {}", name, e);
                trace_event(name, "-", "parse_error", &e.to_string());
                None
            }
        })
        .collect();
    let up_hosts: Vec<&HostResult> = hosts.iter().filter(|h| h.up).collect();
    if compiled.is_empty() || up_hosts.is_empty() {
        return Vec::new();
    }

    // Flat (script, host) task list drained by a bounded pool of worker threads.
    let tasks: Vec<(usize, usize)> =
        (0..compiled.len()).flat_map(|si| (0..up_hosts.len()).map(move |hi| (si, hi))).collect();
    let concurrency = script_concurrency().clamp(1, tasks.len());
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Finding>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for _ in 0..concurrency {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= tasks.len() {
                    break;
                }
                let (si, hi) = tasks[i];
                let (name, ast) = &compiled[si];
                let fs = run_one(&engine, ast, name, up_hosts[hi], &args_map);
                if !fs.is_empty() {
                    if let Ok(mut g) = out.lock() {
                        g.extend(fs);
                    }
                }
            });
        }
    });

    let mut findings = out.into_inner().unwrap_or_default();
    // Deterministic order regardless of thread timing: sort, then dedup.
    findings.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then(a.port.cmp(&b.port))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.script.cmp(&b.script))
    });
    dedup_findings(findings)
}

/// Run the built-in scripts (compat wrapper over the unified runner).
pub fn run_inline(
    scripts: &[(&str, &str)],
    hosts: &[HostResult],
    script_args: &[(String, String)],
) -> Vec<Finding> {
    let owned: Vec<(String, String)> =
        scripts.iter().map(|(n, s)| (n.to_string(), s.to_string())).collect();
    run_all(owned, hosts, script_args)
}

/// Run user scripts from a path (compat wrapper over the unified runner).
pub fn run_scripts(
    scripts_path: &str,
    hosts: &[HostResult],
    script_args: &[(String, String)],
) -> Result<Vec<Finding>> {
    let paths = discover_scripts(Path::new(scripts_path))?;
    let mut scripts: Vec<(String, String)> = Vec::new();
    for p in &paths {
        let src = fs::read_to_string(p).with_context(|| format!("read {:?}", p))?;
        let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("script").to_string();
        scripts.push((name, src));
    }
    Ok(run_all(scripts, hosts, script_args))
}

/// 2.1b: evaluate declarative signatures against the scanned hosts. Fetches the
/// paths the compatible sigs want (once each, via the shared client + 1.3b
/// cache, follow:false), builds the per-port SigTarget, and evaluates — sharing
/// the warm cache with the script phase. Returns deduped Finding v2.
pub fn run_signatures(
    sigs: &crate::signatures::Signatures,
    hosts: &[HostResult],
    script_args: &[(String, String)],
) -> Vec<Finding> {
    use crate::signatures::{SigResp, SigTarget};
    if sigs.is_empty() {
        return Vec::new();
    }
    scope_init(hosts);
    http_cfg_from_args(script_args);
    let timeout = Duration::from_millis(5000);
    let mut findings = Vec::new();
    for h in hosts {
        if !h.up {
            continue;
        }
        let _guard = ScriptGuard::enter("sig-eval", Some(h.target.ip));
        let ip = h.target.ip.to_string();
        let hoststr = if ip.contains(':') { format!("[{ip}]") } else { ip };
        for p in &h.ports {
            if p.state.as_str() != "open" {
                continue;
            }
            let svc_name = p.service.as_ref().and_then(|s| s.name.clone());
            let svc_l = svc_name.clone().unwrap_or_default().to_ascii_lowercase();
            let is_web = matches!(svc_l.as_str(), "http" | "https" | "http-proxy" | "http-alt" | "https-alt");
            let scheme = match &p.service {
                Some(s)
                    if s.tunnel.as_deref() == Some("ssl")
                        || s.name.as_deref() == Some("https")
                        || s.tls.is_some() =>
                {
                    "https"
                }
                _ => "http",
            };
            let base = format!("{scheme}://{hoststr}:{}", p.port);
            let mut responses = HashMap::new();
            if is_web {
                let mut paths = sigs.paths_for_service(&svc_l);
                if !paths.iter().any(|x| x == "/") {
                    paths.push("/".to_string());
                }
                for path in &paths {
                    let o =
                        http_exchange(reqwest::Method::GET, &format!("{base}{path}"), &[], None, None, false, timeout);
                    if o.status == 0 {
                        continue;
                    }
                    let (status, body, headers, title) =
                        (o.status as u16, o.body.clone(), o.headers_string.clone(), o.title.clone());
                    let m = o.into_map();
                    let looks_like_404 = looks_like_404_impl(&m, soft404_threshold());
                    responses.insert(path.clone(), SigResp { status, body, headers, title, looks_like_404 });
                }
            }
            let favicon_hash = if is_web && sigs.needs_favicon(&svc_l) {
                let fh = favicon_hash_impl(&base);
                (fh != 0).then_some(fh)
            } else {
                None
            };
            let (banner, product, version, svc_text) = match &p.service {
                Some(s) => {
                    let mut parts = Vec::new();
                    for x in [&s.product, &s.version, &s.extra, &s.banner].into_iter().flatten() {
                        parts.push(x.clone());
                    }
                    (
                        s.banner.clone().unwrap_or_default(),
                        s.product.clone().unwrap_or_default(),
                        s.version.clone().unwrap_or_default(),
                        parts.join(" ").to_ascii_lowercase(),
                    )
                }
                None => (String::new(), String::new(), String::new(), String::new()),
            };
            let target = SigTarget {
                host: Some(h.target.ip),
                hostname: h.target.hostname.clone(),
                port: p.port,
                service: svc_name,
                banner,
                product,
                version,
                svc_text,
                favicon_hash,
                responses,
            };
            findings.extend(sigs.evaluate(&target));
        }
    }
    dedup_findings(findings)
}

/// Mask secrets in finding evidence (1.7 redact): keep the key and the first
/// 4 chars of the value, then truncate to 512 bytes on a UTF-8 boundary.
fn redact(input: &str) -> String {
    static PEM: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----").unwrap()
    });
    static AWS: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").unwrap());
    static BEARER: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r"(?i)(bearer\s+)([A-Za-z0-9._\-]+)").unwrap());
    static KV: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(
            r"(?i)\b([A-Za-z0-9_.\-]*(?:pass|pwd|secret|token|key|auth|cookie|session|credential)[A-Za-z0-9_.\-]*)(\s*[:=]\s*)([^\s,;&]+)",
        )
        .unwrap()
    });
    static JWT: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
        regex::Regex::new(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+").unwrap()
    });

    fn mask_tail(v: &str) -> String {
        let keep: String = v.chars().take(4).collect();
        format!("{keep}****")
    }

    let mut s = PEM
        .replace_all(input, "-----BEGIN PRIVATE KEY----- ****redacted**** -----END PRIVATE KEY-----")
        .into_owned();
    s = AWS.replace_all(&s, |c: &regex::Captures| mask_tail(&c[1])).into_owned();
    s = BEARER.replace_all(&s, |c: &regex::Captures| format!("{}{}", &c[1], mask_tail(&c[2]))).into_owned();
    s = KV.replace_all(&s, |c: &regex::Captures| format!("{}{}{}", &c[1], &c[2], mask_tail(&c[3]))).into_owned();
    s = JWT.replace_all(&s, |c: &regex::Captures| mask_tail(&c[0])).into_owned();
    if s.len() > 512 {
        let mut end = 512;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Build a Finding v2 from a script's `#{severity, message, port, …}` map.
/// Old scripts (severity+message+port only) get: title = script name,
/// confidence = Firm, kind = Detect. New/optional fields are read if present.
fn finding_from_map(m: &Map, script: &str, host: IpAddr, hostname: Option<String>) -> Finding {
    let get = |k: &str| m.get(k).and_then(|d| d.clone().into_string().ok()).filter(|s| !s.is_empty());
    let sev_s = get("severity").unwrap_or_else(|| "info".into());
    let severity = Severity::parse_lenient(&sev_s).unwrap_or_else(|| {
        trace_event(script, &host.to_string(), "severity_invalid", &sev_s);
        Severity::Info
    });
    let confidence = get("confidence").and_then(|s| Confidence::parse_lenient(&s)).unwrap_or(Confidence::Firm);
    let kind = get("kind").and_then(|s| Kind::parse_lenient(&s)).unwrap_or(Kind::Detect);
    let title = get("title").unwrap_or_else(|| script.to_string());
    let cves = m
        .get("cves")
        .and_then(|d| d.clone().try_cast::<Array>())
        .map(|a| a.into_iter().filter_map(|v| v.into_string().ok()).collect::<Vec<_>>())
        .unwrap_or_default();
    Finding {
        script: script.to_string(),
        host,
        hostname,
        port: m.get("port").and_then(|d| d.as_int().ok()).map(|i| i as u16),
        severity,
        confidence,
        kind,
        title,
        message: get("message").unwrap_or_default(),
        evidence: get("evidence").map(|e| redact(&e)),
        product: get("product"),
        version: get("version"),
        cpe: get("cpe"),
        cves,
        url: get("url"),
        remediation: get("remediation"),
        scripts: vec![script.to_string()],
    }
}

/// Deduplicate by (host, port, title): one finding carrying the highest
/// severity and confidence, the union of contributing scripts and CVEs. Input
/// order is preserved.
fn dedup_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut order: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut idx: HashMap<(IpAddr, Option<u16>, String), usize> = HashMap::new();
    for f in findings {
        let key = (f.host, f.port, f.title.clone());
        if let Some(&i) = idx.get(&key) {
            let e = &mut order[i];
            if f.severity.rank() > e.severity.rank() {
                e.severity = f.severity;
            }
            if f.confidence.rank() > e.confidence.rank() {
                e.confidence = f.confidence;
            }
            for s in f.scripts {
                if !e.scripts.contains(&s) {
                    e.scripts.push(s);
                }
            }
            for c in f.cves {
                if !e.cves.contains(&c) {
                    e.cves.push(c);
                }
            }
        } else {
            idx.insert(key, order.len());
            order.push(f);
        }
    }
    order
}

pub fn print_findings(findings: &[Finding]) {
    if findings.is_empty() {
        return;
    }
    println!("\n-- Script findings --");
    for f in findings {
        let loc = match f.port {
            Some(p) => format!("{}:{}", f.host, p),
            None => f.host.to_string(),
        };
        // title defaults to the script name, so existing scripts render as before.
        println!("  [{}] {} ({}) — {}", f.severity.as_str(), loc, f.title, f.message);
        if let Some(ev) = &f.evidence {
            println!("      evidence: {ev}");
        }
        if !f.cves.is_empty() {
            println!("      cves: {}", f.cves.join(", "));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_scripts_parse() {
        let engine = build_engine();
        for (name, src) in builtin_scripts() {
            engine
                .compile(src)
                .unwrap_or_else(|e| panic!("builtin script {} failed to parse: {}", name, e));
        }
    }

    // ── 0.1 meta-lint (ratchet) ──────────────────────────────────────────
    const VALID_SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

    /// Parse the `// @key: value` header fields from a script source. Reads the
    /// leading comment block (blank lines allowed) and stops at the first line
    /// of real code. Keeps the first value seen for each key.
    fn parse_meta(src: &str) -> std::collections::HashMap<String, String> {
        let mut m = std::collections::HashMap::new();
        for line in src.lines() {
            let l = line.trim_start();
            if l.is_empty() {
                continue;
            }
            let Some(rest) = l.strip_prefix("//") else {
                break; // first non-comment line → header block is over
            };
            if let Some(kv) = rest.trim_start().strip_prefix('@') {
                if let Some((k, v)) = kv.split_once(':') {
                    m.entry(k.trim().to_lowercase())
                        .or_insert_with(|| v.trim().to_string());
                }
            }
        }
        m
    }

    /// Every "script: rule" metadata violation across the builtin scripts.
    fn meta_violations() -> std::collections::BTreeSet<String> {
        let mut v = std::collections::BTreeSet::new();
        for (name, src) in builtin_scripts() {
            let meta = parse_meta(src);
            if meta.get("name").map(|s| s.as_str()) != Some(name) {
                v.insert(format!("{name}: name"));
            }
            match meta.get("severity") {
                Some(s) if VALID_SEVERITIES.contains(&s.to_lowercase().as_str()) => {}
                _ => {
                    v.insert(format!("{name}: severity"));
                }
            }
            match meta.get("description") {
                Some(d) if d.chars().count() >= 20 => {}
                _ => {
                    v.insert(format!("{name}: description"));
                }
            }
            if meta.get("category").map(|c| c.trim().is_empty()).unwrap_or(true) {
                v.insert(format!("{name}: category"));
            }
        }
        v
    }

    #[test]
    fn meta_lint_ratchet() {
        let baseline: std::collections::BTreeSet<String> =
            include_str!("../tests/data/meta_lint_baseline.txt")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect();
        let current = meta_violations();

        let new: Vec<_> = current.difference(&baseline).cloned().collect();
        let stale: Vec<_> = baseline.difference(&current).cloned().collect();

        let mut msg = String::new();
        if !new.is_empty() {
            msg.push_str(&format!(
                "\n{} NUOVE violazioni metadati (correggi lo script, non aggiungere alla baseline):\n{}\n",
                new.len(),
                new.join("\n")
            ));
        }
        if !stale.is_empty() {
            msg.push_str(&format!(
                "\n{} violazioni risolte ma ancora in baseline (rimuovile dal file):\n{}\n",
                stale.len(),
                stale.join("\n")
            ));
        }
        assert!(msg.is_empty(), "{msg}");
    }

    #[test]
    fn script_stats_accounting() {
        stats_reset_and_enable();
        {
            let _g = ScriptGuard::enter("demo-script", None);
            record_net(true, Some(443), 1000, Duration::from_millis(5), false, false);
            record_net(true, Some(443), 500, Duration::from_millis(3), false, false);
            record_net(false, Some(6379), 0, Duration::from_millis(1), true, false);
        }
        let st = stat_for("demo-script").expect("stats were recorded");
        assert_eq!(st.http_requests, 2);
        assert_eq!(st.tcp_connections, 1);
        assert_eq!(st.bytes_received, 1500);
        assert_eq!(st.errors, 1);
        assert!(st.net_ms >= 9, "net_ms = {}", st.net_ms);
        // Guard dropped → thread-local cleared → a later op attributes to "-".
        record_net(true, Some(80), 10, Duration::from_millis(1), false, false);
        assert!(stat_for("-").is_some());
    }

    #[test]
    fn new_sdk_primitives_work() {
        let engine = build_engine();
        // Smoke-test the encoding + hash + regex helpers via eval.
        let hex: String = engine.eval(r#"hex_encode("ab")"#).unwrap();
        assert_eq!(hex, "6162");
        let back: String = engine.eval(r#"hex_decode("6162")"#).unwrap();
        assert_eq!(back, "ab");
        let b64: String = engine.eval(r#"base64_encode("hi")"#).unwrap();
        assert_eq!(b64, "aGk=");
        let b64b: String = engine.eval(r#"base64_decode("aGk=")"#).unwrap();
        assert_eq!(b64b, "hi");
        let md: String = engine.eval(r#"md5("abc")"#).unwrap();
        assert_eq!(md, "900150983cd24fb0d6963f7d28e17f72");
        let sh1: String = engine.eval(r#"sha1("abc")"#).unwrap();
        assert_eq!(sh1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        let sh256: String = engine.eval(r#"sha256("abc")"#).unwrap();
        assert_eq!(sh256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let rm: bool = engine.eval(r#"regex_match("foo\\d+", "foo42")"#).unwrap();
        assert!(rm);
        let rc: String = engine.eval(r#"regex_capture("v(\\d+)", "v123")"#).unwrap();
        assert_eq!(rc, "123");
        let priv1: bool = engine.eval(r#"is_private_ip("10.1.2.3")"#).unwrap();
        assert!(priv1);
        let priv2: bool = engine.eval(r#"is_private_ip("8.8.8.8")"#).unwrap();
        assert!(!priv2);
        // improvement C: url_encode/decode round-trip + rand_hex length.
        let enc: String = engine.eval(r#"url_encode("a b&c=/d")"#).unwrap();
        assert_eq!(enc, "a%20b%26c%3D%2Fd");
        let dec: String = engine.eval(r#"url_decode("a%20b%2Bc")"#).unwrap();
        assert_eq!(dec, "a b+c");
        let plus: String = engine.eval(r#"url_decode("a+b")"#).unwrap();
        assert_eq!(plus, "a b");
        let rh: String = engine.eval(r#"rand_hex(8)"#).unwrap();
        assert_eq!(rh.len(), 16); // 8 bytes → 16 hex chars
        assert!(rh.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sdk_round2_primitives_work() {
        let engine = build_engine();

        // Extra digests — standard test vectors.
        let sh512: String = engine.eval(r#"sha512("abc")"#).unwrap();
        assert_eq!(
            sh512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let m4: String = engine.eval(r#"md4("abc")"#).unwrap();
        assert_eq!(m4, "a448017aaf21d8525fc10ae87aa6729d");
        let c32: String = engine.eval(r#"crc32("abc")"#).unwrap();
        assert_eq!(c32, "352441c2");
        // RFC-2202-style HMAC-SHA1 vector.
        let hs1: String = engine
            .eval(r#"hmac_sha1("key", "The quick brown fox jumps over the lazy dog")"#)
            .unwrap();
        assert_eq!(hs1, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");

        // json_parse → native map/array indexing.
        let n: i64 = engine
            .eval(r#"json_parse("{\"a\":[10,20,30]}")["a"][1]"#)
            .unwrap();
        assert_eq!(n, 20);
        let b: bool = engine
            .eval(r#"json_parse("{\"ok\":true}")["ok"]"#)
            .unwrap();
        assert!(b);
        // Unit on malformed input (scripts can test with type_of / ==()).
        let bad: String = engine.eval(r#"type_of(json_parse("{not json"))"#).unwrap();
        assert_eq!(bad, "()");

        // to_json round-trips (keys are sorted — both sides are BTreeMaps).
        let j: String = engine.eval(r#"to_json(#{a: 1, b: "x"})"#).unwrap();
        assert_eq!(j, r#"{"a":1,"b":"x"}"#);
        let rt: i64 = engine
            .eval(r#"json_parse(to_json(#{v: 7}))["v"]"#)
            .unwrap();
        assert_eq!(rt, 7);

        // rand_int bounds (inclusive, args auto-ordered).
        let fixed: i64 = engine.eval(r#"rand_int(5, 5)"#).unwrap();
        assert_eq!(fixed, 5);
        let within: bool = engine
            .eval(r#"let r = rand_int(10, 1); r >= 1 && r <= 10"#)
            .unwrap();
        assert!(within);

        // dns_resolve on a literal IP is deterministic & offline.
        let ip: String = engine.eval(r#"dns_resolve("127.0.0.1")"#).unwrap();
        assert_eq!(ip, "127.0.0.1");

        // hex send helpers: bad hex → "", and a refused loopback port → ""
        // (proves registration + hex framing + graceful failure, no panic).
        let bad_hex: String = engine
            .eval(r#"tcp_send_hex("127.0.0.1", 1, "zz", 200)"#)
            .unwrap();
        assert_eq!(bad_hex, "");
        let refused: String = engine
            .eval(r#"tcp_send_hex("127.0.0.1", 1, "41", 200)"#)
            .unwrap();
        assert_eq!(refused, "");
    }

    // ── 1.3a transport / scope / manual redirects ────────────────────────
    use std::sync::atomic::AtomicUsize;

    // Serializes tests that mutate the global scope/HTTP config, and restores
    // the defaults on drop so no state leaks into other tests.
    static NET_TEST_LOCK: Mutex<()> = Mutex::new(());
    struct NetTestGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }
    impl NetTestGuard {
        fn new() -> Self {
            let lock = NET_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            Self::reset();
            NetTestGuard { _lock: lock }
        }
        fn reset() {
            if let Ok(mut s) = SCOPE.write() {
                s.table.clear();
                s.unsafe_scope = false;
            }
            if let Ok(mut c) = HTTP_CFG.write() {
                c.max_body = 256 * 1024;
                c.follow_default = true;
                c.soft404_threshold = 0.9;
            }
            if let Ok(mut st) = HTTP_CACHE.lock() {
                st.cells.clear();
                st.bytes = 0;
                st.cap = 256 * 1024 * 1024;
            }
            soft404_clear();
            SCRIPT_TIMEOUT_MS.store(30_000, Ordering::Relaxed);
            SCRIPT_CONCURRENCY.store(0, Ordering::Relaxed);
            CUR_HOST.with(|c| *c.borrow_mut() = None);
            CUR_DEADLINE.with(|c| c.set(None));
        }
    }
    impl Drop for NetTestGuard {
        fn drop(&mut self) {
            Self::reset();
        }
    }

    fn read_http_request(sock: &mut std::net::TcpStream) -> Option<String> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match sock.read(&mut byte) {
                Ok(0) => return None,
                Ok(_) => {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") || buf.len() > 16384 {
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                }
                Err(_) => return None,
            }
        }
    }

    /// Spawn a loopback HTTP server. `route(path) -> raw response bytes`.
    /// Returns (port, connection-count, request-count). One thread per
    /// connection, so keep-alive reuse shows up as a connection count of 1.
    fn serve<F>(route: F) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>)
    where
        F: Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = Arc::new(AtomicUsize::new(0));
        let reqs = Arc::new(AtomicUsize::new(0));
        let route = Arc::new(route);
        let conns_srv = conns.clone();
        let reqs_srv = reqs.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else { continue };
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let route = route.clone();
                let reqs_c = reqs_srv.clone();
                std::thread::spawn(move || {
                    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    while let Some(req) = read_http_request(&mut sock) {
                        reqs_c.fetch_add(1, Ordering::SeqCst);
                        let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                        if sock.write_all(&route(&path)).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, conns, reqs)
    }

    fn resp(status_line: &str, extra: &[&str], body: &str) -> Vec<u8> {
        let mut s = format!("HTTP/1.1 {status_line}\r\n");
        for h in extra {
            s.push_str(h);
            s.push_str("\r\n");
        }
        s.push_str(&format!("Content-Length: {}\r\nConnection: keep-alive\r\n\r\n", body.len()));
        s.push_str(body);
        s.into_bytes()
    }

    #[test]
    fn scope_check_enforces_perimeter() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        assert!(scope_check("127.0.0.1").is_ok());
        assert!(scope_check("127.0.0.2").is_err()); // different IP
        assert!(scope_check("evil.example").is_err()); // unknown host
        if let Ok(mut s) = SCOPE.write() {
            s.table.insert("target.lan".into(), "127.0.0.1".parse().unwrap());
            s.table.insert("other.lan".into(), "127.0.0.2".parse().unwrap());
        }
        assert!(scope_check("target.lan").is_ok()); // maps to host under exam
        assert!(scope_check("other.lan").is_err()); // maps elsewhere
        set_unsafe_scope(true);
        assert!(scope_check("evil.example").is_ok()); // bypass
    }

    #[test]
    fn join_and_host_parsing() {
        assert_eq!(join_url("http://h:8080/a/b", "/x").unwrap(), "http://h:8080/x");
        assert_eq!(join_url("http://h/a/b", "c").unwrap(), "http://h/a/c");
        assert_eq!(join_url("http://h/a/b", "http://o/z").unwrap(), "http://o/z");
        assert_eq!(join_url("https://h/a", "//cdn/z").unwrap(), "https://cdn/z");
        assert_eq!(url_host("http://127.0.0.1:80/x").unwrap(), "127.0.0.1");
        assert_eq!(url_host("https://[::1]:443/").unwrap(), "::1");
        assert_eq!(url_host("http://example.com/p").unwrap(), "example.com");
        assert_eq!(extract_title("<html><head><TITLE> Hello  World </title>"), "Hello World");
    }

    #[test]
    fn http_connection_is_reused() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, conns, _reqs) = serve(|_p| resp("200 OK", &[], "ok"));
        // Distinct paths so the 1.3b cache does not short-circuit the 2nd GET;
        // reuse of the pooled connection shows up as a connection count of 1.
        for path in ["/a", "/b"] {
            let url = format!("http://127.0.0.1:{port}{path}");
            let o = http_exchange(reqwest::Method::GET, &url, &[], None, None, true, Duration::from_secs(3));
            assert_eq!(o.status, 200, "both requests should succeed");
            assert_eq!(o.body, "ok");
        }
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(conns.load(Ordering::SeqCst), 1, "pool should reuse one connection");
    }

    #[test]
    fn redirect_internal_followed_external_blocked() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, _r) = serve(|path| match path {
            "/r" => resp("302 Found", &["Location: /final"], ""),
            "/final" => resp("200 OK", &[], "final"),
            "/ext" => resp("302 Found", &["Location: http://127.0.0.2:9/x"], ""),
            _ => resp("404 Not Found", &[], ""),
        });
        let base = format!("http://127.0.0.1:{port}");
        // internal redirect is followed
        let o = http_exchange(reqwest::Method::GET, &format!("{base}/r"), &[], None, None, true, Duration::from_secs(3));
        assert_eq!(o.status, 200);
        assert_eq!(o.body, "final");
        assert_eq!(o.redirects.len(), 1);
        assert!(o.final_url.ends_with("/final"), "final_url = {}", o.final_url);
        // external redirect is NOT followed: the 3xx is returned, not the target
        let o2 = http_exchange(reqwest::Method::GET, &format!("{base}/ext"), &[], None, None, true, Duration::from_secs(3));
        assert_eq!(o2.status, 302);
        assert_eq!(o2.location, "http://127.0.0.2:9/x");
        assert_eq!(o2.redirects.len(), 0, "out-of-scope hop is not in the followed chain");
    }

    #[test]
    fn header_map_and_body_truncation() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        if let Ok(mut c) = HTTP_CFG.write() {
            c.max_body = 100;
        }
        let big = "A".repeat(1000);
        let (port, _c, _r) = serve(move |_p| {
            resp("200 OK", &["X-Test: a", "X-Test: b", "Set-Cookie: s=1", "Set-Cookie: t=2"], &big)
        });
        let o = http_exchange(
            reqwest::Method::GET,
            &format!("http://127.0.0.1:{port}/h"),
            &[],
            None,
            None,
            true,
            Duration::from_secs(3),
        );
        assert_eq!(o.status, 200);
        assert!(o.truncated, "body should be truncated");
        assert_eq!(o.body.len(), 100);
        let xt = o.headers_map.get("x-test").and_then(|d| d.clone().into_string().ok()).unwrap();
        assert_eq!(xt, "a, b", "repeated headers joined with ', '");
        let cookies = o.headers_map.get("set-cookie").and_then(|d| d.clone().try_cast::<Array>()).unwrap();
        assert_eq!(cookies.len(), 2, "set-cookie becomes an array");
        assert!(o.headers_string.to_ascii_lowercase().contains("x-test: a"));
    }

    #[test]
    fn http_request_follow_false_sees_3xx() {
        // The mechanism behind the P3 (Grafana) fix: a follow:false probe sees
        // the real 302 instead of the followed 200.
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, _r) = serve(|path| match path {
            "/r" => resp("302 Found", &["Location: /final"], ""),
            "/final" => resp("200 OK", &[], "final"),
            _ => resp("404 Not Found", &[], ""),
        });
        let engine = build_engine();
        let url = format!("http://127.0.0.1:{port}/r");
        let mut scope = Scope::new();
        scope.push_constant("U", url);
        let st_nofollow: i64 = engine
            .eval_with_scope(&mut scope, r#"http_request(#{ url: U, follow: false }).status"#)
            .unwrap();
        assert_eq!(st_nofollow, 302, "follow:false sees the redirect");
        let st_follow: i64 = engine
            .eval_with_scope(&mut scope, r#"http_request(#{ url: U, follow: true }).status"#)
            .unwrap();
        assert_eq!(st_follow, 200, "follow:true lands on the target");
    }

    #[test]
    fn hostname_resolves_via_scope_table_only() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, _r) = serve(|_p| resp("200 OK", &[], "vhost"));
        // testhost is in the perimeter (maps to the target IP); otherhost is not.
        if let Ok(mut s) = SCOPE.write() {
            s.table.insert("testhost".into(), "127.0.0.1".parse().unwrap());
        }
        // Unknown hostname: denied before any DNS (distinct URL => distinct key).
        let denied = http_exchange(
            reqwest::Method::GET,
            &format!("http://otherhost:{port}/x"),
            &[],
            None,
            None,
            true,
            Duration::from_secs(3),
        );
        assert_eq!(denied.status, 0, "hostname not in scope is blocked");
        // In-scope hostname resolves to the target IP (via the scope DNS resolver).
        let ok = http_exchange(
            reqwest::Method::GET,
            &format!("http://testhost:{port}/x"),
            &[],
            None,
            None,
            true,
            Duration::from_secs(3),
        );
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, "vhost");
    }

    #[test]
    fn mmh3_and_base64_encodebytes_match_python() {
        // Authoritative: Python mmh3.hash("foo") == -156908512 (seed 0, signed).
        assert_eq!(mmh3_i32(b"foo"), -156908512);
        assert_eq!(mmh3_i32(b""), 0);
        // base64.encodebytes: newline every 76 chars + trailing newline.
        assert_eq!(base64_encodebytes(b"a"), b"YQ==\n");
        assert_eq!(base64_encodebytes(b"hi"), b"aGk=\n");
        assert_eq!(base64_encodebytes(b""), b""); // empty -> empty (Python parity)
        // 57 raw bytes -> exactly 76 base64 chars -> one line + one newline.
        let n57 = base64_encodebytes(&vec![b'x'; 57]);
        assert_eq!(n57.iter().filter(|&&c| c == b'\n').count(), 1);
        // 58 raw bytes -> 80 base64 chars -> two lines (76 + 4) + two newlines.
        let n58 = base64_encodebytes(&vec![b'x'; 58]);
        assert_eq!(n58.iter().filter(|&&c| c == b'\n').count(), 2);
    }

    #[test]
    fn favicon_hash_direct_and_link_fallback() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let fav = "FAVICON-BYTES-RUSTYMAP";
        let expected = mmh3_i32(&base64_encodebytes(fav.as_bytes())) as i64;
        assert_ne!(expected, 0);

        // 1) direct /favicon.ico
        let fav1 = fav.to_string();
        let (port, _c, _r) = serve(move |path| match path {
            "/favicon.ico" => resp("200 OK", &[], &fav1),
            _ => resp("404 Not Found", &[], ""),
        });
        assert_eq!(favicon_hash_impl(&format!("http://127.0.0.1:{port}")), expected);

        // 2) <link rel="icon"> fallback when /favicon.ico is missing
        let fav2 = fav.to_string();
        let (port2, _c2, _r2) = serve(move |path| match path {
            "/favicon.ico" => resp("404 Not Found", &[], ""),
            "/" => resp("200 OK", &[], r#"<html><head><link rel="icon" href="/static/f.ico"></head></html>"#),
            "/static/f.ico" => resp("200 OK", &[], &fav2),
            _ => resp("404 Not Found", &[], ""),
        });
        assert_eq!(favicon_hash_impl(&format!("http://127.0.0.1:{port2}")), expected);

        // No favicon anywhere -> 0.
        let (port3, _c3, _r3) = serve(|_p| resp("404 Not Found", &[], ""));
        assert_eq!(favicon_hash_impl(&format!("http://127.0.0.1:{port3}")), 0);
    }

    #[test]
    fn http_cache_dedups_safe_requests() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, reqs) = serve(|_p| resp("200 OK", &[], "x"));
        let url = format!("http://127.0.0.1:{port}/same");
        let a = http_exchange(reqwest::Method::GET, &url, &[], None, None, true, Duration::from_secs(3));
        let b = http_exchange(reqwest::Method::GET, &url, &[], None, None, true, Duration::from_secs(3));
        assert_eq!(a.status, 200);
        assert_eq!(b.status, 200);
        assert!(!a.from_cache, "first GET is a miss");
        assert!(b.from_cache, "second GET is served from cache");
        assert_eq!(reqs.load(Ordering::SeqCst), 1, "a repeated GET costs one network request");
        // POST is never cached: both reach the network.
        let purl = format!("http://127.0.0.1:{port}/p");
        for _ in 0..2 {
            let _ = http_exchange(
                reqwest::Method::POST,
                &purl,
                &[],
                Some("b"),
                Some("text/plain"),
                false,
                Duration::from_secs(3),
            );
        }
        assert_eq!(reqs.load(Ordering::SeqCst), 3, "1 GET + 2 uncached POST = 3 requests");
    }

    // ── 1.2 native helpers + Rhai modules ────────────────────────────────
    #[test]
    fn native_map_helpers() {
        let engine = build_engine();
        // scheme from the service (tunnel), not the port number.
        let u: String = engine
            .eval(r#"base_url(#{ port: 8443, ip: "10.0.0.5", service: #{ name: "http", tunnel: "ssl" } })"#)
            .unwrap();
        assert_eq!(u, "https://10.0.0.5:8443");
        // hostname preferred over ip; plain http.
        let u2: String = engine
            .eval(r#"base_url(#{ port: 8081, ip: "10.0.0.5", hostname: "web.lan", service: #{ name: "http" } })"#)
            .unwrap();
        assert_eq!(u2, "http://web.lan:8081");
        // IPv6 literal bracketed; no service -> http default.
        let u3: String = engine.eval(r#"base_url(#{ port: 80, ip: "::1" })"#).unwrap();
        assert_eq!(u3, "http://[::1]:80");
        // svc_text lowercases + concatenates product/version/extra/banner.
        let t: String = engine
            .eval(r#"svc_text(#{ service: #{ product: "Nginx", version: "1.25", banner: "Server: Nginx" } })"#)
            .unwrap();
        assert_eq!(t, "nginx 1.25 server: nginx");
        // has_service case-insensitive.
        assert!(engine.eval::<bool>(r#"has_service(#{ service: #{ name: "HTTP" } }, "http")"#).unwrap());
        assert!(!engine.eval::<bool>(r#"has_service(#{ service: #{ name: "ssh" } }, "http")"#).unwrap());
        // port_is list + range.
        assert!(engine.eval::<bool>(r#"port_is(#{ port: 8080 }, "80,443,8000-8100")"#).unwrap());
        assert!(!engine.eval::<bool>(r#"port_is(#{ port: 22 }, "80,443")"#).unwrap());
        // web_ports: only open web services (80 + 8443; not ssh, not closed).
        let n: i64 = engine
            .eval(
                r#"web_ports(#{ ports: [
                    #{ port: 80, state: "open", service: #{ name: "http" } },
                    #{ port: 22, state: "open", service: #{ name: "ssh" } },
                    #{ port: 8443, state: "open", service: #{ name: "http", tunnel: "ssl" } },
                    #{ port: 8080, state: "closed", service: #{ name: "http" } },
                ] }).len()"#,
            )
            .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn rhai_modules_importable() {
        let engine = build_engine();
        assert!(engine.eval::<bool>(r#"import "rm/util" as u; u::contains_any("hello world", ["x","world"])"#).unwrap());
        assert!(!engine.eval::<bool>(r#"import "rm/util" as u; u::contains_all("abc", ["a","z"])"#).unwrap());
        assert!(engine.eval::<bool>(r#"import "rm/http" as h; h::ok(#{ status: 204, body: "", redirects: [] })"#).unwrap());
        assert!(engine.eval::<bool>(r#"import "rm/http" as h; h::body_has(#{ status: 200, body: "Grafana", redirects: [] }, "grafana")"#).unwrap());
        assert_eq!(engine.eval::<String>(r#"import "rm/banner" as b; b::lc("HeLLo")"#).unwrap(), "hello");
        assert_eq!(engine.eval::<String>(r#"import "rm/banner" as b; b::first_line("SSH-2.0-X\r\nmore")"#).unwrap(), "SSH-2.0-X");
    }

    #[test]
    fn example_script_using_helpers() {
        // Detection-style script written with the 1.2 helpers (web_ports +
        // base_url + svc_text + port_is + an imported module) over a synthetic
        // host: finds the one open web server, by service not by port number.
        let engine = build_engine();
        let script = r#"
            import "rm/util" as util;
            let host = #{ ports: [
                #{ port: 8080, state: "open", ip: "10.0.0.9", service: #{ name: "http", product: "nginx" } },
                #{ port: 22, state: "open", ip: "10.0.0.9", service: #{ name: "ssh", product: "OpenSSH" } },
            ] };
            let found = [];
            for p in web_ports(host) {
                if util::contains_any(svc_text(p), ["nginx","apache"]) && port_is(p, "80,443,8000-9000") {
                    found.push(base_url(p));
                }
            }
            found
        "#;
        let found: Array = engine.eval(script).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].clone().into_string().unwrap(), "http://10.0.0.9:8080");
    }

    // ── 1.4 soft-404 ─────────────────────────────────────────────────────
    fn get_map(base: &str, path: &str) -> Map {
        http_exchange(
            reqwest::Method::GET,
            &format!("{base}{path}"),
            &[],
            None,
            None,
            false,
            Duration::from_secs(3),
        )
        .into_map()
    }

    #[test]
    fn soft404_respond_to_everything_suppressed() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, _r) = serve(|_p| resp("200 OK", &[], "ok"));
        let base = format!("http://127.0.0.1:{port}");
        let r = get_map(&base, "/admin");
        assert!(looks_like_404_impl(&r, 0.9), "answers-200-to-everything -> /admin looks like a 404");
    }

    #[test]
    fn soft404_real_404_and_real_page() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let (port, _c, _r) = serve(|path| {
            if path == "/known" {
                resp("200 OK", &[], "<h1>Dashboard</h1> unique real content here with many distinct words")
            } else {
                resp("404 Not Found", &[], "nope")
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        assert!(looks_like_404_impl(&get_map(&base, "/admin"), 0.9), "real 404");
        assert!(!looks_like_404_impl(&get_map(&base, "/known"), 0.9), "real 200 page (status != 404 baseline)");
    }

    #[test]
    fn soft404_custom_page_matched_real_page_not() {
        let _g = NetTestGuard::new();
        CUR_HOST.with(|c| *c.borrow_mut() = Some("127.0.0.1".parse().unwrap()));
        let soft = "<html><body><h1>Oops</h1><p>The page you requested could not be found on this \
                    web server. Please check the address and try again.</p><p>path: ";
        let (port, _c, _r) = serve(move |path| {
            if path == "/app" {
                resp(
                    "200 OK",
                    &[],
                    "Welcome to the realtime analytics dashboard with charts users sessions and revenue metrics",
                )
            } else {
                // Custom "not found" page with status 200 that echoes the path.
                resp("200 OK", &[], &format!("{soft}{path}</p></body></html>"))
            }
        });
        let base = format!("http://127.0.0.1:{port}");
        assert!(looks_like_404_impl(&get_map(&base, "/admin-panel"), 0.9), "custom status-200 not-found page -> soft 404");
        assert!(!looks_like_404_impl(&get_map(&base, "/app"), 0.9), "distinct real page is not a soft 404");
    }

    // ── 1.7 Finding v2 ───────────────────────────────────────────────────
    fn fmap(pairs: &[(&str, &str)]) -> Map {
        let mut m = Map::new();
        for (k, v) in pairs {
            m.insert((*k).into(), Dynamic::from((*v).to_string()));
        }
        m
    }

    #[test]
    fn finding_v2_old_script_defaults_and_serialization() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        // Old-style finding (severity + message + port only).
        let mut m = fmap(&[("severity", "high"), ("message", "boom")]);
        m.insert("port".into(), Dynamic::from(80i64));
        let f = finding_from_map(&m, "redis-no-auth", ip, Some("web.lan".into()));
        assert_eq!(f.title, "redis-no-auth"); // title defaults to script name
        assert_eq!(f.confidence, Confidence::Firm);
        assert_eq!(f.kind, Kind::Detect);
        assert_eq!(f.severity, Severity::High);
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["severity"], "high");
        assert_eq!(v["confidence"], "firm");
        assert_eq!(v["kind"], "detect");
        assert_eq!(v["host"], "10.0.0.5");
        assert_eq!(v["hostname"], "web.lan");
        assert_eq!(v["port"], 80);
        assert!(v.get("evidence").is_none(), "None fields are skipped");
        assert!(v.get("cves").is_none(), "empty vecs are skipped");
        // Invalid severity -> Info.
        let bad = finding_from_map(&fmap(&[("severity", "bogus")]), "s", ip, None);
        assert_eq!(bad.severity, Severity::Info);
    }

    #[test]
    fn redact_masks_a_fake_env() {
        let env = "DB_PASSWORD=supersecret123\n\
                   AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7abc\n\
                   API_KEY=AKIAIOSFODNN7EXAMPLE\n\
                   JWT=eyJhbGci.eyJzdWIi.sigpartxyz\n\
                   Authorization: Bearer eyJaaa.eyJbbb.ccdddd\n\
                   NORMAL=keepme\n\
                   -----BEGIN PRIVATE KEY-----\nMIIabcSECRETkey\n-----END PRIVATE KEY-----";
        let r = redact(env);
        assert!(!r.contains("supersecret123"), "password masked");
        assert!(r.contains("DB_PASSWORD=supe"), "key + first 4 chars kept");
        assert!(!r.contains("wJalrXUtnFEMIK7abc"), "aws secret masked");
        assert!(!r.contains("AKIAIOSFODNN7EXAMPLE"), "aws key id masked");
        assert!(!r.contains("eyJzdWIi"), "jwt masked");
        assert!(!r.contains("eyJbbb"), "bearer token masked");
        assert!(!r.contains("MIIabcSECRETkey"), "private key block masked");
        assert!(r.contains("keepme"), "non-secret value preserved");
    }

    #[test]
    fn dedup_merges_by_host_port_title() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let mk = |sev: &str, script: &str| {
            let mut m = fmap(&[("severity", sev), ("message", "m"), ("title", "same-title")]);
            m.insert("port".into(), Dynamic::from(80i64));
            finding_from_map(&m, script, ip, None)
        };
        let out = dedup_findings(vec![mk("low", "s1"), mk("high", "s2"), mk("medium", "s3")]);
        assert_eq!(out.len(), 1, "same (host,port,title) merge into one");
        assert_eq!(out[0].severity, Severity::High, "highest severity wins");
        assert_eq!(out[0].scripts.len(), 3, "all contributing scripts listed");
        // Different title stays separate.
        let a = {
            let mut m = fmap(&[("severity", "low"), ("title", "a")]);
            m.insert("port".into(), Dynamic::from(80i64));
            finding_from_map(&m, "x", ip, None)
        };
        let b = {
            let mut m = fmap(&[("severity", "low"), ("title", "b")]);
            m.insert("port".into(), Dynamic::from(80i64));
            finding_from_map(&m, "x", ip, None)
        };
        assert_eq!(dedup_findings(vec![a, b]).len(), 2);
    }

    // ── 1.6 execution: single runner, timeout, isolation, parallelism ─────
    fn mk_host(ip: [u8; 4]) -> HostResult {
        use crate::scanner::{PortResult, PortState};
        use crate::target::Target;
        HostResult {
            target: Target { ip: std::net::IpAddr::V4(ip.into()), hostname: None, zone: None },
            up: true,
            ports: vec![PortResult {
                port: 80,
                state: PortState::Open,
                rtt: Duration::from_millis(1),
                service: None,
            }],
            elapsed: Duration::from_millis(1),
            os: None,
            device: None,
            mac: None,
        }
    }

    #[test]
    fn parallel_matches_sequential() {
        let _g = NetTestGuard::new();
        let hosts = vec![mk_host([10, 0, 0, 1]), mk_host([10, 0, 0, 2]), mk_host([10, 0, 0, 3])];
        let scripts = vec![
            ("s-a".to_string(), r#"findings.push(#{severity:"info", message:host.ip, port:80});"#.to_string()),
            ("s-b".to_string(), r#"findings.push(#{severity:"low", message:"b", port:80});"#.to_string()),
        ];
        set_script_concurrency(1);
        let seq = run_all(scripts.clone(), &hosts, &[]);
        set_script_concurrency(8);
        let par = run_all(scripts.clone(), &hosts, &[]);
        assert_eq!(seq.len(), 6, "2 scripts x 3 hosts");
        assert_eq!(seq.len(), par.len());
        let key = |f: &Finding| (f.host.to_string(), f.port, f.title.clone(), f.message.clone());
        let ks: Vec<_> = seq.iter().map(key).collect();
        let kp: Vec<_> = par.iter().map(key).collect();
        assert_eq!(ks, kp, "parallel result is identical (deterministic sort) to sequential");
    }

    #[test]
    fn script_timeout_aborts_runaway() {
        let _g = NetTestGuard::new();
        set_script_timeout_secs(1);
        let hosts = vec![mk_host([10, 0, 0, 1])];
        let scripts = vec![(
            "slow".to_string(),
            r#"let i = 0; while i < 200 { sleep_ms(100); i += 1; } findings.push(#{severity:"info", message:"done", port:80});"#.to_string(),
        )];
        let t0 = Instant::now();
        let out = run_all(scripts, &hosts, &[]);
        let elapsed = t0.elapsed();
        assert!(out.is_empty(), "runaway script terminated before pushing a finding");
        assert!(elapsed < Duration::from_secs(5), "terminated near the 1s deadline (took {elapsed:?})");
    }

    #[test]
    fn isolation_error_doesnt_stop_others() {
        let _g = NetTestGuard::new();
        set_script_concurrency(1); // deterministic
        let hosts = vec![mk_host([10, 0, 0, 1])];
        let scripts = vec![
            ("bad".to_string(), r#"throw "boom";"#.to_string()),
            ("good".to_string(), r#"findings.push(#{severity:"info", message:"ok", port:80});"#.to_string()),
        ];
        let out = run_all(scripts, &hosts, &[]);
        assert_eq!(out.len(), 1, "the erroring script does not stop the good one");
        assert_eq!(out[0].title, "good");
    }

    // ── 2.3 differential: converted sig vs original script, same input ───
    fn host_with_service(port: u16, name: &str, banner: &str) -> HostResult {
        use crate::scanner::{PortResult, PortState};
        use crate::service_probe::ServiceInfo;
        use crate::target::Target;
        HostResult {
            target: Target { ip: "127.0.0.1".parse().unwrap(), hostname: None, zone: None },
            up: true,
            ports: vec![PortResult {
                port,
                state: PortState::Open,
                rtt: Duration::from_millis(1),
                service: Some(ServiceInfo {
                    name: Some(name.into()),
                    banner: (!banner.is_empty()).then(|| banner.into()),
                    ..Default::default()
                }),
            }],
            elapsed: Duration::from_millis(1),
            os: None,
            device: None,
            mac: None,
        }
    }

    #[test]
    fn differential_banner_sigs_match_scripts() {
        let _g = NetTestGuard::new();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("signatures");
        if !dir.exists() {
            return; // converter not run in this checkout
        }
        let sigs = crate::signatures::Signatures::load_dir(&dir).unwrap();
        let builtins = builtin_scripts();
        let src_of = |id: &str| -> &'static str {
            builtins.iter().find(|(n, _)| *n == id).map(|(_, s)| *s).expect("script present")
        };

        // Compatibility mode: on a fixture where the old script's fixed port AND
        // the service banner both hold, the original script and the converted
        // banner-form signature must BOTH fire (same (port, title)).
        let cases: &[(&str, &str, &str, u16)] = &[
            ("db-redis-banner", "redis", "redis_version:7.2.0", 6379),
            ("ssh-dropbear-detect", "ssh", "SSH-2.0-dropbear_2022.83", 22),
            ("ssh-cisco-detect", "ssh", "SSH-2.0-Cisco-1.25", 22),
            ("ftp-vsftpd-detect", "ftp", "220 (vsFTPd 3.0.5)", 21),
            ("smtp-postfix-banner", "smtp", "220 mail ESMTP Postfix", 25),
        ];
        for (id, svc, banner, port) in cases {
            let host = host_with_service(*port, svc, banner);
            let old = run_inline(&[(id, src_of(id))], std::slice::from_ref(&host), &[]);
            let new = run_signatures(&sigs, std::slice::from_ref(&host), &[]);
            assert!(old.iter().any(|f| &f.title == id), "old script {id} fires on its fixture");
            assert!(new.iter().any(|f| &f.title == id), "converted sig {id} fires (parity)");
        }

        // Negative: a redis port whose banner is NOT redis -> neither fires it.
        let host = host_with_service(6379, "redis", "PostgreSQL 14.2 ready");
        let old = run_inline(&[("db-redis-banner", src_of("db-redis-banner"))], std::slice::from_ref(&host), &[]);
        let new = run_signatures(&sigs, std::slice::from_ref(&host), &[]);
        assert!(!old.iter().any(|f| f.title == "db-redis-banner"), "old: no redis FP");
        assert!(!new.iter().any(|f| f.title == "db-redis-banner"), "sig: no redis FP");
    }

    #[test]
    fn differential_http_sig_fires_on_content() {
        // http-form: old script is port-bound (fixed port), the sig is
        // service-bound (intended D2b diff), so the clean check is that the
        // converted http sig fires on the matching web content.
        let _g = NetTestGuard::new();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("signatures");
        if !dir.exists() {
            return;
        }
        let sigs = crate::signatures::Signatures::load_dir(&dir).unwrap();
        let (port, _c, _r) = serve(|path| match path {
            "/" => resp("200 OK", &[], "Ollama is running"),
            _ => resp("404 Not Found", &[], ""),
        });
        let host = host_with_service(port, "http", "");
        let new = run_signatures(&sigs, std::slice::from_ref(&host), &[]);
        assert!(new.iter().any(|f| f.title == "ollama-exposed"), "ollama http sig fires on content");
    }

    #[test]
    fn differential_all_banner_sigs_parity() {
        // Comprehensive offline parity gate for 2.4: for EVERY converted
        // banner-form script, synthesize the banner it seeks and require the
        // original .rhai and the generated signature to BOTH fire. No lab.
        let _g = NetTestGuard::new();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("signatures");
        if !dir.exists() {
            return;
        }
        let sigs = crate::signatures::Signatures::load_dir(&dir).unwrap();
        let word_re = regex::Regex::new(r#"s\.contains\("([^"]+)"\)"#).unwrap();
        let port_re = regex::Regex::new(r"p\.port != (\d+)").unwrap();
        let mut checked = 0usize;
        let mut failures: Vec<String> = Vec::new();
        for (name, src) in builtin_scripts() {
            // same convertibility predicate as the converter's try_d_banner
            if !src.contains("let svc = p.service") || !src.contains("svc.banner") {
                continue;
            }
            let words: Vec<String> =
                word_re.captures_iter(src).filter_map(|c| c.get(1).map(|m| m.as_str().to_string())).collect();
            if words.len() != 1 || src.matches("findings.push").count() != 1 {
                continue;
            }
            let word = &words[0];
            let Some(port) = port_re.captures(src).and_then(|c| c.get(1)).and_then(|m| m.as_str().parse::<u16>().ok())
            else {
                continue;
            };
            // Non-web service name so run_signatures does no HTTP fetch; the
            // banner carries the word the script/sig look for.
            let host = host_with_service(port, "x", word);
            let old = run_inline(&[(name, src)], std::slice::from_ref(&host), &[]);
            let new = run_signatures(&sigs, std::slice::from_ref(&host), &[]);
            let old_fired = old.iter().any(|f| f.title.as_str() == name);
            let new_fired = new.iter().any(|f| f.title.as_str() == name);
            checked += 1;
            if !(old_fired && new_fired) {
                failures.push(format!("{name}: old={old_fired} new={new_fired} word='{word}' port={port}"));
            }
        }
        assert!(checked >= 100, "expected ~130 banner sigs exercised, got {checked}");
        assert!(failures.is_empty(), "parity failures ({}/{checked}):\n{}", failures.len(), failures.join("\n"));
        eprintln!("[differential] banner parity OK on {checked} converted signatures");
    }

    // ── 2.1b signature evaluation against a live (loopback) server ────────
    #[test]
    fn run_signatures_against_live_server() {
        let _g = NetTestGuard::new();
        let (port, _c, _r) = serve(|path| match path {
            "/" => resp("200 OK", &[], "<html><title>Welcome</title>nginx server here</html>"),
            _ => resp("404 Not Found", &[], ""),
        });
        use crate::scanner::{PortResult, PortState};
        use crate::service_probe::ServiceInfo;
        use crate::target::Target;
        let host = HostResult {
            target: Target { ip: "127.0.0.1".parse().unwrap(), hostname: None, zone: None },
            up: true,
            ports: vec![PortResult {
                port,
                state: PortState::Open,
                rtt: Duration::from_millis(1),
                service: Some(ServiceInfo { name: Some("http".into()), ..Default::default() }),
            }],
            elapsed: Duration::from_millis(1),
            os: None,
            device: None,
            mac: None,
        };
        let sigs = crate::signatures::Signatures::parse_str(
            "[[sig]]\nid=\"http-nginx-x\"\nseverity=\"info\"\nservice=[\"http\"]\n[sig.match]\nall=[{ path=\"/\", status=[200], all_words=[\"nginx\"] }]",
            "test",
        )
        .unwrap();
        let f = run_signatures(&sigs, &[host], &[]);
        assert_eq!(f.len(), 1, "signature matched the live server");
        assert_eq!(f[0].title, "http-nginx-x");
        assert_eq!(f[0].port, Some(port));
    }
}
