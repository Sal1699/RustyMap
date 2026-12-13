//! 2.1 Declarative signature engine (Fase 2).
//!
//! TOML signatures (`signatures/<category>/*.toml`) are deserialised with
//! `deny_unknown_fields`, validated and compiled once at load (regexes
//! included), then evaluated by a native matcher over an already-fetched set
//! of responses — producing the same `Finding` v2 as the Rhai scripts. The
//! network fetching + cache + soft-404 live above this module (Fase 1); the
//! evaluator here is pure, so every matcher is unit-testable offline.
//!
use crate::scripting::{Confidence, Finding, Kind, Severity};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

// ── Raw schema (serde, deny_unknown_fields) ───────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigFile {
    #[serde(default)]
    sig: Vec<RawSig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSig {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    category: String,
    #[serde(default = "d_detect")]
    kind: String,
    #[serde(default = "d_info")]
    severity: String,
    #[serde(default = "d_firm")]
    confidence: String,
    #[serde(default = "d_safe")]
    safety: String,
    #[serde(default)]
    service: Vec<String>,
    #[serde(default)]
    ports_hint: Vec<u16>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    message: Option<String>,
    // banner / TCP flat form
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    version: Option<String>,
    // http form
    #[serde(default, rename = "match")]
    match_: Option<RawCond>,
    #[serde(default)]
    extract: Option<RawExtract>,
}

fn d_detect() -> String {
    "detect".into()
}
fn d_info() -> String {
    "info".into()
}
fn d_firm() -> String {
    "firm".into()
}
fn d_safe() -> String {
    "safe".into()
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawCond {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    status: Vec<u16>,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    all_words: Vec<String>,
    #[serde(default)]
    none_words: Vec<String>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    header: Option<RawHeader>,
    #[serde(default)]
    json: Option<BTreeMap<String, toml::Value>>,
    #[serde(default)]
    favicon_hash: Option<i64>,
    #[serde(default)]
    not_baseline: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)] // advisory weight; the engine treats any match as a hit
    strength: Option<String>,
    #[serde(default)]
    any: Vec<RawCond>,
    #[serde(default)]
    all: Vec<RawCond>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHeader {
    name: String,
    regex: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawExtract {
    #[serde(default)]
    version: Option<RawExtractField>,
    #[serde(default)]
    cpe: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawExtractField {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    json_path: Option<String>,
    #[serde(default)]
    regex: Option<String>,
}

// ── Compiled form (regexes compiled once) ─────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Part {
    Body,
    Header,
    Title,
    All,
}

struct Cond {
    path: Option<String>,
    status: Vec<u16>,
    words: Vec<String>,      // lowercased
    all_words: Vec<String>,  // lowercased
    none_words: Vec<String>, // lowercased
    part: Part,
    regex: Option<Regex>,
    header: Option<(String, Regex)>, // (lowercased name, regex)
    json: Vec<(String, toml::Value)>,
    favicon_hash: Option<i64>,
    not_baseline: bool,
    any: Vec<Cond>,
    all: Vec<Cond>,
    has_leaf: bool,
}

enum Body {
    /// Banner/TCP form: a regex over a single source string.
    Banner {
        source: String,
        regex: Regex,
        product: Option<String>,
        version: Option<String>,
    },
    /// HTTP form: a (possibly nested) condition tree.
    Http(Cond),
}

struct ExtractField {
    path: Option<String>,
    json_path: Option<String>,
    regex: Option<Regex>,
}
struct Extract {
    version: Option<ExtractField>,
    cpe: Option<String>,
}

struct CompiledSig {
    id: String,
    // Metadata carried for `--script` sig-selection + gate reports; the pure
    // evaluator does not read these fields (service/kind/severity drive matching).
    #[allow(dead_code)]
    aliases: Vec<String>,
    #[allow(dead_code)]
    category: String,
    kind: Kind,
    severity: Severity,
    confidence: Confidence,
    #[allow(dead_code)]
    safety: String,
    service: Vec<String>, // lowercased; empty = any service
    #[allow(dead_code)]
    ports_hint: Vec<u16>,
    #[allow(dead_code)]
    references: Vec<String>,
    message: String,
    body: Body,
    extract: Option<Extract>,
}

/// A loaded, validated, compiled signature set.
pub struct Signatures {
    sigs: Vec<CompiledSig>,
}

// ── Evaluator input (pure) ────────────────────────────────────────────────

/// One fetched response for a path (filled by the scan layer; in tests, by hand).
#[derive(Default, Clone)]
pub struct SigResp {
    pub status: u16,
    pub body: String,
    pub headers: String, // "Name: value\r\n" block
    pub title: String,
    pub looks_like_404: bool,
}

/// Everything the evaluator needs for one port (no network).
#[derive(Default)]
pub struct SigTarget {
    pub host: Option<IpAddr>,
    pub hostname: Option<String>,
    pub port: u16,
    pub service: Option<String>, // the port's service name (lowercased compare)
    pub banner: String,
    pub product: String,
    pub version: String,
    pub svc_text: String,
    pub favicon_hash: Option<i64>,
    pub responses: HashMap<String, SigResp>, // path -> response
}

impl SigTarget {
    fn resp(&self, path: Option<&str>) -> Option<&SigResp> {
        self.responses.get(path.unwrap_or("/"))
    }
}

// ── Load / validate / compile ─────────────────────────────────────────────

fn compile_part(p: Option<&str>) -> Result<Part, String> {
    Ok(match p.unwrap_or("body").to_ascii_lowercase().as_str() {
        "body" => Part::Body,
        "header" | "headers" => Part::Header,
        "title" => Part::Title,
        "all" => Part::All,
        other => return Err(format!("invalid part '{other}'")),
    })
}

fn compile_cond(r: RawCond, sig_id: &str) -> Result<Cond, String> {
    let regex = match r.regex {
        Some(ref rx) => Some(Regex::new(rx).map_err(|e| format!("{sig_id}: bad regex '{rx}': {e}"))?),
        None => None,
    };
    let header = match r.header {
        Some(h) => {
            let re = Regex::new(&h.regex).map_err(|e| format!("{sig_id}: bad header regex: {e}"))?;
            Some((h.name.to_ascii_lowercase(), re))
        }
        None => None,
    };
    let json: Vec<(String, toml::Value)> = r.json.unwrap_or_default().into_iter().collect();
    let has_leaf = !r.status.is_empty()
        || !r.words.is_empty()
        || !r.all_words.is_empty()
        || !r.none_words.is_empty()
        || regex.is_some()
        || header.is_some()
        || !json.is_empty()
        || r.favicon_hash.is_some()
        || r.not_baseline.is_some();
    let lower = |v: Vec<String>| v.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    Ok(Cond {
        path: r.path,
        status: r.status,
        words: lower(r.words),
        all_words: lower(r.all_words),
        none_words: lower(r.none_words),
        part: compile_part(r.part.as_deref())?,
        regex,
        header,
        json,
        favicon_hash: r.favicon_hash,
        not_baseline: r.not_baseline.unwrap_or(false),
        any: r.any.into_iter().map(|c| compile_cond(c, sig_id)).collect::<Result<_, _>>()?,
        all: r.all.into_iter().map(|c| compile_cond(c, sig_id)).collect::<Result<_, _>>()?,
        has_leaf,
    })
}

fn compile_sig(r: RawSig) -> Result<CompiledSig, String> {
    let id = r.id.trim().to_string();
    if id.is_empty() {
        return Err("a [[sig]] has an empty id".into());
    }
    let severity = Severity::parse_lenient(&r.severity)
        .ok_or_else(|| format!("{id}: invalid severity '{}'", r.severity))?;
    let confidence = Confidence::parse_lenient(&r.confidence)
        .ok_or_else(|| format!("{id}: invalid confidence '{}'", r.confidence))?;
    let kind = Kind::parse_lenient(&r.kind).ok_or_else(|| format!("{id}: invalid kind '{}'", r.kind))?;
    if !matches!(r.safety.as_str(), "safe" | "intrusive" | "dos") {
        return Err(format!("{id}: invalid safety '{}'", r.safety));
    }
    if r.service.is_empty() && r.ports_hint.is_empty() {
        return Err(format!("{id}: needs `service` (or `ports_hint` as fallback)"));
    }
    let body = if let Some(src) = r.source {
        // banner / TCP flat form
        let rx = r
            .regex
            .ok_or_else(|| format!("{id}: banner form needs `regex`"))?;
        Body::Banner {
            source: src.to_ascii_lowercase(),
            regex: Regex::new(&rx).map_err(|e| format!("{id}: bad regex '{rx}': {e}"))?,
            product: r.product,
            version: r.version,
        }
    } else {
        let cond = r.match_.ok_or_else(|| format!("{id}: needs [sig.match] or a banner `source`"))?;
        Body::Http(compile_cond(cond, &id)?)
    };
    let extract = match r.extract {
        Some(e) => Some(Extract {
            version: match e.version {
                Some(f) => Some(ExtractField {
                    path: f.path,
                    json_path: f.json_path,
                    regex: match f.regex {
                        Some(rx) => Some(Regex::new(&rx).map_err(|e| format!("{id}: bad extract regex: {e}"))?),
                        None => None,
                    },
                }),
                None => None,
            },
            cpe: e.cpe,
        }),
        None => None,
    };
    let message = r.message.unwrap_or(r.description);
    Ok(CompiledSig {
        id,
        aliases: r.aliases,
        category: r.category,
        kind,
        severity,
        confidence,
        safety: r.safety,
        service: r.service.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
        ports_hint: r.ports_hint,
        references: r.references,
        message,
        body,
        extract,
    })
}

impl Signatures {
    /// Parse + validate + compile one TOML document. `file` is used in errors.
    pub fn parse_str(text: &str, file: &str) -> Result<Signatures, String> {
        let raw: SigFile = toml::from_str(text).map_err(|e| format!("{file}: {e}"))?;
        let mut sigs = Vec::with_capacity(raw.sig.len());
        let mut seen = std::collections::HashSet::new();
        for rs in raw.sig {
            let c = compile_sig(rs).map_err(|e| format!("{file}: {e}"))?;
            if !seen.insert(c.id.clone()) {
                return Err(format!("{file}: duplicate sig id '{}'", c.id));
            }
            sigs.push(c);
        }
        Ok(Signatures { sigs })
    }

    /// Number of loaded signatures (for the Phase 2 gate report).
    #[allow(dead_code)] // reader lands with the gate report / converter output
    pub fn len(&self) -> usize {
        self.sigs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sigs.is_empty()
    }

    /// All ids + aliases (for `--script` selection).
    #[allow(dead_code)] // wired when --script accepts sig ids/aliases (builtin sigs exist)
    pub fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        for s in &self.sigs {
            v.push(s.id.clone());
            v.extend(s.aliases.iter().cloned());
        }
        v
    }

    /// Distinct (method is always GET here) paths a sig set wants for a service,
    /// so the scan layer can fetch each once. Banner sigs contribute none.
    pub fn paths_for_service(&self, service: &str) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.sigs {
            if !s.matches_service(service) {
                continue;
            }
            if let Body::Http(c) = &s.body {
                collect_paths(c, &mut out);
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// True if any sig compatible with `service` uses a `favicon_hash` matcher,
    /// so the scan layer only pays for the favicon fetch when it's needed.
    pub fn needs_favicon(&self, service: &str) -> bool {
        self.sigs.iter().any(|s| {
            s.matches_service(service)
                && matches!(&s.body, Body::Http(c) if cond_uses_favicon(c))
        })
    }

    /// Evaluate every compatible sig against the target, returning findings.
    pub fn evaluate(&self, t: &SigTarget) -> Vec<Finding> {
        let svc = t.service.as_deref().unwrap_or("").to_ascii_lowercase();
        let mut out = Vec::new();
        for s in &self.sigs {
            if !s.matches_service(&svc) {
                continue;
            }
            if let Some(f) = s.eval(t) {
                out.push(f);
            }
        }
        out
    }
}

fn collect_paths(c: &Cond, out: &mut Vec<String>) {
    if let Some(p) = &c.path {
        out.push(p.clone());
    }
    for sub in c.any.iter().chain(c.all.iter()) {
        collect_paths(sub, out);
    }
}

fn cond_uses_favicon(c: &Cond) -> bool {
    c.favicon_hash.is_some() || c.any.iter().chain(c.all.iter()).any(cond_uses_favicon)
}

/// Built-in signatures embedded in the binary (Fase 2.4). Banner + single-check
/// http sigs are generated by `cargo xtask sig-migrate`; the OR/header/`any`
/// http-exposure sigs are hand-maintained in `web-exposure.toml`. The
/// `generated_signatures_dir_parses_and_compiles` test validates the same files
/// on disk, so a parse/merge failure here is a build-time invariant.
pub fn builtin() -> Signatures {
    const FILES: &[(&str, &str)] = &[
        ("ai.toml", include_str!("../signatures/ai.toml")),
        ("database.toml", include_str!("../signatures/database.toml")),
        ("db.toml", include_str!("../signatures/db.toml")),
        ("dns.toml", include_str!("../signatures/dns.toml")),
        ("ftp.toml", include_str!("../signatures/ftp.toml")),
        ("http.toml", include_str!("../signatures/http.toml")),
        ("ics.toml", include_str!("../signatures/ics.toml")),
        ("imap.toml", include_str!("../signatures/imap.toml")),
        ("iot.toml", include_str!("../signatures/iot.toml")),
        ("ldap.toml", include_str!("../signatures/ldap.toml")),
        ("mail.toml", include_str!("../signatures/mail.toml")),
        ("mgmt.toml", include_str!("../signatures/mgmt.toml")),
        ("misc.toml", include_str!("../signatures/misc.toml")),
        ("monitoring.toml", include_str!("../signatures/monitoring.toml")),
        ("pop3.toml", include_str!("../signatures/pop3.toml")),
        ("rdp.toml", include_str!("../signatures/rdp.toml")),
        ("sip.toml", include_str!("../signatures/sip.toml")),
        ("smtp.toml", include_str!("../signatures/smtp.toml")),
        ("ssh.toml", include_str!("../signatures/ssh.toml")),
        ("telnet.toml", include_str!("../signatures/telnet.toml")),
        ("vnc.toml", include_str!("../signatures/vnc.toml")),
        ("voip.toml", include_str!("../signatures/voip.toml")),
        ("web-exposure.toml", include_str!("../signatures/web-exposure.toml")),
    ];
    let mut all = Signatures { sigs: Vec::new() };
    for (name, text) in FILES {
        let set = Signatures::parse_str(text, name).expect("builtin signature parse");
        all.merge(set).expect("builtin signature merge");
    }
    all
}

impl Signatures {
    /// An empty set (e.g. `--no-builtin-scripts` with no `--signatures`).
    pub fn empty() -> Signatures {
        Signatures { sigs: Vec::new() }
    }
}

impl Signatures {
    /// Load + validate every `*.toml` under a directory (recursively), merging
    /// all signature sets. Used by `--signatures <dir>`.
    pub fn load_dir(dir: &std::path::Path) -> Result<Signatures, String> {
        let mut all = Signatures { sigs: Vec::new() };
        let mut stack = vec![dir.to_path_buf()];
        let mut seen = std::collections::HashSet::new();
        while let Some(d) = stack.pop() {
            let rd = std::fs::read_dir(&d).map_err(|e| format!("read {}: {e}", d.display()))?;
            let mut entries: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|x| x.to_str()) == Some("toml") {
                    let text = std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
                    let set = Signatures::parse_str(&text, &p.display().to_string())?;
                    for s in set.sigs {
                        if !seen.insert(s.id.clone()) {
                            return Err(format!("duplicate sig id '{}' across files", s.id));
                        }
                        all.sigs.push(s);
                    }
                }
            }
        }
        Ok(all)
    }

    /// Append another set's signatures (built-in + user), rejecting id clashes.
    pub fn merge(&mut self, other: Signatures) -> Result<(), String> {
        let existing: std::collections::HashSet<&str> = self.sigs.iter().map(|s| s.id.as_str()).collect();
        for s in &other.sigs {
            if existing.contains(s.id.as_str()) {
                return Err(format!("duplicate sig id '{}'", s.id));
            }
        }
        self.sigs.extend(other.sigs);
        Ok(())
    }
}

impl CompiledSig {
    fn matches_service(&self, svc: &str) -> bool {
        self.service.is_empty() || self.service.iter().any(|s| s == svc)
    }

    fn eval(&self, t: &SigTarget) -> Option<Finding> {
        let matched = match &self.body {
            Body::Banner { source, regex, product, version } => {
                let text = banner_source_text(source, t);
                if let Some(caps) = regex.captures(&text) {
                    // banner match: build the finding with product/version from captures
                    let prod = product.clone().map(|p| subst_caps(&p, &caps));
                    let ver = version.clone().map(|v| subst_caps(&v, &caps));
                    return Some(self.finding(t, prod, ver, None));
                }
                false
            }
            Body::Http(cond) => eval_cond(cond, t),
        };
        if !matched {
            return None;
        }
        // http match: run extract for version + cpe
        let (ver, cpe) = self.run_extract(t);
        Some(self.finding(t, self.extract_product(), ver, cpe))
    }

    fn extract_product(&self) -> Option<String> {
        None // http sigs name the product via `message`/id; product comes from banner form
    }

    fn run_extract(&self, t: &SigTarget) -> (Option<String>, Option<String>) {
        let Some(ex) = &self.extract else {
            return (None, None);
        };
        let mut version = None;
        if let Some(vf) = &ex.version {
            let resp = t.resp(vf.path.as_deref());
            if let Some(jp) = &vf.json_path {
                if let Some(r) = resp {
                    version = json_lookup(&r.body, jp).and_then(|v| json_scalar_string(&v));
                }
            } else if let Some(re) = &vf.regex {
                if let Some(r) = resp {
                    version = re.captures(&r.body).and_then(|c| c.get(1)).map(|m| m.as_str().to_string());
                }
            }
        }
        let cpe = ex.cpe.as_ref().map(|tpl| match &version {
            Some(v) => tpl.replace("{version}", v),
            None => tpl.replace("{version}", "-"),
        });
        (version, cpe)
    }

    fn finding(&self, t: &SigTarget, product: Option<String>, version: Option<String>, cpe: Option<String>) -> Finding {
        Finding {
            script: self.id.clone(),
            host: t.host.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            hostname: t.hostname.clone(),
            port: Some(t.port),
            severity: self.severity,
            confidence: self.confidence,
            kind: self.kind,
            title: self.id.clone(),
            message: self.message.clone(),
            evidence: None,
            product,
            version,
            cpe,
            cves: Vec::new(),
            url: None,
            remediation: None,
            scripts: vec![self.id.clone()],
        }
    }
}

fn banner_source_text(source: &str, t: &SigTarget) -> String {
    if let Some(name) = source.strip_prefix("header:") {
        // header value from the "/" response
        if let Some(r) = t.resp(None) {
            return header_value(&r.headers, name).unwrap_or_default();
        }
        return String::new();
    }
    match source {
        "banner" => t.banner.clone(),
        "product" => t.product.clone(),
        "version" => t.version.clone(),
        "svc_text" => t.svc_text.clone(),
        _ => String::new(),
    }
}

/// `$1`/`$2` capture substitution for banner product/version templates.
fn subst_caps(tpl: &str, caps: &regex::Captures) -> String {
    let mut out = String::new();
    let bytes = tpl.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let n = (bytes[i + 1] - b'0') as usize;
            if let Some(m) = caps.get(n) {
                out.push_str(m.as_str());
            }
            i += 2;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    let want = name.to_ascii_lowercase();
    for line in headers.split("\r\n").flat_map(|l| l.split('\n')) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().to_ascii_lowercase() == want {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn part_text<'a>(part: Part, r: &'a SigResp) -> std::borrow::Cow<'a, str> {
    match part {
        Part::Body => std::borrow::Cow::Borrowed(&r.body),
        Part::Header => std::borrow::Cow::Borrowed(&r.headers),
        Part::Title => std::borrow::Cow::Borrowed(&r.title),
        Part::All => std::borrow::Cow::Owned(format!("{}\n{}\n{}", r.body, r.headers, r.title)),
    }
}

fn eval_cond(c: &Cond, t: &SigTarget) -> bool {
    // leaf predicates (AND) against the response at this node's path
    if c.has_leaf {
        let resp = match t.resp(c.path.as_deref()) {
            Some(r) => r,
            None => return false,
        };
        if !eval_leaf(c, resp, t) {
            return false;
        }
    }
    if !c.all.is_empty() && !c.all.iter().all(|sub| eval_cond(sub, t)) {
        return false;
    }
    if !c.any.is_empty() && !c.any.iter().any(|sub| eval_cond(sub, t)) {
        return false;
    }
    // A node with nothing (no leaf, no any/all) matches vacuously.
    true
}

fn eval_leaf(c: &Cond, r: &SigResp, t: &SigTarget) -> bool {
    if !c.status.is_empty() && !c.status.contains(&r.status) {
        return false;
    }
    if c.not_baseline && r.looks_like_404 {
        return false;
    }
    if !c.words.is_empty() || !c.all_words.is_empty() || !c.none_words.is_empty() {
        let hay = part_text(c.part, r).to_ascii_lowercase();
        if !c.words.is_empty() && !c.words.iter().any(|w| hay.contains(w)) {
            return false;
        }
        if !c.all_words.iter().all(|w| hay.contains(w)) {
            return false;
        }
        if c.none_words.iter().any(|w| hay.contains(w)) {
            return false;
        }
    }
    if let Some(re) = &c.regex {
        let hay = part_text(c.part, r);
        if !re.is_match(&hay) {
            return false;
        }
    }
    if let Some((name, re)) = &c.header {
        match header_value(&r.headers, name) {
            Some(v) if re.is_match(&v) => {}
            _ => return false,
        }
    }
    if !c.json.is_empty() {
        let parsed: serde_json::Value = match serde_json::from_str(&r.body) {
            Ok(v) => v,
            Err(_) => return false,
        };
        for (path, expected) in &c.json {
            match json_lookup_value(&parsed, path) {
                Some(got) => {
                    if !toml_json_eq(expected, got) {
                        return false;
                    }
                }
                None => return false,
            }
        }
    }
    if let Some(expected) = c.favicon_hash {
        if t.favicon_hash != Some(expected) {
            return false;
        }
    }
    true
}

/// Navigate a dotted path in a JSON string, returning the value if present.
fn json_lookup(body: &str, path: &str) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    json_lookup_value(&v, path).cloned()
}
fn json_lookup_value<'a>(v: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = v;
    for key in path.split('.') {
        cur = cur.get(key)?;
    }
    Some(cur)
}
fn json_scalar_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
/// Compare a TOML expected value against a JSON value. The string "*" means
/// "exists" (any value).
fn toml_json_eq(expected: &toml::Value, got: &serde_json::Value) -> bool {
    match expected {
        toml::Value::String(s) if s == "*" => true,
        toml::Value::String(s) => got.as_str() == Some(s.as_str()),
        toml::Value::Integer(i) => got.as_i64() == Some(*i),
        toml::Value::Boolean(b) => got.as_bool() == Some(*b),
        toml::Value::Float(f) => got.as_f64() == Some(*f),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str, headers: &str, title: &str) -> SigResp {
        SigResp { status, body: body.into(), headers: headers.into(), title: title.into(), looks_like_404: false }
    }
    fn target(service: &str, resps: &[(&str, SigResp)]) -> SigTarget {
        let mut t = SigTarget {
            service: Some(service.into()),
            port: 80,
            host: Some("10.0.0.1".parse().unwrap()),
            ..Default::default()
        };
        for (p, r) in resps {
            t.responses.insert((*p).into(), r.clone());
        }
        t
    }
    fn load(toml: &str) -> Signatures {
        Signatures::parse_str(toml, "test.toml").unwrap()
    }

    #[test]
    fn load_validates_schema() {
        // valid http + banner forms
        let s = load(
            r#"
            [[sig]]
            id = "http-x-detect"
            service = ["http"]
            [sig.match]
            all = [ { path = "/x", status = [200], all_words = ["hello"] } ]

            [[sig]]
            id = "http-nginx-banner"
            kind = "banner"
            service = ["http"]
            source = "header:server"
            regex = '(?i)\bnginx(?:/([\d.]+))?'
            product = "nginx"
            version = "$1"
            "#,
        );
        assert_eq!(s.len(), 2);
        assert!(s.names().contains(&"http-x-detect".to_string()));

        // deny_unknown_fields
        let e = Signatures::parse_str("[[sig]]\nid=\"a\"\nservice=[\"http\"]\nbogus=1\n[sig.match]\nall=[]", "f").err().unwrap();
        assert!(e.contains("bogus") || e.to_lowercase().contains("unknown"), "{e}");
        // invalid severity names the id
        let e = Signatures::parse_str("[[sig]]\nid=\"bad-sev\"\nseverity=\"nope\"\nservice=[\"http\"]\n[sig.match]\nall=[]", "f").err().unwrap();
        assert!(e.contains("bad-sev") && e.contains("severity"), "{e}");
        // missing service AND ports_hint
        let e = Signatures::parse_str("[[sig]]\nid=\"no-svc\"\n[sig.match]\nall=[]", "f").err().unwrap();
        assert!(e.contains("no-svc") && e.contains("service"), "{e}");
        // duplicate id
        let e = Signatures::parse_str("[[sig]]\nid=\"d\"\nservice=[\"http\"]\n[sig.match]\nall=[]\n[[sig]]\nid=\"d\"\nservice=[\"http\"]\n[sig.match]\nall=[]", "f").err().unwrap();
        assert!(e.contains("duplicate") && e.contains('d'), "{e}");
        // bad regex
        let e = Signatures::parse_str("[[sig]]\nid=\"br\"\nservice=[\"http\"]\nsource=\"banner\"\nregex=\"(unclosed\"", "f").err().unwrap();
        assert!(e.contains("br") && e.to_lowercase().contains("regex"), "{e}");
    }

    #[test]
    fn service_filter_skips_incompatible() {
        let s = load("[[sig]]\nid=\"http-only\"\nservice=[\"http\"]\n[sig.match]\nall=[{ path=\"/\", status=[200] }]");
        let t = target("ssh", &[("/", resp(200, "", "", ""))]);
        assert!(s.evaluate(&t).is_empty(), "http sig must not run against ssh");
        let t2 = target("http", &[("/", resp(200, "", "", ""))]);
        assert_eq!(s.evaluate(&t2).len(), 1);
    }

    #[test]
    fn matchers_status_words_regex_header_not_baseline() {
        let s = load(
            r#"
            [[sig]]
            id = "m"
            severity = "medium"
            service = ["http"]
            [sig.match]
            all = [
              { path = "/p", status = [200, 403], all_words = ["admin","panel"], none_words = ["error"], not_baseline = true },
              { path = "/p", regex = 'v(\d+\.\d+)' },
              { path = "/p", header = { name = "server", regex = "(?i)apache" } },
            ]
            "#,
        );
        let ok = resp(200, "Admin PANEL v1.2 ready", "Server: Apache/2.4\r\n", "");
        assert_eq!(s.evaluate(&target("http", &[("/p", ok)])).len(), 1);
        // wrong status
        let bad_status = resp(500, "admin panel v1.2", "Server: Apache\r\n", "");
        assert!(s.evaluate(&target("http", &[("/p", bad_status)])).is_empty());
        // none_words trips
        let has_error = resp(200, "admin panel v1.2 error", "Server: Apache\r\n", "");
        assert!(s.evaluate(&target("http", &[("/p", has_error)])).is_empty());
        // looks_like_404 trips not_baseline
        let mut soft = resp(200, "admin panel v1.2", "Server: Apache\r\n", "");
        soft.looks_like_404 = true;
        assert!(s.evaluate(&target("http", &[("/p", soft)])).is_empty());
        // header regex miss
        let nohdr = resp(200, "admin panel v1.2", "Server: nginx\r\n", "");
        assert!(s.evaluate(&target("http", &[("/p", nohdr)])).is_empty());
    }

    #[test]
    fn matcher_part_header_and_title() {
        let s = load("[[sig]]\nid=\"t\"\nservice=[\"http\"]\n[sig.match]\nall=[{ path=\"/\", words=[\"welcome\"], part=\"title\" }]");
        let hit = resp(200, "no match in body", "", "Welcome Home");
        assert_eq!(s.evaluate(&target("http", &[("/", hit)])).len(), 1);
        let miss = resp(200, "welcome in body only", "", "Other");
        assert!(s.evaluate(&target("http", &[("/", miss)])).is_empty());
    }

    #[test]
    fn matcher_any_nesting() {
        let s = load("[[sig]]\nid=\"a\"\nservice=[\"http\"]\n[sig.match]\nany=[{ path=\"/a\", status=[200] },{ path=\"/b\", all_words=[\"x\"] }]");
        // first branch matches
        assert_eq!(s.evaluate(&target("http", &[("/a", resp(200, "", "", "")), ("/b", resp(404, "", "", ""))])).len(), 1);
        // second branch matches
        assert_eq!(s.evaluate(&target("http", &[("/a", resp(500, "", "", "")), ("/b", resp(200, "x here", "", ""))])).len(), 1);
        // neither
        assert!(s.evaluate(&target("http", &[("/a", resp(500, "", "", "")), ("/b", resp(200, "none", "", ""))])).is_empty());
    }

    #[test]
    fn matcher_json_equality_existence_and_extract() {
        let s = load(
            r#"
            [[sig]]
            id = "http-grafana-detect"
            service = ["http"]
            [sig.match]
            any = [ { path = "/api/health", status = [200], json = { database = "ok" } } ]
            [sig.extract]
            version = { path = "/api/health", json_path = "version" }
            cpe = "cpe:2.3:a:grafana:grafana:{version}:*:*:*:*:*:*:*"
            "#,
        );
        let hit = resp(200, r#"{"database":"ok","version":"9.1.0"}"#, "", "");
        let f = s.evaluate(&target("http", &[("/api/health", hit)]));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].version.as_deref(), Some("9.1.0"));
        assert_eq!(f[0].cpe.as_deref(), Some("cpe:2.3:a:grafana:grafana:9.1.0:*:*:*:*:*:*:*"));
        // wrong value
        let no = resp(200, r#"{"database":"locked"}"#, "", "");
        assert!(s.evaluate(&target("http", &[("/api/health", no)])).is_empty());
        // existence wildcard
        let s2 = load("[[sig]]\nid=\"j\"\nservice=[\"http\"]\n[sig.match]\nall=[{ path=\"/\", json={ version=\"*\" } }]");
        assert_eq!(s2.evaluate(&target("http", &[("/", resp(200, r#"{"version":"anything"}"#, "", ""))])).len(), 1);
        assert!(s2.evaluate(&target("http", &[("/", resp(200, r#"{"other":1}"#, "", ""))])).is_empty());
    }

    #[test]
    fn matcher_favicon_hash() {
        let s = load("[[sig]]\nid=\"fav\"\nservice=[\"http\"]\n[sig.match]\nall=[{ favicon_hash = 81586312 }]");
        let mut t = target("http", &[("/", resp(200, "", "", ""))]);
        t.favicon_hash = Some(81586312);
        assert_eq!(s.evaluate(&t).len(), 1);
        t.favicon_hash = Some(999);
        assert!(s.evaluate(&t).is_empty());
    }

    #[test]
    fn banner_form_product_version() {
        let s = load("[[sig]]\nid=\"http-nginx-banner\"\nkind=\"banner\"\nservice=[\"http\"]\nsource=\"header:server\"\nregex='(?i)\\bnginx(?:/([\\d.]+))?'\nproduct=\"nginx\"\nversion=\"$1\"");
        let t = target("http", &[("/", resp(200, "", "Server: nginx/1.25.3\r\n", ""))]);
        let f = s.evaluate(&t);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].product.as_deref(), Some("nginx"));
        assert_eq!(f[0].version.as_deref(), Some("1.25.3"));
        assert_eq!(f[0].kind, Kind::Banner);
        // no nginx header -> no match
        let t2 = target("http", &[("/", resp(200, "", "Server: apache\r\n", ""))]);
        assert!(s.evaluate(&t2).is_empty());
    }

    #[test]
    fn generated_signatures_dir_parses_and_compiles() {
        // Validates every TOML the 2.2 converter emitted: parse + deny_unknown
        // + compile (regexes, enums, service/ports_hint) + no id clash.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("signatures");
        if !dir.exists() {
            return; // converter not run in this checkout
        }
        let sigs = Signatures::load_dir(&dir).expect("signatures/ must parse + compile");
        assert!(sigs.len() >= 100, "expected the converted sigs, got {}", sigs.len());
    }

    #[test]
    fn emits_finding_v2_fields() {
        let s = load("[[sig]]\nid=\"http-x\"\nseverity=\"high\"\nconfidence=\"certain\"\nkind=\"exposure\"\ncategory=\"web\"\nmessage=\"X exposed\"\nservice=[\"http\"]\n[sig.match]\nall=[{ path=\"/\", status=[200] }]");
        let f = &s.evaluate(&target("http", &[("/", resp(200, "", "", ""))]))[0];
        assert_eq!(f.title, "http-x");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.confidence, Confidence::Certain);
        assert_eq!(f.kind, Kind::Exposure);
        assert_eq!(f.message, "X exposed");
        assert_eq!(f.port, Some(80));
    }
}
