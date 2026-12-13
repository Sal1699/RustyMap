//! RustyMap dev tooling.
//!
//! `cargo xtask script-audit` statically analyses every `scripts/*.rhai`
//! built-in script and recomputes the metrics from section 2 of the
//! scripting-refactor plan (fixed ports, http/https-by-port, `== 302`
//! checks, service-name misuse, duplicate pairs, metadata gaps,
//! `json_parse`/`http_post`/`args` adoption) plus a structural
//! classification into the 5 repeated schemas.
//!
//! Output:
//!   * a Markdown table on stdout (estimate vs measured);
//!   * `docs/refactor/metrics/<version>.json` — the official baseline;
//!   * `docs/refactor/SCHEMI.md` — the 5 schemas, each with a recognizer,
//!     an example and the full file list, plus a near-miss list.
//!
//! `--check` recomputes in memory, compares against the latest committed
//! metrics JSON and exits non-zero if any metric got worse (debt metrics
//! may only go down, adoption metrics may only go up). Intended for CI.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use regex::Regex;
use serde::{Deserialize, Serialize};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("script-audit") => {
            let check = args.iter().any(|a| a == "--check");
            match run_audit(check) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("xtask script-audit: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("sig-migrate") => {
            let check = args.iter().any(|a| a == "--check");
            match run_sig_migrate(check) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("xtask sig-migrate: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!(
                "usage: cargo xtask [script-audit|sig-migrate] [--check]\n  (unknown command: {})",
                other.unwrap_or("<none>")
            );
            ExitCode::FAILURE
        }
    }
}

// --------------------------------------------------------------------------
// Repo layout
// --------------------------------------------------------------------------

/// Workspace root = parent of this crate's manifest dir (`.../xtask`).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has a parent dir")
        .to_path_buf()
}

fn read_version(root: &Path) -> String {
    let cargo = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let re = Regex::new(r#"(?m)^version\s*=\s*"([^"]+)""#).unwrap();
    re.captures(&cargo)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .expect("version in root Cargo.toml")
}

// --------------------------------------------------------------------------
// Parsing & metrics
// --------------------------------------------------------------------------

struct Script {
    file: String,
    meta: BTreeMap<String, String>,
    /// All non-comment lines joined with `\n`.
    code: String,
    /// Normalised source for duplicate detection: non-comment, non-empty
    /// lines, each trimmed and whitespace-collapsed.
    norm: String,
}

fn parse_script(path: &Path) -> Script {
    let text = fs::read_to_string(path).expect("read script");
    let file = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut meta = BTreeMap::new();
    let mut code_lines: Vec<&str> = Vec::new();

    for line in text.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("//") {
            let rest = rest.trim_start();
            if let Some(at) = rest.strip_prefix('@') {
                if let Some((k, v)) = at.split_once(':') {
                    meta.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            // comment lines never contribute to code
        } else {
            code_lines.push(line);
        }
    }

    let code = code_lines.join("\n");
    let norm = code_lines
        .iter()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");

    Script {
        file,
        meta,
        code,
        norm,
    }
}

/// Normalised source with string/template/number literals masked, so two
/// scripts that differ only in "data written as code" collapse together.
/// This is the sense of the section-2 estimate ("cambiano solo stringhe e
/// numeri"); the unmasked `norm` is the stricter exact-source comparison.
fn masked_norm(code: &str, re: &Res) -> String {
    let s = re.mask_tmpl.replace_all(code, "`T`");
    let s = re.mask_str.replace_all(&s, "\"S\"");
    let s = re.mask_num.replace_all(&s, "N");
    s.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Compiled recognizers, built once.
struct Res {
    fixed_ports: Regex,
    port_eq: Regex,
    scheme_if: Regex,
    check_302: Regex,
    service_name: Regex,
    http_get: Regex,
    http_post: Regex,
    tcp_send: Regex,
    udp_send: Regex,
    json_parse: Regex,
    args: Regex,
    mask_tmpl: Regex,
    mask_str: Regex,
    mask_num: Regex,
}

impl Res {
    fn new() -> Self {
        Res {
            fixed_ports: Regex::new(r"port\s*(?:!=|==)\s*\d+").unwrap(),
            port_eq: Regex::new(r"port\s*==\s*\d+").unwrap(),
            scheme_if: Regex::new(r"scheme\s*=\s*if").unwrap(),
            check_302: Regex::new(r"\b302\b").unwrap(),
            service_name: Regex::new(r"\.name\b").unwrap(),
            http_get: Regex::new(r"\bhttp_get\s*\(").unwrap(),
            http_post: Regex::new(r"\bhttp_post\s*\(").unwrap(),
            tcp_send: Regex::new(r"\btcp_send\s*\(").unwrap(),
            udp_send: Regex::new(r"\budp_send\s*\(").unwrap(),
            json_parse: Regex::new(r"\bjson_parse\s*\(").unwrap(),
            args: Regex::new(r"\bargs\b").unwrap(),
            mask_tmpl: Regex::new(r"`[^`]*`").unwrap(),
            mask_str: Regex::new(r#""[^"]*""#).unwrap(),
            mask_num: Regex::new(r"\b\d+\b").unwrap(),
        }
    }
}

fn reads_service_info(code: &str) -> bool {
    code.contains("p.service") || code.contains(".product") || code.contains(".banner")
}

/// First match wins, so every script lands in exactly one bucket.
fn classify(s: &Script, re: &Res) -> &'static str {
    let c = &s.code;
    if re.http_get.is_match(c) || re.http_post.is_match(c) {
        "http-probe"
    } else if re.udp_send.is_match(c) {
        "udp-probe"
    } else if re.tcp_send.is_match(c) {
        "tcp-probe"
    } else if reads_service_info(c) {
        "service-reasoner"
    } else if c.contains("host.ports") && c.contains("findings.push") {
        "port-state"
    } else {
        "other"
    }
}

fn scheme_by_port(s: &Script, re: &Res) -> bool {
    re.scheme_if.is_match(&s.code) || (s.code.contains("\"https\"") && re.port_eq.is_match(&s.code))
}

#[derive(Default, Serialize, Deserialize, Clone, PartialEq)]
struct Metrics {
    fixed_ports: u32,
    scheme_by_port: u32,
    check_302: u32,
    service_name_use: u32,
    duplicate_groups: u32,
    duplicate_files: u32,
    duplicate_pairs: u32,
    duplicate_groups_masked: u32,
    duplicate_files_masked: u32,
    duplicate_pairs_masked: u32,
    short_description: u32,
    missing_name: u32,
    missing_description: u32,
    missing_category: u32,
    missing_severity: u32,
    cve_use: u32,
    references_use: u32,
    json_parse_use: u32,
    http_post_use: u32,
    args_use: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct Report {
    version: String,
    generated_by: String,
    total_scripts: u32,
    metrics: Metrics,
    schemas: BTreeMap<String, u32>,
}

const SHORT_DESC_LIMIT: usize = 20;

fn compute(scripts: &[Script], re: &Res) -> (Metrics, BTreeMap<String, u32>) {
    let mut m = Metrics::default();
    let mut schemas: BTreeMap<String, u32> = BTreeMap::new();
    // duplicate detection: group by normalised source (exact) and masked
    let mut dup: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut dup_masked: BTreeMap<String, Vec<&str>> = BTreeMap::new();

    for s in scripts {
        if re.fixed_ports.is_match(&s.code) {
            m.fixed_ports += 1;
        }
        if scheme_by_port(s, re) {
            m.scheme_by_port += 1;
        }
        if re.check_302.is_match(&s.code) {
            m.check_302 += 1;
        }
        if re.service_name.is_match(&s.code) {
            m.service_name_use += 1;
        }
        if re.json_parse.is_match(&s.code) {
            m.json_parse_use += 1;
        }
        if re.http_post.is_match(&s.code) {
            m.http_post_use += 1;
        }
        if re.args.is_match(&s.code) {
            m.args_use += 1;
        }

        match s.meta.get("description") {
            Some(d) if d.chars().count() >= SHORT_DESC_LIMIT => {}
            _ => m.short_description += 1, // missing or short both count as weak catalogue text
        }
        if !s.meta.contains_key("name") {
            m.missing_name += 1;
        }
        if !s.meta.contains_key("description") {
            m.missing_description += 1;
        }
        if !s.meta.contains_key("category") {
            m.missing_category += 1;
        }
        if !s.meta.contains_key("severity") {
            m.missing_severity += 1;
        }
        if s.meta.contains_key("cve") {
            m.cve_use += 1;
        }
        if s.meta.contains_key("references") {
            m.references_use += 1;
        }

        *schemas.entry(classify(s, re).to_string()).or_insert(0) += 1;
        dup.entry(s.norm.as_str()).or_default().push(&s.file);
        dup_masked
            .entry(masked_norm(&s.code, re))
            .or_default()
            .push(&s.file);
    }

    for files in dup.values() {
        if files.len() >= 2 {
            let k = files.len() as u32;
            m.duplicate_groups += 1;
            m.duplicate_files += k;
            m.duplicate_pairs += k * (k - 1) / 2;
        }
    }
    for files in dup_masked.values() {
        if files.len() >= 2 {
            let k = files.len() as u32;
            m.duplicate_groups_masked += 1;
            m.duplicate_files_masked += k;
            m.duplicate_pairs_masked += k * (k - 1) / 2;
        }
    }

    (m, schemas)
}

// --------------------------------------------------------------------------
// Audit entry point
// --------------------------------------------------------------------------

fn run_audit(check: bool) -> Result<ExitCode, String> {
    let root = repo_root();
    let version = read_version(&root);
    let scripts_dir = root.join("scripts");

    let mut paths: Vec<PathBuf> = fs::read_dir(&scripts_dir)
        .map_err(|e| format!("read {}: {e}", scripts_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "rhai").unwrap_or(false))
        .collect();
    paths.sort();

    let scripts: Vec<Script> = paths.iter().map(|p| parse_script(p)).collect();
    let re = Res::new();
    let (metrics, schemas) = compute(&scripts, &re);

    let report = Report {
        version: version.clone(),
        generated_by: "cargo xtask script-audit".to_string(),
        total_scripts: scripts.len() as u32,
        metrics: metrics.clone(),
        schemas: schemas.clone(),
    };

    print_table(&report);

    if check {
        return check_against_baseline(&root, &report);
    }

    // write JSON baseline
    let metrics_dir = root.join("docs/refactor/metrics");
    fs::create_dir_all(&metrics_dir).map_err(|e| format!("mkdir metrics: {e}"))?;
    let json_path = metrics_dir.join(format!("{version}.json"));
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    fs::write(&json_path, format!("{json}\n")).map_err(|e| e.to_string())?;
    println!("\nwrote {}", json_path.display());

    // write SCHEMI.md
    let schemi = render_schemi(&scripts, &re, &version);
    let schemi_path = root.join("docs/refactor/SCHEMI.md");
    fs::write(&schemi_path, schemi.as_bytes()).map_err(|e| e.to_string())?;
    println!("wrote {}", schemi_path.display());

    Ok(ExitCode::SUCCESS)
}

// --------------------------------------------------------------------------
// Output: Markdown table
// --------------------------------------------------------------------------

/// (key, label, estimate-from-section-2, lower_is_better)
const ROWS: &[(&str, &str, &str, bool)] = &[
    ("total_scripts", "File .rhai", "607", false),
    ("fixed_ports", "Porte fisse (`port != N`)", "592", true),
    ("scheme_by_port", "http/https da porta", "291", true),
    ("check_302", "Controlli `== 302`", "219", true),
    ("service_name_use", "Uso nome servizio (`.name`)", "1", true),
    (
        "duplicate_pairs",
        "Coppie duplicate (sorgente esatto)",
        "27",
        true,
    ),
    (
        "duplicate_files",
        "File in gruppi duplicati (esatto)",
        "54",
        true,
    ),
    (
        "duplicate_files_masked",
        "Script \"dati-come-codice\" (skeleton condiviso, str+num mascherati)",
        "493",
        true,
    ),
    (
        "short_description",
        "`@description` < 20 char o assente",
        "257",
        true,
    ),
    ("cve_use", "Script con `@cve`", "7", false),
    ("references_use", "Script con `@references`", "9", false),
    ("json_parse_use", "Uso `json_parse`", "0", false),
    ("http_post_use", "Uso `http_post`", "0", false),
    ("args_use", "Uso `args`", "0", false),
];

fn metric_value(r: &Report, key: &str) -> u32 {
    let m = &r.metrics;
    match key {
        "total_scripts" => r.total_scripts,
        "fixed_ports" => m.fixed_ports,
        "scheme_by_port" => m.scheme_by_port,
        "check_302" => m.check_302,
        "service_name_use" => m.service_name_use,
        "duplicate_groups" => m.duplicate_groups,
        "duplicate_files" => m.duplicate_files,
        "duplicate_pairs" => m.duplicate_pairs,
        "duplicate_groups_masked" => m.duplicate_groups_masked,
        "duplicate_files_masked" => m.duplicate_files_masked,
        "duplicate_pairs_masked" => m.duplicate_pairs_masked,
        "short_description" => m.short_description,
        "missing_name" => m.missing_name,
        "missing_description" => m.missing_description,
        "missing_category" => m.missing_category,
        "missing_severity" => m.missing_severity,
        "cve_use" => m.cve_use,
        "references_use" => m.references_use,
        "json_parse_use" => m.json_parse_use,
        "http_post_use" => m.http_post_use,
        "args_use" => m.args_use,
        _ => 0,
    }
}

fn print_table(r: &Report) {
    println!("# script-audit — v{}\n", r.version);
    println!("| Metrica | Stima sez.2 | Misurato v{} |", r.version);
    println!("|---|---|---|");
    for &(key, label, est, _) in ROWS {
        println!("| {} | {} | {} |", label, est, metric_value(r, key));
    }
    println!("\n## Schemi strutturali (classificazione per primitiva)\n");
    println!("| Schema | File |");
    println!("|---|---|");
    let mut total_named = 0u32;
    for name in [
        "http-probe",
        "udp-probe",
        "tcp-probe",
        "service-reasoner",
        "port-state",
    ] {
        let v = r.schemas.get(name).copied().unwrap_or(0);
        total_named += v;
        println!("| {name} | {v} |");
    }
    let other = r.schemas.get("other").copied().unwrap_or(0);
    println!("| other (near-miss/bespoke) | {other} |");
    let pct = (total_named * 100)
        .checked_div(r.total_scripts)
        .unwrap_or(0);
    println!(
        "\n**{total_named}/{} ({pct}%)** rientrano nei 5 schemi nominati.",
        r.total_scripts
    );
}

// --------------------------------------------------------------------------
// --check
// --------------------------------------------------------------------------

fn load_latest_baseline(root: &Path, exclude: &str) -> Option<(String, Report)> {
    let dir = root.join("docs/refactor/metrics");
    let mut candidates: Vec<(Vec<u32>, String, PathBuf)> = fs::read_dir(&dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .filter_map(|p| {
            let stem = p.file_stem()?.to_string_lossy().into_owned();
            if stem == exclude {
                return None;
            }
            let parts: Vec<u32> = stem.split('.').filter_map(|x| x.parse().ok()).collect();
            Some((parts, stem, p))
        })
        .collect();
    candidates.sort();
    let (_, stem, path) = candidates.pop()?;
    let text = fs::read_to_string(&path).ok()?;
    let report: Report = serde_json::from_str(&text).ok()?;
    Some((stem, report))
}

fn check_against_baseline(root: &Path, current: &Report) -> Result<ExitCode, String> {
    let Some((base_ver, base)) = load_latest_baseline(root, &current.version) else {
        println!("\n--check: nessun JSON di baseline da confrontare — niente da verificare.");
        return Ok(ExitCode::SUCCESS);
    };
    println!("\n--check: confronto con baseline v{base_ver}");
    let mut regressions = Vec::new();
    for &(key, label, _est, lower_is_better) in ROWS {
        if key == "total_scripts" {
            continue;
        }
        let now = metric_value(current, key);
        let was = metric_value(&base, key);
        let worse = if lower_is_better {
            now > was
        } else {
            now < was
        };
        if worse {
            regressions.push(format!(
                "  {label}: {was} -> {now} ({})",
                if lower_is_better {
                    "aumentata"
                } else {
                    "diminuita"
                }
            ));
        }
    }
    if regressions.is_empty() {
        println!("--check: OK, nessuna metrica peggiorata.");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("--check: FALLITO, metriche peggiorate:");
        for r in &regressions {
            println!("{r}");
        }
        Ok(ExitCode::FAILURE)
    }
}

// --------------------------------------------------------------------------
// SCHEMI.md
// --------------------------------------------------------------------------

struct SchemaDoc {
    key: &'static str,
    title: &'static str,
    description: &'static str,
    recognizer: &'static str,
}

const SCHEMA_DOCS: &[SchemaDoc] = &[
    SchemaDoc {
        key: "http-probe",
        title: "A — Sonda HTTP con scheme-per-porta",
        description: "Itera `host.ports`, filtra su stato/porte web fisse, sceglie \
`http`/`https` dal numero di porta, chiama `http_get` (o `http_post`) verso un \
percorso fisso e decide dalla `status`/`body`. È la famiglia più numerosa (tutti \
gli `http-*` e i rilevatori di app web `*-exposed`). Cambiano solo URL, stringhe \
cercate e messaggi.",
        recognizer: r"\bhttp_get\s*\(  oppure  \bhttp_post\s*\(",
    },
    SchemaDoc {
        key: "udp-probe",
        title: "B — Sonda UDP attiva",
        description: "Itera `host.ports`, filtra su una porta UDP fissa, costruisce un \
payload (spesso via `hex_decode`), chiama `udp_send` e cerca una firma nella \
risposta. Cambiano payload, firma e messaggio (memcached, snmp, ssdp, sip, …).",
        recognizer: r"\budp_send\s*\(",
    },
    SchemaDoc {
        key: "tcp-probe",
        title: "C — Grab di banner TCP",
        description: "Itera `host.ports`, filtra su una porta TCP fissa, chiama \
`tcp_send` (payload vuoto o comando), tronca/normalizza la risposta e la riporta \
come banner, a volte alzando la gravità su stringhe note (ftp-banner, smtp-banner, \
mysql-greeting, …).",
        recognizer: r"\btcp_send\s*\(",
    },
    SchemaDoc {
        key: "service-reasoner",
        title: "D — Ragionatore su service-info (nessuna rete)",
        description: "Nessuna chiamata di rete: ragiona su `p.service` già popolato \
dalle sonde integrate (`svc.product` / `svc.banner`), confronta stringhe e alza un \
finding. È la famiglia dei no-auth/versione-nota (redis-no-auth, mongodb-no-auth, \
old-openssh, …).",
        recognizer: "no http/tcp/udp + usa p.service / .product / .banner",
    },
    SchemaDoc {
        key: "port-state",
        title: "E — Solo presenza/stato porta",
        description: "Nessuna chiamata di rete e nessuna lettura del service-info: \
alza un finding dal solo fatto che una porta attesa è aperta. Variante minima dello \
schema D.",
        recognizer: "no rete, no service-info, ha host.ports + findings.push",
    },
];

fn example_for<'a>(scripts: &'a [Script], re: &Res, key: &str) -> Option<&'a Script> {
    // shortest matching script makes the cleanest example
    scripts
        .iter()
        .filter(|s| classify(s, re) == key)
        .min_by_key(|s| s.code.len())
}

fn render_schemi(scripts: &[Script], re: &Res, version: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# I 5 schemi ripetuti negli script `.rhai`\n\n\
Generato da `cargo xtask script-audit` su v{version}. Classificazione per \
primitiva di rete (primo match vince, quindi ogni script sta in un solo \
schema). Riconoscitori applicati al codice senza le righe di commento.\n\n"
    ));

    let mut covered = 0usize;
    for doc in SCHEMA_DOCS {
        let files: Vec<&str> = scripts
            .iter()
            .filter(|s| classify(s, re) == doc.key)
            .map(|s| s.file.as_str())
            .collect();
        covered += files.len();
        out.push_str(&format!("## {}\n\n", doc.title));
        out.push_str(&format!("{}\n\n", doc.description));
        out.push_str(&format!("- **Riconoscitore:** `{}`\n", doc.recognizer));
        out.push_str(&format!("- **File:** {}\n\n", files.len()));
        if let Some(ex) = example_for(scripts, re, doc.key) {
            out.push_str(&format!("**Esempio — `{}`:**\n\n```rhai\n", ex.file));
            out.push_str(
                &fs::read_to_string(repo_root().join("scripts").join(&ex.file)).unwrap_or_default(),
            );
            out.push_str("```\n\n");
        }
        out.push_str("<details><summary>Elenco file</summary>\n\n");
        for f in &files {
            out.push_str(&format!("- `{f}`\n"));
        }
        out.push_str("\n</details>\n\n");
    }

    // near-miss / bespoke
    let others: Vec<&Script> = scripts
        .iter()
        .filter(|s| classify(s, re) == "other")
        .collect();
    out.push_str(&format!(
        "## Quasi-corrispondenze / bespoke ({} file)\n\n\
Script che non rientrano puliti in uno dei 5 schemi: non hanno il ciclo \
`host.ports` + `findings.push` atteso, oppure combinano primitive in modo \
atipico. Per ciascuno, perché devia:\n\n",
        others.len()
    ));
    for s in &others {
        let reason = near_miss_reason(s, re);
        out.push_str(&format!("- `{}` — {reason}\n", s.file));
    }
    out.push_str(&format!(
        "\n---\n\n**Copertura:** {covered}/{} negli schemi A–E, {} bespoke.\n",
        scripts.len(),
        others.len()
    ));
    out
}

fn near_miss_reason(s: &Script, re: &Res) -> &'static str {
    let c = &s.code;
    if !c.contains("host.ports") {
        "nessun ciclo su host.ports (struttura non standard)"
    } else if !c.contains("findings.push") {
        "non chiama findings.push (nessun esito o output alternativo)"
    } else if re.http_get.is_match(c) || re.http_post.is_match(c) {
        "http ma struttura atipica"
    } else {
        "combinazione di primitive atipica"
    }
}

// --------------------------------------------------------------------------
// 2.2 — sig-migrate: convert the rigid `.rhai` skeletons to TOML signatures.
// Conservative: only the two highest-fidelity patterns are converted; anything
// that deviates is skipped with a reason. The 2.3 differential validates the
// output; nothing is deleted (2.4 needs explicit confirmation).
// --------------------------------------------------------------------------

/// Extraction regexes, built once.
struct MigRes {
    port_ne: Regex,
    s_contains: Regex,
    http_get_call: Regex,
    get_path: Regex,
    status_eq: Regex,
    body_word: Regex,
    push_msg: Regex,
}
impl MigRes {
    fn new() -> Self {
        MigRes {
            port_ne: Regex::new(r"p\.port\s*!=\s*(\d+)").unwrap(),
            s_contains: Regex::new(r#"s\.contains\(\s*"([^"]+)"\s*\)"#).unwrap(),
            http_get_call: Regex::new(r"\bhttp_get\s*\(").unwrap(),
            get_path: Regex::new(r#"http_get\(\s*`https?://\$\{host\.ip\}:\$\{p\.port\}(/[^`]*)`"#).unwrap(),
            status_eq: Regex::new(r"status\s*==\s*(\d+)").unwrap(),
            body_word: Regex::new(r#"(?:index_of|contains)\(\s*"([^"]+)"\s*\)"#).unwrap(),
            push_msg: Regex::new(r#"message:\s*"([^"]*)""#).unwrap(),
        }
    }
}

struct SigDraft {
    id: String,
    category: String,
    severity: String,
    kind: String,
    description: String,
    references: Vec<String>,
    service: Vec<String>,
    ports_hint: Vec<u32>,
    source: Option<String>,
    regex: Option<String>,
    product: Option<String>,
    http_path: Option<String>,
    http_status: Vec<u16>,
    http_words: Vec<String>,
    message: Option<String>,
}

fn tstr(s: &str) -> String {
    let mut o = String::from("\"");
    for ch in s.chars() {
        match ch {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn tlit(s: &str) -> String {
    if !s.contains('\'') && !s.contains('\n') {
        format!("'{s}'")
    } else {
        tstr(s)
    }
}

impl SigDraft {
    fn to_toml(&self) -> String {
        let mut t = String::from("[[sig]]\n");
        t.push_str(&format!("id = {}\n", tstr(&self.id)));
        t.push_str(&format!("aliases = [{}]\n", tstr(&self.id)));
        if !self.description.is_empty() {
            t.push_str(&format!("description = {}\n", tstr(&self.description)));
        }
        t.push_str(&format!("category = {}\n", tstr(&self.category)));
        t.push_str(&format!("kind = {}\n", tstr(&self.kind)));
        t.push_str(&format!("severity = {}\n", tstr(&self.severity)));
        t.push_str("confidence = \"firm\"\n");
        t.push_str("safety = \"safe\"\n");
        let svcs: Vec<String> = self.service.iter().map(|s| tstr(s)).collect();
        t.push_str(&format!("service = [{}]\n", svcs.join(", ")));
        if !self.ports_hint.is_empty() {
            let ps: Vec<String> = self.ports_hint.iter().map(|p| p.to_string()).collect();
            t.push_str(&format!("ports_hint = [{}]\n", ps.join(", ")));
        }
        if !self.references.is_empty() {
            let rs: Vec<String> = self.references.iter().map(|r| tstr(r)).collect();
            t.push_str(&format!("references = [{}]\n", rs.join(", ")));
        }
        if let Some(m) = &self.message {
            t.push_str(&format!("message = {}\n", tstr(m)));
        }
        if let Some(src) = &self.source {
            t.push_str(&format!("source = {}\n", tstr(src)));
            if let Some(rx) = &self.regex {
                t.push_str(&format!("regex = {}\n", tlit(rx)));
            }
            if let Some(pr) = &self.product {
                t.push_str(&format!("product = {}\n", tstr(pr)));
            }
        } else {
            t.push_str("[sig.match]\n");
            let mut parts: Vec<String> = Vec::new();
            if let Some(p) = &self.http_path {
                parts.push(format!("path = {}", tstr(p)));
            }
            if !self.http_status.is_empty() {
                let ss: Vec<String> = self.http_status.iter().map(|x| x.to_string()).collect();
                parts.push(format!("status = [{}]", ss.join(", ")));
            }
            if !self.http_words.is_empty() {
                let ws: Vec<String> = self.http_words.iter().map(|w| tstr(w)).collect();
                parts.push(format!("all_words = [{}]", ws.join(", ")));
            }
            t.push_str(&format!("all = [{{ {} }}]\n", parts.join(", ")));
        }
        t.push('\n');
        t
    }
}

fn meta_get(s: &Script, k: &str) -> String {
    s.meta.get(k).cloned().unwrap_or_default()
}
fn meta_id(s: &Script) -> String {
    let n = meta_get(s, "name");
    if n.is_empty() {
        s.file.trim_end_matches(".rhai").to_string()
    } else {
        n
    }
}
fn meta_refs(s: &Script) -> Vec<String> {
    let r = meta_get(s, "references");
    r.split([',', ' ']).map(|x| x.trim()).filter(|x| !x.is_empty()).map(String::from).collect()
}
fn extract_ports(code: &str, mig: &MigRes) -> Vec<u32> {
    let mut v: Vec<u32> = mig.port_ne.captures_iter(code).filter_map(|c| c.get(1).and_then(|m| m.as_str().parse().ok())).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// D-banner: the `let s=""; s += svc.banner.to_lower()…; if s.contains("W")` form.
fn try_d_banner(s: &Script, mig: &MigRes) -> Result<SigDraft, String> {
    let c = &s.code;
    if !c.contains("let svc = p.service") || !c.contains("svc.banner") {
        return Err("service-reasoner: non è il pattern svc_text banner".into());
    }
    let words: Vec<String> = mig.s_contains.captures_iter(c).filter_map(|m| m.get(1).map(|x| x.as_str().to_string())).collect();
    if words.len() != 1 {
        return Err(format!("service-reasoner: {} `s.contains` (serve esattamente 1)", words.len()));
    }
    if c.matches("findings.push").count() != 1 {
        return Err("service-reasoner: push multipli/zero".into());
    }
    let word = words.into_iter().next().unwrap();
    let desc = meta_get(s, "description");
    Ok(SigDraft {
        id: meta_id(s),
        category: {
            let cat = meta_get(s, "category");
            if cat.is_empty() { "misc".into() } else { cat }
        },
        severity: {
            let sev = meta_get(s, "severity");
            if sev.is_empty() { "info".into() } else { sev }
        },
        kind: "banner".into(),
        description: desc.clone(),
        references: meta_refs(s),
        service: vec![],
        ports_hint: extract_ports(c, mig),
        source: Some("svc_text".into()),
        regex: Some(format!("(?i){}", regex::escape(&word))),
        product: Some(word.clone()),
        http_path: None,
        http_status: Vec::new(),
        http_words: Vec::new(),
        message: Some(if desc.is_empty() { word } else { desc }),
    })
}

/// Simple-A: a single `http_get(\`…${host.ip}:${p.port}/path\`)` + a status
/// and/or body-word check + one push.
fn try_a_http(s: &Script, mig: &MigRes) -> Result<SigDraft, String> {
    let c = &s.code;
    if mig.http_get_call.find_iter(c).count() != 1 || c.contains("http_post(") {
        return Err("http-probe: non un singolo http_get (complesso)".into());
    }
    if c.matches("findings.push").count() != 1 {
        return Err("http-probe: push multipli/zero".into());
    }
    // The extractor can only model `status(optional) AND all-of[body words]`
    // at a single path. Scripts that use a disjunction (`||`) or inspect the
    // response headers cannot be represented faithfully here: emitting their
    // words as `all_words` silently narrows OR→AND (false negatives), and a
    // header check mis-maps onto the body. Skip them — these are hand-authored
    // with `words`/`any`/`part` in `signatures/web-exposure.toml` (Fase 2.4).
    if c.contains("||") {
        return Err("http-probe: disgiunzione (||) non modellabile dall'estrattore rigido".into());
    }
    if c.contains(".headers") {
        return Err("http-probe: ispeziona gli header di risposta (non modellato)".into());
    }
    let path = mig
        .get_path
        .captures(c)
        .and_then(|m| m.get(1))
        .map(|x| x.as_str().to_string())
        .ok_or("http-probe: URL non `${host.ip}:${p.port}/path`")?;
    let mut status: Vec<u16> =
        mig.status_eq.captures_iter(c).filter_map(|m| m.get(1).and_then(|x| x.as_str().parse::<u16>().ok())).filter(|&n| n != 0).collect();
    status.sort_unstable();
    status.dedup();
    let words: Vec<String> = mig.body_word.captures_iter(c).filter_map(|m| m.get(1).map(|x| x.as_str().to_lowercase())).collect();
    if status.is_empty() && words.is_empty() {
        return Err("http-probe: nessun check status/body estraibile".into());
    }
    // With two or more body words the extractor cannot tell AND from OR (an OR
    // written as `if !A && !B { continue }` has no literal `||`), and emitting
    // `all_words` would silently narrow OR→AND. Only a single body word is
    // unambiguous; multi-word detections are hand-authored in web-exposure.toml.
    if words.len() > 1 {
        return Err("http-probe: più parole-chiave nel body, AND/OR non distinguibile".into());
    }
    let desc = meta_get(s, "description");
    let message = mig.push_msg.captures(c).and_then(|m| m.get(1)).map(|x| x.as_str().to_string()).unwrap_or_else(|| desc.clone());
    Ok(SigDraft {
        id: meta_id(s),
        category: {
            let cat = meta_get(s, "category");
            if cat.is_empty() { "misc".into() } else { cat }
        },
        severity: {
            let sev = meta_get(s, "severity");
            if sev.is_empty() { "info".into() } else { sev }
        },
        kind: "detect".into(),
        description: desc,
        references: meta_refs(s),
        service: vec!["http".into()],
        ports_hint: extract_ports(c, mig),
        source: None,
        regex: None,
        product: None,
        http_path: Some(path),
        http_status: status,
        http_words: words,
        message: Some(message),
    })
}

fn run_sig_migrate(check: bool) -> Result<ExitCode, String> {
    let root = repo_root();
    let scripts_dir = root.join("scripts");
    let sig_dir = root.join("signatures");
    let re = Res::new();
    let mig = MigRes::new();

    let mut paths: Vec<PathBuf> = fs::read_dir(&scripts_dir)
        .map_err(|e| format!("read {}: {e}", scripts_dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("rhai"))
        .collect();
    paths.sort();

    // Ids re-authored by hand in web-exposure.toml (Fase 2.4): the rigid
    // extractor skips their source scripts, but they are NOT "still Rhai" —
    // they were deleted and replaced by faithful hand signatures. Mark them so
    // the migration report is accurate.
    let web_exposure_ids: std::collections::HashSet<String> = {
        let f = sig_dir.join("web-exposure.toml");
        match fs::read_to_string(&f) {
            Ok(text) => Regex::new(r#"(?m)^id = "([^"]+)""#)
                .unwrap()
                .captures_iter(&text)
                .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
                .collect(),
            Err(_) => std::collections::HashSet::new(),
        }
    };

    let mut by_cat: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut converted: Vec<(String, String)> = Vec::new();
    let mut skipped: Vec<(String, String)> = Vec::new();

    for p in &paths {
        let s = parse_script(p);
        let schema = classify(&s, &re);
        let r = match schema {
            "service-reasoner" => try_d_banner(&s, &mig),
            "http-probe" => try_a_http(&s, &mig),
            other => Err(format!("schema {other}: fuori scope 2.2 (resta Rhai)")),
        };
        match r {
            Ok(draft) => {
                // syntactic sanity: the block must parse as TOML.
                let block = draft.to_toml();
                if let Err(e) = block.parse::<toml::Value>() {
                    skipped.push((s.file.clone(), format!("TOML generato non valido: {e}")));
                    continue;
                }
                converted.push((draft.id.clone(), draft.category.clone()));
                by_cat.entry(draft.category.clone()).or_default().push(block);
            }
            Err(reason) => {
                let reason = if web_exposure_ids.contains(&meta_id(&s)) {
                    "ricreata a mano in signatures/web-exposure.toml (Fase 2.4)".to_string()
                } else {
                    reason
                };
                skipped.push((s.file.clone(), reason));
            }
        }
    }

    if !check {
        fs::create_dir_all(&sig_dir).map_err(|e| format!("mkdir signatures: {e}"))?;
        for (cat, blocks) in &by_cat {
            let mut body = format!(
                "# signatures/{cat}.toml — generato da `cargo xtask sig-migrate`\n\
                 # NON modificare a mano: rigenerato dal convertitore (Fase 2.2).\n\n"
            );
            body.push_str(&blocks.join(""));
            let f = sig_dir.join(format!("{cat}.toml"));
            fs::write(&f, body).map_err(|e| format!("write {}: {e}", f.display()))?;
        }
        write_migration_md(&root, &converted, &skipped)?;
    }

    println!("sig-migrate: {} convertiti, {} saltati, {} categorie", converted.len(), skipped.len(), by_cat.len());
    Ok(ExitCode::SUCCESS)
}

fn write_migration_md(root: &Path, converted: &[(String, String)], skipped: &[(String, String)]) -> Result<(), String> {
    let mut md = String::from("# Migrazione script → firme (Fase 2.2)\n\nGenerato da `cargo xtask sig-migrate`.\n\n");
    md.push_str(&format!("## Convertiti ({})\n\n", converted.len()));
    let mut by_cat: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, cat) in converted {
        by_cat.entry(cat.clone()).or_default().push(id.clone());
    }
    for (cat, ids) in &by_cat {
        md.push_str(&format!("- **{cat}** ({}): {}\n", ids.len(), ids.join(", ")));
    }
    md.push_str(&format!(
        "\n## Saltati ({}) — restano Rhai (salvo quelli marcati 'ricreata a mano in signatures/web-exposure.toml')\n\n",
        skipped.len()
    ));
    let mut reasons: BTreeMap<String, u32> = BTreeMap::new();
    for (_f, r) in skipped {
        *reasons.entry(r.clone()).or_default() += 1;
    }
    md.push_str("Per motivo:\n\n");
    for (r, n) in &reasons {
        md.push_str(&format!("- {n}× {r}\n"));
    }
    md.push_str("\nDettaglio file:\n\n");
    for (f, r) in skipped {
        md.push_str(&format!("- `{f}` — {r}\n"));
    }
    let f = root.join("docs/refactor/migrazione.md");
    fs::write(&f, md).map_err(|e| format!("write {}: {e}", f.display()))?;
    Ok(())
}
