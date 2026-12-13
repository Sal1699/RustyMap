// Clippy 1.99 tightened several doc-comment lints (`doc_lazy_continuation`,
// `doc_overindented_list_items`) that flag indentation nuances in list-style
// `///` comments throughout the codebase. These are internal developer docs
// where the rendering nuance is immaterial, so silence them crate-wide rather
// than reflow ~60 comment blocks. (The substantive code lints are fixed.)
#![allow(clippy::doc_lazy_continuation)]
#![allow(clippy::doc_overindented_list_items)]

mod arp_ping;
mod audit;
mod binary_probe;
mod ble;
mod cli;
mod ct_logs;
mod cve;
mod db;
mod device_fp;
mod dns;
mod dns_cache;
mod discovery;
mod evasion;
mod examples;
mod exit;
mod file_out;
mod ftp_bounce;
mod guide;
mod http_enum;
mod icmp_ping;
mod idle_scan;
mod iflist;
mod ip_proto_scan;
mod ipv6_intel;
mod ja3;
mod jarm;
mod json_out;
mod kernel_guard;
mod log;
mod net_util;
mod nmap_db;
mod nmap_fp;
mod notify;
mod npcap;
mod os_db;
mod os_fp;
mod output;
mod port_script;
mod portdesc;
mod ports;
mod profile;
mod privilege;
mod proxy;
mod quic_probe;
mod rate;
mod raw_scan;
mod report;
mod scanner;
mod scripting;
mod signatures;
mod sarif;
mod self_test;
mod service_probe;
mod shutdown;
mod spoof_mac;
mod syn_emu;
mod target;
mod tcp_fp;
mod tcp_fp_v6;
mod tcp_probe_suite;
mod apk_scan;
mod baseline_diff;
mod cloud_buckets;
mod compliance;
mod exec_summary;
mod history;
mod ics_scan;
mod iot_discover;
mod cloud_fingerprint;
mod cloud_metadata;
mod container_scan;
mod detect_preview;
mod explain;
mod ipa_scan;
mod mobile_device;
mod mobile_secrets;
mod dns_advanced;
mod dns_security;
#[allow(dead_code)]
mod exploit_refs;
#[allow(dead_code)]
mod nvd;
mod owasp_probes;
mod pdf_out;
mod plugin_meta;
mod rdp_audit;
mod adaptive_timing;
mod cpe;
mod cpe_match;
mod os_fp_multi;
mod os_fp_v6;
mod osdb_submit;
mod random_targets;
mod brute;
mod brute_defaults;
mod brute_ldap;
mod brute_mail_snmp;
mod brute_mssql;
mod brute_mysql;
mod brute_postgres;
mod brute_rdp;
mod brute_smb;
mod brute_ssh;
mod brute_tcp_text;
mod brute_vnc;
mod broadcast_dhcp;
mod broadcast_llmnr;
mod broadcast_mdns;
mod broadcast_netbios;
mod broadcast_wsdd;
mod cms_detect;
mod http_csp_cors;
mod http_methods;
mod http_shellshock;
mod http_webdav;
mod ldap_enum;
mod maturity;
mod msf_fire;
mod msf_import;
mod msf_rpc;
mod msf_suggest;
mod netbios_ns;
mod recommend;
mod resume;
mod rpc_scan;
mod runtime_keys;
mod scan_stats;
mod sctp_scan;
mod siem;
mod smb_deep;
mod snmp_enum;
mod version_cve_match;
mod vuln_known_keys;
mod vuln_smb_ms17_010;
mod vuln_ssl_ccs;
mod vuln_ssl_dh;
mod smb_audit;
mod smtp_audit;
mod ssh_audit;
mod threat_intel;
mod timing_jitter;
mod tls_cipher_enum;
mod tls_enum;
mod tls_grade;
mod tls_probe;
mod tls_scan;
mod topology_svg;
mod web_crawl;
mod web_modern;
mod web_scan;
mod wizard;
mod top_ports;
mod traceroute;
mod tui;
mod udp_scan;
mod updater;
mod vendor_probe;
mod web_fp;
mod xml_out;
mod vault;
mod webui;
mod win_console;

use anyhow::{anyhow, Result};
use audit::Audit;
use clap::Parser;
use cli::{Cli, ScanType};
use colored::control;
use db::Db;
use futures::stream::{self, StreamExt};
use rate::AdaptiveLimiter;
use raw_scan::{RawTcpKind, RawTcpScanner};
use scanner::{HostResult, PortState};
use serde_json::json;
use shutdown::Cancel;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use udp_scan::UdpScanner;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    win_console::init();

    // Parse here so clap's own usage handling maps onto our exit scheme:
    // --help / --version exit 0, a genuine usage error exits 3 (config error).
    let args = match Cli::try_parse() {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            let code = if e.use_stderr() { exit::CONFIG_ERROR } else { exit::CLEAN };
            return std::process::ExitCode::from(code);
        }
    };

    match run(args).await {
        Ok(()) => std::process::ExitCode::from(exit::success_code()),
        Err(e) => {
            use colored::Colorize;
            let code = exit::classify(&e);
            eprintln!("{} {:#}", "error:".red().bold(), e);
            std::process::ExitCode::from(code)
        }
    }
}

/// The real entry point. `Ok(())` means the run completed — the process then
/// exits 0, or 1 if [`exit::note_findings`] recorded a security-relevant
/// finding. An `Err` is mapped to 2 (scan error) or 3 (config error) by
/// [`exit::classify`].
async fn run(mut args: Cli) -> Result<()> {
    // Apply profile overrides BEFORE any command dispatch. The value is a
    // built-in preset name (pentest-internal / compliance-pci / bugbounty-web
    // / homelab-discover) or a path to a TOML profile file.
    if let Some(profile_spec) = args.profile.clone() {
        let p = profile::resolve(&profile_spec)
            .map_err(|e| exit::config_err(format!("{:#}", e)))?;
        if let Some(name) = &p.name { eprintln!("[profile] loaded: {}", name); }
        profile::apply(&mut args, &p);
    }

    // -A: nmap-style aggressive shortcut. Implies -sV -O --traceroute, and
    // auto-runs scripts/ if it exists in the cwd or alongside the binary.
    if args.aggressive {
        args.service_version = true;
        args.os_fingerprint = true;
        args.traceroute = true;
        if args.script_path.is_none() {
            for candidate in ["scripts", "/usr/share/rustymap/scripts"] {
                if std::path::Path::new(candidate).is_dir() {
                    args.script_path = Some(candidate.to_string());
                    break;
                }
            }
            if args.script_path.is_none() {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(dir) = exe.parent() {
                        let p = dir.join("scripts");
                        if p.is_dir() {
                            args.script_path = Some(p.to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }
    }

    // --max-rate: approximate cap via per-host scan_delay (1000/rate ms).
    if args.max_rate > 0 && args.scan_delay_ms == 0 {
        args.scan_delay_ms = (1000 / args.max_rate).max(1) as u64;
    }
    // Jitter the scan-delay once per run so the inter-probe spacing
    // varies across consecutive runs (anti-pattern for trivial
    // correlators). Per-probe randomisation lives on the roadmap.
    if args.delay_jitter > 0 && args.scan_delay_ms > 0 {
        let jittered = timing_jitter::next_ms(args.scan_delay_ms, args.delay_jitter);
        if args.verbose > 0 {
            eprintln!(
                "[jitter] scan-delay {}ms → {}ms (±{}%)",
                args.scan_delay_ms, jittered, args.delay_jitter
            );
        }
        args.scan_delay_ms = jittered;
    }
    // --max-scan-delay: clamp any computed scan_delay to this ceiling.
    if args.max_scan_delay_ms > 0 && args.scan_delay_ms > args.max_scan_delay_ms {
        args.scan_delay_ms = args.max_scan_delay_ms;
    }

    // --spoof-mac: apply BEFORE any scan so subsequent raw probes use it.
    // Needs --iface-scan or default interface. The returned guard restores the
    // original MAC when this function exits — normal finish or error-unwind
    // (review #9); it is held for the whole scan below.
    let _mac_restore: Option<spoof_mac::MacRestore> = if let Some(spec) = args.spoof_mac.clone() {
        let mac = spoof_mac::resolve(&spec)?;
        let iface = args.iface_scan.clone().or_else(|| {
            // Pick first non-loopback up interface with an IPv4
            pnet::datalink::interfaces()
                .into_iter()
                .find(|i| i.is_up() && !i.is_loopback() && !i.ips.is_empty())
                .map(|i| i.name)
        }).ok_or_else(|| exit::config_err("--spoof-mac needs -e/--iface-scan or a default interface"))?;
        // Snapshot the current MAC before changing it so it can be put back.
        let original = spoof_mac::current_mac(&iface);
        let applied = spoof_mac::apply(&iface, &mac)?;
        eprintln!("[spoof-mac] {} now uses {}", iface, applied);
        match original {
            Some(orig) => Some(spoof_mac::MacRestore::new(&iface, orig)),
            None => {
                eprintln!("[spoof-mac] note: original MAC unknown — will NOT auto-restore on exit");
                None
            }
        }
    } else {
        None
    };

    // --version-light / --version-all → fold into version_intensity.
    if args.version_light {
        args.version_intensity = 2;
    } else if args.version_all {
        args.version_intensity = 9;
    }

    // Bug-15 (v0.66.4): pre-flight evasion-preset validation so a typo
    // doesn't get silently ignored by scan dispatches that don't take
    // the build_evasion_config path (e.g. plain --sT). The preset is
    // re-validated at use-time too; this just promotes the early
    // failure to non-zero exit.
    if let Some(name) = &args.evasion_preset {
        if evasion::EvasionPreset::from_name(name).is_none() {
            return Err(exit::config_err(format!(
                "unknown --evasion preset '{}' (valid: stealth | aggressive | paranoid | ghost)",
                name
            )));
        }
    }

    // --script-args-file: load extra `key=val` pairs and prepend to script_args.
    if let Some(path) = &args.script_args_file {
        let body = std::fs::read_to_string(path)
            .map_err(|e| anyhow!("read {}: {}", path, e))?;
        for line in body.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            args.script_args.push(l.to_string());
        }
    }

    // -oA: expand into individual output paths if not already set.
    if let Some(prefix) = args.output_all.clone() {
        if args.output_normal.is_none() {
            args.output_normal = Some(format!("{}.txt", prefix));
        }
        if args.output_grepable.is_none() {
            args.output_grepable = Some(format!("{}.gnmap", prefix));
        }
        if args.output_json.is_none() {
            args.output_json = Some(format!("{}.json", prefix));
        }
        if args.output_html.is_none() {
            args.output_html = Some(format!("{}.html", prefix));
        }
        if args.output_markdown.is_none() {
            args.output_markdown = Some(format!("{}.md", prefix));
        }
        if args.output_xml.is_none() {
            args.output_xml = Some(format!("{}.xml", prefix));
        }
    }

    // Bug-17 (v0.66.4): verify every requested output file's parent
    // directory exists + is writable BEFORE we burn time on the scan.
    // Previously a typo like `--oN /nonexistant/dir/out.nmap` would let
    // the full scan run and then error at write time with the scan
    // results lost.
    for (flag, path_opt) in [
        ("--oN", &args.output_normal),
        ("--oG", &args.output_grepable),
        ("--oJ", &args.output_json),
        ("--oX", &args.output_xml),
        ("--oH", &args.output_html),
        ("--oM", &args.output_markdown),
        ("--oP", &args.output_pdf),
    ] {
        if let Some(p) = path_opt {
            let p = std::path::Path::new(p);
            let parent = p.parent().filter(|p| !p.as_os_str().is_empty());
            if let Some(dir) = parent {
                if !dir.exists() {
                    return Err(exit::config_err(format!(
                        "{} target directory {:?} does not exist — create it before the scan or pick another path",
                        flag, dir
                    )));
                }
                if !dir.is_dir() {
                    return Err(exit::config_err(format!(
                        "{} target {:?} is not a directory",
                        flag, dir
                    )));
                }
            }
        }
    }

    // Output-flag sanity check: -oA / -o* only fires through the scan
    // codepath. If the user combined it with a probe/utility mode that
    // returns early (vuln-*, brute-*, broadcast probes, etc.), the file
    // writes were getting silently skipped. Warn explicitly now so the
    // user knows the flag was ignored — better than no output + no signal.
    let wants_output_file = args.output_all.is_some()
        || args.output_normal.is_some()
        || args.output_grepable.is_some()
        || args.output_json.is_some()
        || args.output_html.is_some()
        || args.output_markdown.is_some()
        || args.output_xml.is_some();
    if wants_output_file && is_probe_only_invocation(&args) {
        eprintln!(
            "[!] --oA / --oN / --oG / --oJ / --oX / --oH / --oM are only written by \
             scan modes (--sT/--sS/--sU/etc.). This invocation triggers a probe or \
             utility command that runs and exits before reaching the file-output stage \
             — your output flag is being ignored.\n    \
             Workarounds:\n    \
             • Run the scan first with --oA, then re-run the probe separately, or\n    \
             • Capture stdout with `rustymap … | tee report.txt`"
        );
    }

    // Colour policy (Fase 28): honour --no-color and the NO_COLOR convention,
    // and auto-disable colour when stdout is not a terminal (piped/redirected)
    // or when running under CI — unless --color forces it on. Centralising the
    // decision here means every output path agrees and --color can override a
    // pipe (e.g. `rustymap … --color | less -R`).
    {
        use std::io::IsTerminal;
        if args.color {
            control::set_override(true);
        } else if args.no_color
            || std::env::var_os("NO_COLOR").is_some()
            || std::env::var_os("CI").is_some()
            || !std::io::stdout().is_terminal()
        {
            control::set_override(false);
        }
    }

    // Console output style (--output-style): rich (professional, descriptive,
    // default) or terse (compact nmap-like). Only affects the console view;
    // the file writers (--oN/--oG/--oJ/--oX) are unaffected.
    let rich_style = match args.output_style.to_lowercase().as_str() {
        "rich" => true,
        "terse" => false,
        other => {
            return Err(exit::config_err(format!(
                "unknown --output-style '{}' (valid: rich | terse)",
                other
            )));
        }
    };
    output::set_rich(rich_style);
    // Refuse to scan a named host that resolves to loopback unless the user
    // opts in — a DNS catch-all / typo must not silently scan localhost (0.B).
    target::set_scan_loopback(args.scan_loopback);

    // Anti-detection: when an evasion preset or per-probe rotation is active,
    // HTTP probes (--web-scan etc.) rotate a realistic browser User-Agent
    // instead of the identifiable RustyMap default, so a WAF/IDS can't match
    // the scanner's default signature.
    evasion::set_http_stealth(args.evasion_preset.is_some() || args.rotate_evasion);

    // -d/-dd/-ddd: category-tagged debug logging. `-vvv` (verbose level 3)
    // turns on level-1 debug when -d wasn't given, so the verbosity ladder
    // tops out at packet-level detail the way nmap's -vvv does:
    //   -v   RTT column, all non-open ports, OS/device hints, status lines
    //   -vv  + per-port extra columns
    //   -vvv + [net]/[probe]/[parse]/[scan] category logging
    let debug_level = if args.debug == 0 && args.verbose >= 3 { 1 } else { args.debug };
    log::set_level(debug_level);
    // --script-trace: emit JSON Lines per script-host execution.
    scripting::set_trace(args.script_trace);
    // --script-timeout / --script-concurrency: per-script wall-clock bound +
    // parallel-runner pool size (1.6).
    scripting::set_script_timeout_secs(args.script_timeout);
    scripting::set_script_concurrency(args.script_concurrency);
    // --script-unsafe-scope: disable the script perimeter (warn loudly).
    scripting::set_unsafe_scope(args.script_unsafe_scope);
    if args.script_unsafe_scope {
        eprintln!(
            "[warning] --script-unsafe-scope: il perimetro degli script e' DISATTIVATO; gli script possono contattare qualsiasi host"
        );
    }
    // --append-output: writers in output/report/json_out/xml_out use this.
    file_out::set_append(args.append_output);
    // --max-retries: connect-scan retries filtered ports up to N times.
    scanner::set_max_retries(args.max_retries);
    // --proxies: parse and install the chain. Errors out early so users
    // don't waste a long scan over a misconfigured chain.
    if let Some(spec) = &args.proxies {
        let chain = proxy::parse_chain(spec)?;
        if args.verbose > 0 {
            eprintln!("[proxies] {} hop(s) configured for connect-scan", chain.len());
        }
        scanner::set_proxy_chain(chain);
    }

    // --nmap-os-db / --nmap-service-probes: load user-provided GPL data
    // files. Counts go to stderr; bad lines silently skipped by the parser.
    if let Some(path) = &args.nmap_os_db {
        match nmap_db::load_os_db(path) {
            Ok(n) => eprintln!("[nmap-os-db] loaded {} fingerprints from {}", n, path),
            Err(e) => eprintln!("[!] --nmap-os-db {}: {}", path, e),
        }
    } else if args.os_fingerprint {
        // Auto-detect a system nmap-os-db so `-O` gets full probabilistic
        // matching out of the box. Without it, OS detection silently falls back
        // to the coarse built-in heuristic (the "server 55%" surprise). An
        // explicit --nmap-os-db always wins (handled above); this only fills
        // the gap. CPU-cheap: a few `exists()` stats, load only on a hit.
        if let Some(found) = find_nmap_data_file("nmap-os-db") {
            match nmap_db::load_os_db(&found) {
                Ok(n) => eprintln!(
                    "[nmap-os-db] auto-loaded {} fingerprints from {} (use --nmap-os-db to override)",
                    n,
                    found.display()
                ),
                Err(e) => eprintln!("[!] auto nmap-os-db {}: {}", found.display(), e),
            }
        }
    }
    if let Some(path) = &args.nmap_service_probes {
        match nmap_db::load_service_probes(path) {
            Ok((n, skipped)) => eprintln!(
                "[nmap-service-probes] {} match rules loaded, {} unparseable from {}",
                n, skipped, path
            ),
            Err(e) => eprintln!("[!] --nmap-service-probes {}: {}", path, e),
        }
    } else if args.service_version || args.aggressive {
        // Same idea as nmap-os-db above: when `-sV`/`-A` is active and the user
        // didn't point us at a probes file, auto-load the system
        // nmap-service-probes so service/version detection reaches full nmap
        // parity out of the box (the built-in table is a curated subset).
        if let Some(found) = find_nmap_data_file("nmap-service-probes") {
            match nmap_db::load_service_probes(&found) {
                Ok((n, skipped)) => eprintln!(
                    "[nmap-service-probes] auto-loaded {} match rules ({} unparseable) from {} (use --nmap-service-probes to override)",
                    n, skipped, found.display()
                ),
                Err(e) => eprintln!("[!] auto nmap-service-probes {}: {}", found.display(), e),
            }
        }
    }

    if args.guide {
        guide::print_guide();
        return Ok(());
    }
    if args.examples {
        examples::print();
        return Ok(());
    }
    if args.self_test {
        return self_test::run();
    }
    if let Some(secs) = args.ble_scan {
        let dur = secs.clamp(1, 300);
        return ble::scan(dur).await;
    }
    if args.history_clear {
        history::clear()?;
        println!("[history] cleared");
        return Ok(());
    }
    if let Some(n) = args.history {
        let entries = history::load(n.max(1))?;
        history::print(&entries);
        return Ok(());
    }
    if let Some(cve) = &args.inspect_exploit_cache {
        let cat = exploit_refs::load();
        let total = cat.by_cve.len();
        let kev_total = cat.by_cve.values().filter(|r| r.kev).count();
        let exploit_total = cat.by_cve.values().filter(|r| !r.exploitdb.is_empty()).count();
        let metasploit_total = cat.by_cve.values().filter(|r| !r.metasploit.is_empty()).count();
        let nuclei_total = cat.by_cve.values().filter(|r| !r.nuclei.is_empty()).count();
        println!("[inspect] catalog: {}", exploit_refs::cache_path().display());
        println!("[inspect] total CVEs: {}", total);
        println!("[inspect] KEV-flagged: {}", kev_total);
        println!("[inspect] with ExploitDB entries: {}", exploit_total);
        println!("[inspect] with Metasploit entries: {}", metasploit_total);
        println!("[inspect] with Nuclei entries: {}", nuclei_total);
        let probe = cve.to_uppercase();
        println!("\n[inspect] entry for {}:", probe);
        match cat.by_cve.get(&probe) {
            Some(r) => println!("{}", serde_json::to_string_pretty(r).unwrap_or_default()),
            None => println!("  (not in catalog)"),
        }
        // Reference anchor: a CVE that is PERMANENTLY in CISA KEV (KEV
        // entries are never removed once added). If this anchor shows
        // kev:true but the probed CVE doesn't, the pipeline is HEALTHY
        // and the probed CVE simply isn't a KEV entry — not every
        // serious CVE is. Note: CVE-2024-6387 (regreSSHion) is NOT in
        // CISA KEV (verified against the live feed 2026-05-22: 1721
        // entries, zero OpenSSH) because there was never confirmed
        // in-the-wild exploitation, so a missing [KEV] badge on it is
        // correct, not a bug. Use Log4Shell as the always-present anchor.
        const KEV_ANCHOR: &str = "CVE-2021-44228"; // Log4Shell
        if probe != KEV_ANCHOR {
            println!(
                "\n[inspect] reference anchor {} (Log4Shell, permanent CISA KEV entry):",
                KEV_ANCHOR
            );
            match cat.by_cve.get(KEV_ANCHOR) {
                Some(r) => println!("{}", serde_json::to_string_pretty(r).unwrap_or_default()),
                None => {
                    println!("  (not in catalog — catalog empty or KEV sync failed; re-run --update-exploit-refs)")
                }
            }
        }
        return Ok(());
    }
    if let Some(parts) = &args.explain {
        // --explain accepts either a single quoted blob ("--sT 10.0.0.5")
        // or a sequence of bare args (--sT 10.0.0.5). In the multi-arg
        // case clap gives us each token already separated, so we don't
        // need to re-tokenize. In the single-blob case we split on
        // whitespace. The literal keyword `last` pulls from --history.
        let single = parts.len() == 1;
        let line: String = if single && parts[0] == "last" {
            let entries = history::load(1)?;
            entries
                .last()
                .map(|e| e.args.clone())
                .unwrap_or_else(|| "rustymap".into())
        } else if single {
            parts[0].clone()
        } else {
            parts.join(" ")
        };
        let tokens: Vec<String> = line
            .split_whitespace()
            .filter(|t| *t != "rustymap")
            .map(String::from)
            .collect();
        let glosses = explain::explain(&tokens);
        explain::print(&tokens, &glosses);
        return Ok(());
    }
    if args.detect_preview {
        let exp = detect_preview::analyze(&args);
        detect_preview::print(&exp);
        return Ok(());
    }
    if args.wizard {
        let out = tokio::task::spawn_blocking(wizard::run).await??;
        if let Some(path) = &out.save_profile {
            // Build a Cli from the wizard args via clap, then derive
            // a profile from it. Lets save_profile() reuse the same
            // serialization logic as `--save-profile`.
            let mut argv = vec!["rustymap".to_string()];
            argv.extend(out.args.iter().cloned());
            match Cli::try_parse_from(&argv) {
                Ok(synth) => {
                    let prof = profile::from_cli(&synth, Some("wizard"));
                    if let Err(e) = profile::save(path, &prof) {
                        eprintln!("[!] could not save profile: {}", e);
                    } else {
                        println!("[wizard] profile written to {}", path);
                    }
                }
                Err(e) => eprintln!("[!] couldn't parse wizard output as CLI: {}", e),
            }
        }
        if !out.run_now {
            return Ok(());
        }
        // Re-enter main with the wizard's args by re-parsing them.
        let mut argv = vec!["rustymap".to_string()];
        argv.extend(out.args.iter().cloned());
        args = Cli::parse_from(&argv);
    }
    if let Some(host) = &args.recommend {
        let host = host.clone();
        let dur = std::time::Duration::from_secs(2);
        // If the user passed an explicit -p spec, use it as the recommend
        // probe set so non-default service ports aren't missed (Fase 24
        // bug report #6). Otherwise fall back to the curated PROBE_PORTS.
        let user_ports = if args.ports_explicit() {
            ports::parse_ports(&args.effective_ports()).ok()
        } else {
            None
        };
        let rec = recommend::analyze_with_ports(&host, dur, user_ports.as_deref()).await?;
        recommend::print(&rec);
        return Ok(());
    }
    if let Some(path) = &args.save_profile {
        let prof = profile::from_cli(&args, None);
        profile::save(path, &prof)?;
        println!("[profile] saved to {}", path);
        return Ok(());
    }
    if args.iflist {
        let target_ip = args
            .targets
            .first()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok());
        iflist::run(target_ip);
        return Ok(());
    }
    if args.script_help {
        scripting::print_help(args.script_path.as_deref());
        return Ok(());
    }
    if args.script_list
        || args.script_info.is_some()
        || args.script_catalog.is_some()
        || args.script_cve.is_some()
        || args.script_category.is_some()
        || args.script_tag.is_some()
        || args.script_severity.is_some()
    {
        let user_dir = args.script_path.as_deref().map(std::path::Path::new);
        let builtins = scripting::builtin_scripts();
        let catalog = plugin_meta::build_catalog(&builtins, user_dir);

        if let Some(name) = &args.script_info {
            match catalog.iter().find(|m| m.name == *name) {
                Some(m) => plugin_meta::print_info(m),
                None => eprintln!("[!] no script named '{}'", name),
            }
            return Ok(());
        }
        let filter = plugin_meta::CatalogFilter {
            category: args.script_category.clone(),
            tag: args.script_tag.clone(),
            severity: args
                .script_severity
                .as_deref()
                .and_then(plugin_meta::Severity::parse),
            cve: args.script_cve.clone(),
        };
        if let Some(path) = &args.script_catalog {
            // Honour --script-category/--script-tag/--script-severity/--script-cve
            // on the FILE export too, not just the stdout print (lab v0.87.0
            // BUG-1: the export dumped all scripts regardless of the filter).
            let selected: Vec<plugin_meta::PluginMeta> =
                catalog.iter().filter(|m| filter.matches(m)).cloned().collect();
            let body = if path.ends_with(".json") {
                plugin_meta::export_json(&selected)
            } else {
                plugin_meta::export_markdown(&selected)
            };
            std::fs::write(path, body)?;
            if selected.len() == catalog.len() {
                println!("[catalog] {} scripts exported to {}", selected.len(), path);
            } else {
                println!(
                    "[catalog] {} of {} scripts exported to {} (filtered)",
                    selected.len(), catalog.len(), path
                );
            }
            return Ok(());
        }
        plugin_meta::print_catalog(&catalog, &filter);
        return Ok(());
    }
    if let Some(shell) = args.completions {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let name = cmd.get_name().to_string();
        clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
        return Ok(());
    }

    if args.check_update {
        return tokio::task::spawn_blocking(updater::check).await?;
    }
    if args.self_update {
        return tokio::task::spawn_blocking(updater::update).await?;
    }
    if args.update_cve_db {
        let verbose = args.verbose > 0;
        return tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = nvd::open_cache()?;
            let n = nvd::sync(&mut db, verbose)?;
            println!("[cve-db] {} entries in {}", n, nvd::cache_path().display());
            Ok(())
        }).await?;
    }
    if args.update_exploit_refs {
        let verbose = args.verbose > 0;
        return tokio::task::spawn_blocking(move || -> Result<()> {
            let cat = exploit_refs::sync(verbose)?;
            println!("[exploit-refs] {} CVEs catalogued", cat.by_cve.len());
            Ok(())
        }).await?;
    }
    if let Some(misp_url) = &args.threat_intel_misp {
        maturity::announce_and_gate("--threat-intel-misp", args.experimental_confirm)?;
        let url = misp_url.clone();
        let key = args.misp_api_key.clone()
            .ok_or_else(|| anyhow!("--misp-api-key is required when using --threat-intel-misp"))?;
        let days = args.misp_days;
        let verbose = args.verbose > 0;
        return tokio::task::spawn_blocking(move || -> Result<()> {
            let cache = threat_intel::sync(&url, &key, days, verbose)?;
            println!(
                "[threat-intel] cache written ({} ips, {} domains, {} hashes)",
                cache.ips.len(), cache.domains.len(), cache.hashes.len()
            );
            Ok(())
        }).await?;
    }
    if let Some(domain) = &args.takeover_check {
        let subs = vec![domain.clone()];
        let timeout = std::time::Duration::from_secs(10);
        match dns_advanced::detect_takeover(&subs, timeout).await {
            Ok(findings) if findings.is_empty() => {
                println!("[ok] {} not vulnerable to known takeover patterns", domain);
            }
            Ok(findings) => {
                for f in &findings {
                    println!("[!] Subdomain takeover possible: {}", f.subdomain);
                    println!("    provider   : {}", f.provider);
                    println!("    cname      : {}", f.cname);
                    println!("    fingerprint: {}", f.fingerprint);
                }
            }
            Err(e) => eprintln!("[!] takeover check failed: {}", e),
        }
        return Ok(());
    }
    if let Some(domain) = &args.origin_discovery {
        let domain = domain.clone();
        let timeout = std::time::Duration::from_secs(10);
        let candidates = dns_advanced::discover_origin(&domain, timeout).await?;
        dns_advanced::print_origin_candidates(&domain, &candidates);
        return Ok(());
    }
    if let Some(domain) = &args.dns_security {
        let domain = domain.clone();
        let timeout = std::time::Duration::from_secs(10);
        let report = dns_security::audit(&domain, timeout).await?;
        dns_security::print_report(&report);
        return Ok(());
    }
    if let Some(seed) = &args.cloud_buckets {
        let seed = seed.clone();
        let limit = args.cloud_buckets_limit;
        let timeout = std::time::Duration::from_secs(8);
        let findings = cloud_buckets::enumerate(&seed, limit, timeout).await?;
        cloud_buckets::print_findings(&seed, &findings);
        return Ok(());
    }
    if args.cloud_metadata || args.cloud_metadata_via.is_some() {
        let via = args.cloud_metadata_via.clone();
        let timeout = std::time::Duration::from_secs(5);
        let report = cloud_metadata::probe(via.as_deref(), timeout).await?;
        cloud_metadata::print_report(&report)?;
        return Ok(());
    }
    if let Some(host) = &args.cloud_fingerprint {
        let host = host.clone();
        let timeout = std::time::Duration::from_secs(8);
        let fp = cloud_fingerprint::fingerprint(&host, timeout).await?;
        cloud_fingerprint::print_report(&fp);
        return Ok(());
    }
    if let Some(prefix) = &args.ipv6_sweep {
        use std::net::Ipv6Addr;
        let dur = args.timeout().min(std::time::Duration::from_millis(800));
        let base_str = prefix.split('/').next().unwrap_or(prefix);
        match base_str.parse::<Ipv6Addr>() {
            Ok(base) => {
                println!("IPv6 /64 sweep of {}/64 — probing common manual IIDs", base);
                let cands = ipv6_intel::candidate_addresses(base);
                let probe_ports = [443u16, 80, 22, 3389];
                let mut live = 0;
                for c in cands {
                    let mut open_port = None;
                    for &p in &probe_ports {
                        let sa = std::net::SocketAddr::new(std::net::IpAddr::V6(c), p);
                        if tokio::time::timeout(dur, tokio::net::TcpStream::connect(sa)).await.map(|r| r.is_ok()).unwrap_or(false) {
                            open_port = Some(p);
                            break;
                        }
                    }
                    if let Some(p) = open_port {
                        live += 1;
                        println!("  {} up (tcp/{} open) — {}", c, p, ipv6_intel::summary(c));
                    }
                }
                if live == 0 {
                    println!("  no candidate hosts responded (try -O -6 on a known host instead)");
                }
            }
            Err(_) => println!("[ipv6-sweep] '{}' is not a valid IPv6 prefix base", base_str),
        }
        return Ok(());
    }
    if args.web_scan {
        let dur = args.timeout();
        let parsed = ports::parse_ports(&args.ports_spec()).unwrap_or_default();
        let ports: Vec<u16> = if parsed.is_empty() || parsed.len() > 50 {
            vec![80, 443, 8080, 8443]
        } else {
            parsed
        };
        let targets = target::expand_targets(&args.targets, !args.no_dns).await?;
        for (i, t) in targets.iter().enumerate() {
            // Use the typed hostname as SNI/Host when it isn't a bare IP.
            let sni = args
                .targets
                .get(i)
                .filter(|s| s.parse::<std::net::IpAddr>().is_err())
                .cloned();
            let mut results = Vec::new();
            for &p in &ports {
                if let Some(r) = web_scan::scan_port(t.ip, p, sni.clone(), dur).await {
                    results.push(r);
                }
            }
            web_scan::print_report(&t.display(), &results);
        }
        return Ok(());
    }
    if args.tls_scan {
        let dur = args.timeout();
        let parsed = ports::parse_ports(&args.ports_spec()).unwrap_or_default();
        let ports: Vec<u16> = if parsed.is_empty() || parsed.len() > 50 {
            vec![443, 8443, 993, 995, 465]
        } else {
            parsed
        };
        let targets = target::expand_targets(&args.targets, !args.no_dns).await?;
        for (i, t) in targets.iter().enumerate() {
            let sni = args
                .targets
                .get(i)
                .filter(|s| s.parse::<std::net::IpAddr>().is_err())
                .cloned();
            let mut results = Vec::new();
            for &p in &ports {
                if let Some(r) = tls_scan::scan_port(t.ip, p, sni.as_deref(), dur).await {
                    results.push(r);
                }
            }
            tls_scan::print_report(&t.display(), &results);
        }
        return Ok(());
    }
    if args.quic {
        let dur = args.timeout();
        let parsed = ports::parse_ports(&args.ports_spec()).unwrap_or_default();
        // A huge default port set (-p 1-1000) makes no sense for QUIC; fall
        // back to 443 unless the user gave a small explicit list.
        let udp_ports: Vec<u16> = if parsed.is_empty() || parsed.len() > 50 {
            vec![443]
        } else {
            parsed
        };
        let targets = target::expand_targets(&args.targets, !args.no_dns).await?;
        for t in &targets {
            let mut hits = Vec::new();
            for &p in &udp_ports {
                if let Some(info) = quic_probe::probe(t.ip, p, dur).await {
                    hits.push(info);
                }
            }
            quic_probe::print_report(&t.display(), &hits);
        }
        return Ok(());
    }
    if let Some(relay_spec) = &args.ftp_bounce {
        let relay = ftp_bounce::parse_relay(relay_spec);
        let dur = args.timeout();
        let ports = ports::parse_ports(&args.ports_spec())?;
        let targets = target::expand_targets(&args.targets, !args.no_dns).await?;
        if targets.is_empty() {
            println!("[ftp-bounce] no target — pass a host to scan through the relay");
        }
        for t in &targets {
            match t.ip {
                std::net::IpAddr::V4(v4) => match ftp_bounce::scan(&relay, v4, &ports, dur).await {
                    Ok(res) => ftp_bounce::print_report(&relay, t.ip, &res),
                    Err(e) => println!("[ftp-bounce] {} — {}", t.display(), e),
                },
                std::net::IpAddr::V6(_) => {
                    println!("[ftp-bounce] {} — FTP bounce is IPv4-only", t.display());
                }
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.snmp_enum {
        let host_spec = host_spec.clone();
        let dur = args.timeout();
        let extras: Vec<String> = args
            .snmp_community
            .as_deref()
            .map(|s| s.split(',').map(|x| x.trim().to_string()).collect())
            .unwrap_or_default();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            match snmp_enum::enumerate(t.ip, &extras, dur).await? {
                Some(f) => snmp_enum::print_finding(&t.display(), &f),
                None => println!("[snmp-enum] {} — no community matched", t.display()),
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.nbt_enum {
        let host_spec = host_spec.clone();
        let dur = args.timeout();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            match netbios_ns::query(t.ip, dur).await? {
                Some(f) => netbios_ns::print_finding(&f),
                None => println!("[nbt-enum] {} — no NBSTAT reply", t.display()),
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.ldap_enum {
        let host_spec = host_spec.clone();
        let port = args.ldap_port;
        let dur = args.timeout();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            match ldap_enum::enumerate(t.ip, port, dur).await? {
                Some(f) => ldap_enum::print_finding(&f),
                None => println!("[ldap-enum] {} — anonymous bind refused", t.display()),
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.rpc_dump {
        let host_spec = host_spec.clone();
        let dur = args.timeout();
        let use_udp = args.rpc_udp;
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            let r = if use_udp {
                rpc_scan::dump_udp(t.ip, dur).await
            } else {
                rpc_scan::dump_tcp(t.ip, dur).await
            };
            match r {
                Ok(d) => rpc_scan::print_dump(&d),
                Err(e) => eprintln!("[!] --sR {}: {}", t.display(), e),
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.smb_deep {
        let host_spec = host_spec.clone();
        let dur = args.timeout();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        // Bug-18 (v0.66.4 + exit-code fix in v0.66.6): wrap each
        // per-target error with host:port context + cause hint, and
        // exit non-zero when EVERY host failed (so CI / automation
        // can detect the failure). When some succeed and some fail,
        // still exit 0 — the partial result is meaningful.
        let mut success_count = 0usize;
        let mut fail_count = 0usize;
        for t in &targets {
            match smb_deep::deep_enum(t.ip, 445, dur).await {
                Ok(Some(f)) => { smb_deep::print_finding(&f); success_count += 1; }
                Ok(None) => {
                    println!("[smb-deep] {} — no NTLMSSP CHALLENGE (port 445 reachable but server didn't negotiate)", t.display());
                    success_count += 1;
                }
                Err(e) => {
                    let msg = e.to_string();
                    let hint = if msg.contains("deadline") || msg.contains("timed out") {
                        "host filtered or SMB port closed"
                    } else if msg.contains("eof") {
                        "server closed the connection (SMB not listening, or session unexpectedly torn down)"
                    } else if msg.contains("reset") || msg.contains("104") || msg.contains("10054") {
                        "RST received (SMB service down or firewall reject)"
                    } else if msg.contains("refused") || msg.contains("10061") {
                        "TCP/445 connection refused"
                    } else {
                        "see error message"
                    };
                    eprintln!("[!] smb-deep {}:445 failed — {}: {}", t.display(), hint, e);
                    fail_count += 1;
                }
            }
        }
        if success_count == 0 && fail_count > 0 {
            return Err(anyhow!(
                "--smb-deep failed for all {} target(s) — no SMB data captured. \
                 Check connectivity to TCP/445 and that the target speaks SMBv1/2.",
                fail_count
            ));
        }
        return Ok(());
    }
    if let Some(u) = &args.cms_detect {
        let url = normalize_url(u);
        let dur = args.timeout();
        match cms_detect::detect(&url, dur).await? {
            Some(f) => cms_detect::print_finding(&f),
            None => println!("[cms-detect] {} — no CMS signal", url),
        }
        return Ok(());
    }
    if let Some(u) = &args.http_methods {
        let url = normalize_url(u);
        let dur = args.timeout();
        let f = http_methods::enumerate(&url, dur).await?;
        http_methods::print_finding(&f);
        return Ok(());
    }
    if let Some(u) = &args.shellshock {
        let url = u.clone();
        let dur = args.timeout();
        let f = http_shellshock::probe(&url, dur).await?;
        http_shellshock::print_finding(&f);
        return Ok(());
    }
    if let Some(u) = &args.webdav_probe {
        let url = u.clone();
        let dur = args.timeout();
        let f = http_webdav::probe(&url, dur).await?;
        http_webdav::print_finding(&f);
        return Ok(());
    }
    if let Some(u) = &args.csp_cors {
        let url = u.clone();
        let dur = args.timeout();
        let f = http_csp_cors::analyze(&url, dur).await?;
        http_csp_cors::print_finding(&f);
        return Ok(());
    }
    if let Some(host_spec) = &args.vuln_ms17_010 {
        let host_spec = host_spec.clone();
        let dur = args.timeout();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            match vuln_smb_ms17_010::probe(t.ip, 445, dur).await {
                Ok(f) => vuln_smb_ms17_010::print_finding(&f),
                Err(e) => eprintln!("[!] vuln-ms17-010 {}: {}", t.display(), e),
            }
        }
        return Ok(());
    }
    // vuln-ssl-* dispatch — combinable. Previously `vuln-ssl-ccs`
    // returned early so `vuln-ssl-dh` was silently dropped if both
    // flags were set (Fase 24 bug #5).
    if args.vuln_ssl_ccs.is_some() || args.vuln_ssl_dh.is_some() {
        let port = args.vuln_ssl_port;
        let dur = args.timeout();
        if let Some(host_spec) = args.vuln_ssl_ccs.clone() {
            let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
            for t in &targets {
                match vuln_ssl_ccs::probe(t.ip, port, dur).await {
                    Ok(f) => vuln_ssl_ccs::print_finding(&f),
                    Err(e) => eprintln!("[!] vuln-ssl-ccs {}: {}", t.display(), e),
                }
            }
        }
        if let Some(host_spec) = args.vuln_ssl_dh.clone() {
            let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
            for t in &targets {
                match vuln_ssl_dh::probe(t.ip, port, dur).await {
                    Ok(f) => vuln_ssl_dh::print_finding(&f),
                    Err(e) => eprintln!("[!] vuln-ssl-dh {}: {}", t.display(), e),
                }
            }
        }
        return Ok(());
    }
    if let Some(host_spec) = &args.vuln_known_key {
        let host_spec = host_spec.clone();
        let port = args.vuln_ssl_port;
        let dur = args.timeout();
        let targets = target::expand_targets(&[host_spec], !args.no_dns).await?;
        for t in &targets {
            let f = vuln_known_keys::probe(t.ip, port, t.hostname.as_deref(), dur).await;
            vuln_known_keys::print_finding(&f);
        }
        return Ok(());
    }
    if args.dhcp_discover {
        let dur = std::time::Duration::from_secs(args.discover_wait_secs);
        let offers = broadcast_dhcp::discover(dur).await?;
        broadcast_dhcp::print_offers(&offers);
        return Ok(());
    }
    if args.mdns_discover {
        let dur = std::time::Duration::from_secs(args.discover_wait_secs);
        let r = broadcast_mdns::discover(dur).await?;
        broadcast_mdns::print_finding(&r);
        return Ok(());
    }
    if args.llmnr_probe {
        let dur = std::time::Duration::from_secs(args.discover_wait_secs);
        let r = broadcast_llmnr::discover(&args.llmnr_probe_name, dur).await?;
        broadcast_llmnr::print_finding(&r);
        return Ok(());
    }
    if args.wsdd_probe {
        let dur = std::time::Duration::from_secs(args.discover_wait_secs);
        let r = broadcast_wsdd::discover(dur).await?;
        broadcast_wsdd::print_finding(&r);
        return Ok(());
    }
    if args.nbt_broadcast {
        let dur = std::time::Duration::from_secs(args.discover_wait_secs);
        let r = broadcast_netbios::sweep(dur).await?;
        broadcast_netbios::print_findings(&r);
        return Ok(());
    }
    // ── Credential bruteforce ──
    if let Some(proto) = &args.brute_protocol {
        let proto = proto.to_lowercase();
        let default_port = match proto.as_str() {
            "ftp" => 21,
            "smtp" => 25,
            "pop3" => 110,
            "imap" => 143,
            "telnet" => 23,
            "snmp" => 161,
            "ssh" => 22,
            "smb" => 445,
            "mysql" => 3306,
            "postgres" | "postgresql" => 5432,
            "ldap" => 389,
            "vnc" => 5900,
            "mssql" => 1433,
            "rdp" => 3389,
            "http-basic" | "http-form" => 0,
            _ => return Err(anyhow!(
                "--brute-protocol unknown: '{}'. One of: ftp|http-basic|http-form|telnet|smtp|pop3|imap|snmp|ssh|smb|mysql|mssql|postgres|ldap|vnc|rdp",
                proto
            )),
        };
        // Target resolution
        let target_sa: std::net::SocketAddr = if matches!(proto.as_str(), "http-basic" | "http-form") {
            // For HTTP we still need a SocketAddr in cfg (audit), even
            // if the adapter uses the URL. Synthesise a localhost stub
            // unless the user supplied something.
            args.brute_target
                .as_deref()
                .and_then(|s| {
                    let s = if s.contains(':') { s.to_string() } else { format!("{}:80", s) };
                    s.parse().ok()
                })
                .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap())
        } else {
            let raw = args
                .brute_target
                .clone()
                .ok_or_else(|| exit::config_err(format!("--brute-target HOST[:PORT] is required for {} bruteforce", proto)))?;
            let with_port = if raw.contains(':') {
                raw
            } else {
                format!("{}:{}", raw, default_port)
            };
            let mut resolved = tokio::net::lookup_host(with_port.as_str()).await?;
            match resolved.next() {
                Some(sa) => sa,
                None => return Err(anyhow!("could not resolve --brute-target '{}'", with_port)),
            }
        };

        // Pair source
        let pairs: brute::PairSource = if args.brute_default_creds_only {
            brute::PairSource::Fixed(brute_defaults::default_pairs())
        } else if let Some(spec) = &args.brute_pair {
            let (u, p) = spec
                .split_once(':')
                .ok_or_else(|| anyhow!("--brute-pair expects USER:PASS"))?;
            brute::PairSource::Fixed(vec![(u.to_string(), p.to_string())])
        } else if let Some(up_file) = &args.brute_userpass {
            let text = std::fs::read_to_string(up_file)?;
            let pairs: Vec<(String, String)> = text
                .lines()
                .filter_map(|l| {
                    let l = l.trim();
                    if l.is_empty() || l.starts_with('#') { None } else { l.split_once(':') }
                })
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .collect();
            brute::PairSource::Fixed(pairs)
        } else {
            let users: Vec<String> = match &args.brute_userlist {
                Some(f) => std::fs::read_to_string(f)?
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect(),
                None => vec!["admin".into(), "root".into()],
            };
            let passes: Vec<String> = match &args.brute_passlist {
                Some(f) => std::fs::read_to_string(f)?
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.starts_with('#'))
                    .collect(),
                None => return Err(exit::config_err("--brute-passlist is required (or --brute-userpass / --brute-pair / --brute-default-creds-only)")),
            };
            brute::PairSource::Cross { users, passes }
        };

        let cfg = brute::BruteConfig {
            target: target_sa,
            timeout: args.timeout(),
            rate: args.brute_rate,
            max_tries: args.brute_max_tries,
            stop_on_success: args.brute_stop_on_success,
            confirm_authorized: args.brute_confirm_authorized,
            default_creds_only: args.brute_default_creds_only,
            warn_internet_routable: false,
        };

        let report = match proto.as_str() {
            "ftp" => brute::run(brute_tcp_text::FtpAdapter, cfg, pairs).await?,
            "telnet" => brute::run(brute_tcp_text::TelnetAdapter, cfg, pairs).await?,
            "smtp" => brute::run(brute_mail_snmp::SmtpAdapter, cfg, pairs).await?,
            "pop3" => brute::run(brute_mail_snmp::Pop3Adapter, cfg, pairs).await?,
            "imap" => brute::run(brute_mail_snmp::ImapAdapter, cfg, pairs).await?,
            "snmp" => brute::run(brute_mail_snmp::SnmpAdapter, cfg, pairs).await?,
            "ssh" => brute::run(brute_ssh::SshAdapter, cfg, pairs).await?,
            "smb" => brute::run(brute_smb::SmbAdapter::default(), cfg, pairs).await?,
            "mysql" => brute::run(brute_mysql::MysqlAdapter, cfg, pairs).await?,
            "postgres" | "postgresql" => {
                brute::run(brute_postgres::PostgresAdapter::default(), cfg, pairs).await?
            }
            "ldap" => brute::run(brute_ldap::LdapAdapter, cfg, pairs).await?,
            "vnc" => brute::run(brute_vnc::VncAdapter, cfg, pairs).await?,
            "mssql" => {
                maturity::announce_and_gate("--brute-protocol mssql", args.experimental_confirm)?;
                brute::run(brute_mssql::MssqlAdapter::default(), cfg, pairs).await?
            }
            "rdp" => {
                maturity::announce_and_gate("--brute-protocol rdp", args.experimental_confirm)?;
                brute::run(brute_rdp::RdpAdapter::default(), cfg, pairs).await?
            }
            "http-basic" => {
                let url = args.brute_http_url.clone().ok_or_else(|| {
                    anyhow!(
                        "--brute-protocol http-basic needs --brute-http-url (the full URL of the \
                         protected page, e.g. https://target.example.com/admin/). \
                         Unlike other protocols, --brute-target is NOT used here because HTTP \
                         basic auth is URL-scoped, not host:port-scoped. Example:\n  \
                         rustymap --brute-protocol http-basic \\\n           \
                         --brute-http-url https://target/admin/ \\\n           \
                         --brute-default-creds-only"
                    )
                })?;
                brute::run(brute_tcp_text::HttpBasicAdapter { url }, cfg, pairs).await?
            }
            "http-form" => {
                let spec = args.brute_form_spec.clone().ok_or_else(|| {
                    anyhow!(
                        "--brute-protocol http-form needs --brute-form-spec describing the form, \
                         e.g. --brute-form-spec 'url=https://app/login,user=username,pass=password,fail=Invalid'. \
                         --brute-target is NOT used here — the URL is inside the spec."
                    )
                })?;
                let adapter = brute_tcp_text::parse_form_spec(&spec)?;
                brute::run(adapter, cfg, pairs).await?
            }
            _ => unreachable!(),
        };
        brute::print_report(&report);
        return Ok(());
    }

    // ── Metasploit integration ──
    // `--msf-import` with a target is NOT handled here: it needs the scan to
    // run first, so it falls through to the post-scan importer below. Only
    // the standalone forms (ping / suggest-cve / fire, or import with no
    // target) are pure pre-scan operations that return early.
    if args.msf_ping
        || (args.msf_import.is_some() && args.targets.is_empty())
        || args.msf_suggest_cve.is_some()
        || args.msf_fire.is_some()
    {
        let url = args
            .msf_url
            .clone()
            .ok_or_else(|| {
                exit::config_err(
                    "--msf-url is required for --msf-* operations \
                     (e.g. --msf-url http://127.0.0.1:55553/api/ plus --msf-token \
                     or --msf-user/--msf-pass)",
                )
            })?;
        let conn = msf_rpc::ConnectArgs {
            url,
            username: args.msf_user.clone(),
            password: args.msf_pass.clone(),
            token: args.msf_token.clone(),
            timeout_secs: 30,
            accept_invalid_certs: args.msf_insecure,
        };
        let client = msf_rpc::Client::connect(conn).await?;
        if args.msf_ping {
            let v = client.version().await?;
            println!("[msf] connected — version {}", v);
        }
        if args.msf_import.is_some() && args.targets.is_empty() {
            // Standalone `--msf-import` with no target: there is nothing to
            // import. The scan-driven path below does the real work when a
            // target is supplied.
            use colored::Colorize;
            eprintln!(
                "{}",
                "[msf-import] nothing to import — no target was given. Run the scan and the import \
                 together, e.g. `rustymap 10.0.0.5 -sV --msf-import lab --msf-url … --msf-token …`."
                    .yellow()
            );
        }
        if let Some(cve) = &args.msf_suggest_cve {
            let hits = msf_suggest::suggest_by_cve(&client, cve).await?;
            println!("\n[msf-suggest] {} module(s) matching {}", hits.len(), cve);
            for h in &hits {
                let rank = h.rank.as_deref().unwrap_or("?");
                println!("  {:<10} {:<10} {}", h.kind, rank, h.fullname);
                if let Some(d) = &h.description {
                    let s: String = d.chars().take(110).collect();
                    println!("    {}", s);
                }
            }
        }
        if let Some(module) = &args.msf_fire {
            if !args.msf_fire_confirm {
                return Err(anyhow!(
                    "--msf-fire requires --msf-fire-confirm (and a stdin prompt match)"
                ));
            }
            let kind = if args.msf_fire_exploits {
                "exploit".to_string()
            } else {
                "auxiliary".to_string()
            };
            let options = msf_fire::parse_options(&args.msf_fire_opt)?;
            let req = msf_fire::FireRequest {
                module: module.clone(),
                kind,
                options,
                allow_low_rank: args.msf_fire_allow_low,
            };
            if !msf_fire::prompt_confirmation(&req) {
                return Err(anyhow!("module name mismatch — aborted"));
            }
            let result = msf_fire::fire(&client, &req).await?;
            msf_fire::print_result(&req, &result);
        }
        return Ok(());
    }

    if let Some(spec) = &args.os_fp_v6_multi {
        maturity::announce_and_gate("--os-fp-v6", args.experimental_confirm)?;
        let spec = spec.clone();
        let ports: Vec<u16> = args
            .os_fp_v6_ports
            .split(',')
            .filter_map(|s| s.trim().parse::<u16>().ok())
            .collect();
        let dur = args.timeout();
        let targets = target::expand_targets(&[spec], !args.no_dns).await?;
        for t in &targets {
            let zone = t.zone.as_deref();
            match os_fp_v6::fingerprint_target_multi(t.ip, zone, &ports, dur).await {
                Ok(fp) => {
                    println!(
                        "[os-fp-v6-multi] {} → family={} ({}%)",
                        t.display(),
                        fp.family,
                        fp.confidence
                    );
                }
                Err(e) => eprintln!("[!] os-fp-v6-multi {}: {}", t.display(), e),
            }
        }
        return Ok(());
    }
    if let Some(spec) = &args.osdb_submit {
        maturity::announce_and_gate("--osdb-submit", args.experimental_confirm)?;
        // Format: HOST:LABEL — split on the LAST colon to allow IPv6 hosts.
        let (host_part, label) = match spec.rsplit_once(':') {
            Some((h, l)) if !h.is_empty() && !l.is_empty() => (h, l),
            _ => return Err(anyhow!("--osdb-submit format: HOST:LABEL")),
        };
        let targets = target::expand_targets(&[host_part.to_string()], !args.no_dns).await?;
        let dur = args.timeout();
        // Honour the user's -p so a real scan feeds the pack: with no ports
        // os_fp can only TTL-guess (the old sparse "55%" pack) and -sV finds
        // nothing (lab bug N2). Fall back to a small common set when -p is absent.
        let scan_ports = {
            let parsed = ports::parse_ports(&args.ports_spec()).unwrap_or_default();
            if parsed.is_empty() {
                // No -p: scan the top-100 so the pack carries a representative
                // open-port + service inventory and a closed-port baseline — not
                // just a 15-port peek (lab bug N2). An explicit -p (incl. -p-)
                // still wins for a fuller submission.
                top_ports::top(100)
            } else {
                parsed
            }
        };
        let ports_arc = std::sync::Arc::new(scan_ports);
        for t in &targets {
            // Real connect scan so os_fp has open/closed ports to probe and -sV
            // can grab banners; then fingerprint + service-detect so the pack
            // carries the OS guess and service versions, not just a bare TTL.
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut h = scanner::tcp_connect_scan(
                t.clone(),
                std::sync::Arc::clone(&ports_arc),
                dur,
                100,                       // parallel
                true,                      // show_closed: pack needs a closed-port baseline for the fingerprint
                cancel,
                None,                      // no rate limiter
                std::time::Duration::ZERO, // no scan delay
            )
            .await;
            h.up = true; // build the pack for the named host regardless
            probe_services(std::slice::from_mut(&mut h), dur, args.version_intensity).await;
            let fp = tokio::task::spawn_blocking({
                let host_clone = h.clone();
                let to = dur;
                move || os_fp::fingerprint(&host_clone, to)
            })
            .await
            .unwrap_or_else(|_| os_fp::OsGuess {
                family: "Unknown".into(),
                confidence: 0,
                ttl: None,
                hints: vec![],
            });
            h.os = Some(fp);
            let pack = osdb_submit::build_pack(&h, label);
            if let Some(out) = &args.osdb_submit_out {
                std::fs::write(out, &pack)?;
                println!("[osdb-submit] pack for {} written to {}", h.target.ip, out);
            } else {
                osdb_submit::print_pack(&pack);
            }
            // Now that --osdb-submit is Production (ungated), keep the privacy
            // reminder the old Alpha gate used to imply: the pack describes the
            // host/network, so the user should review it before sharing.
            eprintln!(
                "[osdb-submit] note: this pack describes {} and its services — review it before sharing publicly.",
                h.target.ip
            );
        }
        return Ok(());
    }
    if let Some(spec) = &args.cve_for {
        let (product, version) = if let Some((p, v)) = spec.split_once(':') {
            (p.trim().to_string(), v.trim().to_string())
        } else if let Some(b) = version_cve_match::parse_banner(spec) {
            b
        } else {
            return Err(anyhow!(
                "--cve-for expects 'product:version' or a banner like 'openssh 7.4p1'"
            ));
        };
        let limit = args.cve_for_limit;
        let m = tokio::task::spawn_blocking(move || {
            version_cve_match::lookup(&product, &version, limit)
        }).await??;
        version_cve_match::print_match(&m);
        return Ok(());
    }
    if let Some(spec) = &args.os_fp_v6 {
        maturity::announce_and_gate("--os-fp-v6", args.experimental_confirm)?;
        let spec = spec.clone();
        let port = args.os_fp_v6_port;
        let dur = args.timeout();
        // Resolve the spec the same way regular targets are resolved.
        let mut tmp: Vec<String> = vec![spec];
        let targets = target::expand_targets(&tmp, !args.no_dns).await?;
        let _ = &mut tmp;
        for t in &targets {
            let zone = t.zone.as_deref();
            match os_fp_v6::fingerprint_target(t.ip, zone, port, dur).await {
                Ok(fp) => {
                    println!(
                        "[os-fp-v6] {} :{} → family={} ({}%)",
                        t.display(),
                        port,
                        fp.family,
                        fp.confidence
                    );
                    if let Some(h) = fp.hop_limit_initial_estimate {
                        println!("           initial hop-limit estimate: {}", h);
                    }
                }
                Err(e) => eprintln!("[!] os-fp-v6 {}: {}", t.display(), e),
            }
        }
        return Ok(());
    }
    if let Some(host) = &args.ics_scan {
        maturity::announce_and_gate("--ics-scan", args.experimental_confirm)?;
        let h = host.clone();
        let dur = std::time::Duration::from_secs(3);
        let findings = ics_scan::scan(&h, dur).await?;
        ics_scan::print_findings(&h, &findings);
        return Ok(());
    }
    if let Some(host) = &args.iot_discover {
        // iot-discover sends unicast mDNS/SSDP/CoAP to ONE host; a CIDR/range
        // can't be resolved (lab v0.86.0 Bug #2: `--iot-discover <CIDR>` →
        // "failed to lookup address information"). Give a clear message.
        if host.contains('/') {
            return Err(exit::config_err(format!(
                "--iot-discover probes a single host (unicast mDNS/SSDP/CoAP), not a CIDR — \
                 got '{}'. Pass one IP, e.g. --iot-discover 192.168.1.50",
                host
            )));
        }
        let h = host.clone();
        let dur = std::time::Duration::from_secs(3);
        let findings = iot_discover::discover(&h, dur).await?;
        iot_discover::print_findings(&h, &findings);
        return Ok(());
    }
    if let Some(browser) = &args.ja3 {
        if browser.to_lowercase() != "all"
            && browser.to_lowercase() != "list"
            && ja3::profile(browser).is_none()
        {
            return Err(exit::config_err(format!(
                "--ja3: unknown browser '{}' (chrome|firefox|safari|all)",
                browser
            )));
        }
        ja3::report(browser);
        return Ok(());
    }
    if let Some(host) = &args.mobile_discover {
        if host.contains('/') {
            return Err(exit::config_err(format!(
                "--mobile-discover probes a single host, not a CIDR — got '{}'. \
                 Pass one IP, e.g. --mobile-discover 192.168.1.50",
                host
            )));
        }
        let ip: std::net::IpAddr = match host.parse() {
            Ok(ip) => ip,
            Err(_) => match tokio::net::lookup_host((host.as_str(), 0)).await {
                Ok(mut it) => match it.next() {
                    Some(sa) => sa.ip(),
                    None => return Err(exit::config_err(format!("cannot resolve '{}'", host))),
                },
                Err(e) => return Err(exit::config_err(format!("cannot resolve '{}': {}", host, e))),
            },
        };
        let dur = std::time::Duration::from_secs(3);
        println!("Mobile-device probe of {}", host);
        match mobile_device::probe(ip, dur, &[]).await {
            Some(d) => {
                println!("  OS     : {}", d.os);
                println!("  Finding: {}", d.kind);
                for e in &d.evidence {
                    println!("  - {}", e);
                }
                exit::note_findings(true);
            }
            None => println!(
                "  no mobile-device management service (ADB 5555 / lockdownd 62078) reachable; \
                 for Apple mDNS also try --iot-discover {}",
                host
            ),
        }
        return Ok(());
    }
    if let Some(host) = &args.container_scan {
        let h = host.clone();
        let dur = std::time::Duration::from_secs(5);
        let findings = container_scan::scan(&h, dur).await?;
        container_scan::print_findings(&h, &findings);
        return Ok(());
    }
    if let Some(file) = &args.apk_scan {
        maturity::announce_and_gate("--apk-scan", args.experimental_confirm)?;
        let file = file.clone();
        return tokio::task::spawn_blocking(move || -> Result<()> {
            let report = apk_scan::scan(std::path::Path::new(&file))?;
            apk_scan::print_report(&report);
            Ok(())
        }).await?;
    }
    if let Some(file) = &args.ipa_scan {
        maturity::announce_and_gate("--ipa-scan", args.experimental_confirm)?;
        let file = file.clone();
        return tokio::task::spawn_blocking(move || -> Result<()> {
            let report = ipa_scan::scan(std::path::Path::new(&file))?;
            ipa_scan::print_report(&report);
            Ok(())
        }).await?;
    }
    // --web-crawl and --owasp-scan: standalone web-app probes. The
    // OWASP variant feeds the crawl inventory through the active
    // probes; --web-crawl alone just prints the surface map.
    if args.web_crawl.is_some() || args.owasp_scan.is_some() {
        if args.web_crawl.is_some() {
            maturity::announce_and_gate("--web-crawl", args.experimental_confirm)?;
        }
        if args.owasp_scan.is_some() {
            maturity::announce_and_gate("--owasp-scan", args.experimental_confirm)?;
        }
        let seed_raw = args
            .owasp_scan
            .clone()
            .or_else(|| args.web_crawl.clone())
            .unwrap();
        let seed = normalize_url(&seed_raw);
        let cfg = web_crawl::CrawlConfig {
            max_depth: args.crawl_depth,
            max_urls: args.crawl_max_urls,
            respect_robots: !args.no_robots,
            cookie: args.web_cookie.clone(),
            timeout: std::time::Duration::from_secs(8),
        };
        let result = web_crawl::crawl(&seed, &cfg).await?;
        web_crawl::print_summary(&result);
        if args.owasp_scan.is_some() {
            let checks: Vec<&'static str> = args
                .owasp_checks
                .as_deref()
                .map(|s| {
                    s.split(',')
                        .map(|c| c.trim())
                        .filter_map(|c| match c {
                            "xss" => Some("xss"),
                            "sqli" => Some("sqli"),
                            "redirect" => Some("redirect"),
                            "ssrf" => Some("ssrf"),
                            "cmdi" => Some("cmdi"),
                            "lfi" => Some("lfi"),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_else(|| vec!["xss", "sqli", "redirect", "ssrf", "cmdi", "lfi"]);
            let pcfg = owasp_probes::ProbeConfig {
                timeout: std::time::Duration::from_secs(8),
                checks,
                cookie: args.web_cookie.clone(),
            };
            let findings = owasp_probes::probe(&result.endpoints, &pcfg).await?;
            owasp_probes::print_findings(&findings);
        }
        return Ok(());
    }

    let cancel = shutdown::install_handler();
    let audit = Arc::new(Audit::open(args.audit_log.as_deref())?);
    // Findings collected for the optional compliance evaluator.
    // Populated by the post-scan audits (ssl-enum / ssh / smb / rdp /
    // smtp / dns-security / cve correlation / port mapping).
    let mut compliance_findings: Vec<compliance::Finding> = Vec::new();

    // ----- DNS commands (no scan) -----
    if args.dns_sniff {
        #[cfg(windows)]
        npcap::ensure_available()?;
        let cancel_dns = Arc::clone(&cancel);
        return tokio::task::spawn_blocking(move || {
            dns::dns_sniff(args.iface.as_deref(), cancel_dns)
        }).await?;
    }
    if !args.dns_spoof.is_empty() {
        #[cfg(windows)]
        npcap::ensure_available()?;
        let mut rules = std::collections::HashMap::new();
        for spec in &args.dns_spoof {
            let (domain, ip_s) = spec.split_once('=')
                .ok_or_else(|| anyhow!("--dns-spoof format: domain=ip, got '{}'", spec))?;
            let ip: std::net::Ipv4Addr = ip_s.parse()
                .map_err(|_| anyhow!("invalid IP in --dns-spoof: {}", ip_s))?;
            rules.insert(domain.to_lowercase(), ip);
        }
        let cancel_dns = Arc::clone(&cancel);
        let iface = args.iface.clone();
        return tokio::task::spawn_blocking(move || {
            dns::dns_spoof(iface.as_deref(), &rules, 300, cancel_dns)
        }).await?;
    }
    if let Some(domain) = &args.dns_enum {
        let domain = domain.clone();
        let wordlist = args.dns_wordlist.clone();
        let parallel = args.parallel().min(100);
        let cancel_dns = Arc::clone(&cancel);
        let rep = dns::dns_enum(&domain, wordlist.as_deref(), parallel, cancel_dns).await?;

        println!("\n== DNS enumeration for {} ==", domain);
        if !rep.base_a.is_empty() {
            let ips: Vec<String> = rep.base_a.iter().map(|i| i.to_string()).collect();
            println!("A     : {}", ips.join(", "));
        }
        if !rep.base_aaaa.is_empty() {
            let ips: Vec<String> = rep.base_aaaa.iter().map(|i| i.to_string()).collect();
            println!("AAAA  : {}", ips.join(", "));
        }
        if !rep.ns.is_empty() {
            println!("NS    : {}", rep.ns.join(", "));
        }
        if !rep.mx.is_empty() {
            println!("MX    : {}", rep.mx.join(", "));
        }
        if let Some(soa) = &rep.soa {
            println!("SOA   : {}", soa);
        }
        if !rep.txt.is_empty() {
            for t in &rep.txt {
                println!("TXT   : {}", t);
            }
        }
        if !rep.wildcard_ips.is_empty() {
            let ips: Vec<String> = rep.wildcard_ips.iter().map(|i| i.to_string()).collect();
            println!("WILDCARD filtered: {}", ips.join(", "));
        }

        if rep.subdomains.is_empty() {
            println!("\nNo subdomains found for {}", domain);
        } else {
            println!("\n{:<40} IPs", "SUBDOMAIN");
            for (sub, ips) in &rep.subdomains {
                let ips_s: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
                println!("{:<40} {}", sub, ips_s.join(", "));
            }
            println!("\nFound {} subdomain(s)", rep.subdomains.len());
        }
        return Ok(());
    }
    if let Some(apex) = &args.dns_ct {
        eprintln!("[ct-logs] querying crt.sh for *.{}", apex);
        let timeout = std::time::Duration::from_secs(15);
        match ct_logs::fetch(apex, timeout).await {
            Ok(names) if names.is_empty() => {
                println!("No CT-log entries found for {}", apex);
            }
            Ok(names) => {
                println!("\n{:<60}", "SUBDOMAIN (from CT logs)");
                for n in &names {
                    println!("{}", n);
                }
                println!("\nFound {} subdomain(s) via crt.sh", names.len());
            }
            Err(e) => eprintln!("[!] CT log query failed: {}", e),
        }
        return Ok(());
    }
    if let Some(cidr) = &args.dns_reverse {
        let cidr = cidr.clone();
        let parallel = args.parallel().min(100);
        let cancel_dns = Arc::clone(&cancel);
        let found = dns::dns_reverse(&cidr, parallel, cancel_dns).await?;
        if found.is_empty() {
            println!("No PTR records found in {}", cidr);
        } else {
            println!("{:<20} PTR", "IP");
            for (ip, name) in &found {
                println!("{:<20} {}", ip.to_string(), name);
            }
            println!("\nFound {} PTR record(s)", found.len());
        }
        return Ok(());
    }

    // ----- Install Npcap on demand -----
    #[cfg(windows)]
    if args.install_npcap {
        if npcap::is_installed() {
            println!("Npcap is already installed.");
            return Ok(());
        }
        npcap::auto_install(false)?;
        return Ok(());
    }

    // ----- Web UI (no scan) -----
    if args.serve {
        let db_path = resolve_db_path(&args.db_path);
        return tokio::task::spawn_blocking(move || webui::serve(&args.serve_addr, &db_path)).await?;
    }

    // ----- Vault commands (no scan) -----
    if args.vault_list || args.vault_add.is_some() || args.vault_remove.is_some() {
        return run_vault(&args);
    }

    // ----- Pure-DB commands (no scan) -----
    if args.list_tags {
        return run_list_tags(&args);
    }
    if args.list_scans {
        let path = resolve_db_path(&args.db_path);
        let db = Db::open(&path)?;
        let rows = db.list_scans()?;
        if rows.is_empty() {
            println!("No scans recorded in {}", path);
        } else {
            println!(
                "{:<5} {:<25} {:<10} {:<10} {:>10}  TARGET / PORTS",
                "ID", "STARTED", "TYPE", "STATUS", "ELAPSED"
            );
            for (id, started, stype, targets, ports, elapsed, status) in rows {
                println!(
                    "{:<5} {:<25} {:<10} {:<10} {:>9.2}s  {} [{}]",
                    id, started, stype, status, elapsed, targets, ports
                );
            }
        }
        return Ok(());
    }

    if !args.add_tags.is_empty() && args.targets.is_empty() {
        return run_add_tags(&args);
    }

    // -iL: append targets from a file (one per line, # comments allowed).
    if let Some(path) = args.input_list.clone() {
        let body = std::fs::read_to_string(&path)
            .map_err(|e| anyhow!("read {}: {}", path, e))?;
        for line in body.lines() {
            let s = line.trim();
            if !s.is_empty() && !s.starts_with('#') {
                args.targets.push(s.to_string());
            }
        }
    }

    // ----- Resume an interrupted scan -----
    let mut resumed_scan_id: Option<i64> = None;
    if let Some(spec) = args.resume.clone() {
        if args.no_db {
            return Err(exit::config_err("--resume requires the SQLite db; remove --no-db"));
        }
        let path = resolve_db_path(&args.db_path);
        let db = Db::open(&path)?;
        let sid = if spec == "last" {
            db.latest_incomplete()?
                .ok_or_else(|| anyhow!("no in-progress scan to resume"))?
        } else {
            spec.parse::<i64>()
                .map_err(|_| anyhow!("--resume expects integer or 'last', got '{}'", spec))?
        };
        let (_started, saved_type, target_spec, port_spec, status) = db
            .scan_meta(sid)?
            .ok_or_else(|| anyhow!("scan id {} not found in db", sid))?;
        if status == "complete" {
            return Err(anyhow!("scan #{} is already complete", sid));
        }
        eprintln!(
            "[resume] scan #{} ({}, target={}, ports={})",
            sid, saved_type, target_spec, port_spec
        );
        args.targets = target_spec.split(',').map(|s| s.to_string()).collect();
        args.ports = Some(port_spec);
        apply_scan_type_str(&mut args, &saved_type)?;
        resumed_scan_id = Some(sid);
    }

    // NEW BUG (v0.66.6): --iR alone failed with "no targets specified"
    // because this check fired BEFORE `random_targets::generate()`
    // populated the target list further down. --iR / --resume-from are
    // both valid sources of targets that don't require a positional
    // argument — allow either.
    if args.targets.is_empty() && args.random_targets == 0 && args.resume_from.is_none() {
        return Err(exit::config_err(
            "no targets given. Pass one or more hosts or CIDRs \
             (e.g. `rustymap 192.168.1.0/24`); see --help or --guide.",
        ));
    }

    // ----- Scan pipeline -----
    // nmap convention: `-oN/-oG/-oJ/-oX -` streams that format to stdout. When
    // any output sink is `-`, suppress the human console output (banner, host
    // tables, summary, rich footer) so it doesn't corrupt the stream.
    let stdout_sink = [
        args.output_normal.as_deref(),
        args.output_grepable.as_deref(),
        args.output_json.as_deref(),
        args.output_jsonl.as_deref(),
        args.output_xml.as_deref(),
    ]
    .iter()
    .any(|o| matches!(o, Some("-")));
    if stdout_sink {
        output::set_rich(false);
    }
    if !stdout_sink {
        output::print_banner();
    }

    let scan_type = args.scan_type();
    let needs_privilege = !matches!(scan_type, ScanType::Connect | ScanType::List);
    // --sS can degrade to a driver-less SO_LINGER=0 emulation when raw
    // sockets aren't available; explicit opt-in via --syn-emulated bypasses
    // privilege/Npcap checks entirely.
    let syn_emulated_active =
        matches!(scan_type, ScanType::Syn) && (args.syn_emulated || !npcap::is_installed());
    if needs_privilege && !syn_emulated_active {
        if !privilege::is_privileged() {
            return Err(anyhow!(
                "scan type requires elevated privileges. {}",
                privilege::raw_privilege_hint()
            ));
        }
        #[cfg(windows)]
        npcap::ensure_available()?;
    }
    if syn_emulated_active && args.verbose > 0 {
        eprintln!("[sS] using SYN-emulated path (no driver, full handshake + RST close)");
    }

    let scan_type_str = format!("{:?}", scan_type);

    audit.event(
        "scan_start",
        json!({
            "scan_type": &scan_type_str,
            "targets": args.targets,
            "ports": args.effective_ports(),
            "timing": args.timing,
        }),
    );

    let started_at = chrono::Local::now();
    let t_start = Instant::now();

    let mut db_handle = if args.no_db {
        None
    } else {
        let path = resolve_db_path(&args.db_path);
        Some(Db::open(&path)?)
    };

    // 1) Expand targets — three sources can contribute:
    //   --resume-from FILE.state  (the pending list of an interrupted run)
    //   --iR N                    (random public IPv4)
    //   positional args           (normal CIDR/host/range/DNS)
    let mut targets = target::expand_targets(&args.targets, !args.no_dns).await?;
    if args.random_targets > 0 {
        let extras = random_targets::generate(args.random_targets, args.internet_consent)?;
        eprintln!("[iR] generated {} random public IPv4 targets", extras.len());
        targets.extend(extras);
    }
    let mut resumed_completed: Vec<scanner::HostResult> = Vec::new();
    if let Some(path) = &args.resume_from {
        let state = resume::load(std::path::Path::new(path))?;
        resume::print_progress(&state);
        resumed_completed = state.completed.clone();
        // Override targets with the pending list — caller's positional
        // args are ignored when resuming so we don't double-scan hosts.
        targets = state.pending;
    }
    if args.ipv4_only {
        targets.retain(|t| t.ip.is_ipv4());
    } else if args.ipv6_only {
        targets.retain(|t| t.ip.is_ipv6());
    }

    // Exclusions: --exclude (comma-list ok, repeatable) + --exclude-file
    let mut exclude_specs: Vec<String> = Vec::new();
    for spec in &args.exclude {
        for piece in spec.split(',') {
            let s = piece.trim();
            if !s.is_empty() {
                exclude_specs.push(s.to_string());
            }
        }
    }
    if let Some(path) = &args.exclude_file {
        let body = std::fs::read_to_string(path)
            .map_err(|e| anyhow!("read {}: {}", path, e))?;
        for line in body.lines() {
            let s = line.trim();
            if !s.is_empty() && !s.starts_with('#') {
                exclude_specs.push(s.to_string());
            }
        }
    }
    if !exclude_specs.is_empty() {
        let excluded = target::expand_targets(&exclude_specs, false).await?;
        let excluded_ips: std::collections::HashSet<_> =
            excluded.iter().map(|t| t.ip).collect();
        let before = targets.len();
        targets.retain(|t| !excluded_ips.contains(&t.ip));
        if args.verbose > 0 {
            println!("Excluded {} target(s)", before - targets.len());
        }
    }

    // -R: force reverse DNS for each target so output shows hostnames.
    if args.force_reverse_dns && !args.no_dns {
        // Fase 37: shared, memoised reverse lookups (one resolver, cached
        // process-wide) instead of a fresh resolver here.
        for t in targets.iter_mut() {
            if t.hostname.is_none() {
                if let Some(name) = dns_cache::reverse(t.ip).await {
                    t.hostname = Some(name);
                }
            }
        }
    }

    // --randomize-hosts: shuffle target order
    if args.randomize_hosts {
        use rand::seq::SliceRandom;
        targets.shuffle(&mut rand::thread_rng());
    }

    // Safety rail: require --confirm-large for multi-thousand-host scans.
    // Accidental /16 or hostname-that-returns-many-IPs are the usual cause.
    const LARGE_SCAN_THRESHOLD: usize = 4096;
    if targets.len() > LARGE_SCAN_THRESHOLD && !args.confirm_large {
        return Err(anyhow!(
            "target list has {} hosts — pass --confirm-large to proceed, \
             or narrow the scope with --exclude / --top-ports / smaller CIDR.",
            targets.len()
        ));
    }

    if args.verbose > 0 {
        println!("Expanded {} target(s)", targets.len());
    }

    // Resume: drop targets already persisted under the original scan id.
    if let (Some(sid), Some(db)) = (resumed_scan_id, db_handle.as_ref()) {
        let done = db.completed_hosts(sid)?;
        let before = targets.len();
        targets.retain(|t| !done.contains(&t.ip.to_string()));
        eprintln!(
            "[resume] {}/{} hosts already in db, {} remaining",
            before - targets.len(),
            before,
            targets.len()
        );
    }

    // 2) Host discovery (skipped for -sL list scan).
    // ACK scan's whole purpose is bypassing stateful firewalls that
    // also block standard host-discovery probes — running discovery
    // first will mis-report up hosts as down (Fase 24 bug #4). Treat
    // -sA as implicit -Pn unless the user explicitly disabled the
    // auto-skip with --discover-on-ack. Window/Maimon scans share the
    // same rationale.
    // SCTP (INIT/COOKIE) joins ACK/Window/Maimon here (v0.82 bug #3): our
    // TCP/ICMP host-discovery doesn't speak SCTP, so it mis-reported SCTP
    // targets as "Host seems down" even when they answered ARP. nmap-style,
    // treat an SCTP scan as implicit -Pn and go straight to the SCTP probes.
    let implicit_pn_for_stealth = matches!(
        scan_type,
        ScanType::Ack
            | ScanType::Window
            | ScanType::Maimon
            | ScanType::SctpInit
            | ScanType::SctpCookie
    );
    if implicit_pn_for_stealth && !args.skip_discovery {
        eprintln!(
            "[i] {:?} scan implies -Pn (skipping host discovery). Pass \
             --discover-on-ack to override.",
            scan_type
        );
    }
    let effective_skip_discovery = args.skip_discovery
        || (implicit_pn_for_stealth && !args.discover_on_ack);
    // Bug-06 RTT map lives outside the discovery block so the
    // post-scan host.elapsed fixup at the report stage can read it.
    let mut arp_rtt: std::collections::HashMap<std::net::Ipv4Addr, std::time::Duration> =
        std::collections::HashMap::new();
    // MAC map hoisted to the outer scope too (like arp_rtt), so the
    // report stage can attach host.mac — feeds the OUI vendor lookup,
    // device classification, and the "MAC Address" output line. Before
    // this the MAC was discovered by ARP then dropped (the "real MAC
    // plumbing happens later" comment below never got wired up).
    let mut arp_alive: std::collections::HashMap<std::net::Ipv4Addr, pnet::util::MacAddr> =
        std::collections::HashMap::new();
    if !effective_skip_discovery && !matches!(scan_type, ScanType::List) {
        let before = targets.len();

        // Split off LAN-local IPv4 targets and try ARP first when --PR
        // OR when we have LAN-local IPv4 targets and no other discovery
        // method was explicitly requested. Bug-03 fix (v0.66.3): Windows
        // hosts block ICMP echo by default, so without ARP they get
        // mis-classified as down even when they're sitting next to us
        // on the same broadcast domain. nmap auto-ARPs LAN, so do we.
        let any_lan_v4 = targets.iter().any(|t| matches!(
            t.ip,
            std::net::IpAddr::V4(v) if arp_ping::target_is_on_lan(v)
        ));
        let explicit_other_discovery = args.ping_icmp
            || args.ping_timestamp
            || args.ping_netmask
            || args.ping_proto.is_some()
            || !args.ping_sctp.is_empty();
        let prefer_arp = args.ping_arp || (any_lan_v4 && !explicit_other_discovery);
        let arp_only_explicit = args.ping_arp;
        if prefer_arp {
            #[cfg(windows)]
            npcap::ensure_available()?;
            let lan_v4: Vec<std::net::Ipv4Addr> = targets
                .iter()
                .filter_map(|t| match t.ip {
                    std::net::IpAddr::V4(v) if arp_ping::target_is_on_lan(v) => Some(v),
                    _ => None,
                })
                .collect();
            if !lan_v4.is_empty() {
                if args.verbose > 0 {
                    println!("ARP-pinging {} LAN host(s)", lan_v4.len());
                }
                match arp_ping::arp_discover_timed(&lan_v4, args.timeout().max(std::time::Duration::from_millis(800))) {
                    Ok(found) => {
                        for (ip, (mac, rtt)) in found {
                            arp_alive.insert(ip, mac);
                            arp_rtt.insert(ip, rtt);
                        }
                    }
                    Err(e) => eprintln!("[!] ARP ping failed ({}); falling back to TCP ping", e),
                }
            }
        }

        targets = if arp_only_explicit && !arp_alive.is_empty() {
            // Promote ARP-discovered hosts and attach the MAC for OUI lookup.
            targets
                .into_iter()
                .filter_map(|mut t| match t.ip {
                    std::net::IpAddr::V4(v) => {
                        if let Some(mac) = arp_alive.get(&v) {
                            t.hostname.get_or_insert_with(String::new);
                            // Stash MAC on the Target via a side-channel: hostname annotation
                            // (real MAC plumbing happens later via host.mac).
                            let _ = mac;
                            Some(t)
                        } else {
                            None
                        }
                    }
                    std::net::IpAddr::V6(_) => Some(t),
                })
                .collect()
        } else if !arp_alive.is_empty() {
            // Auto-ARP path (bug-03). Keep every ARP-alive LAN host as up,
            // and run regular TCP discovery only against the non-LAN /
            // non-ARP-responding ones.
            let arp_ips: std::collections::HashSet<std::net::Ipv4Addr> =
                arp_alive.keys().copied().collect();
            let (alive_lan, rest): (Vec<_>, Vec<_>) =
                targets.into_iter().partition(|t| match t.ip {
                    std::net::IpAddr::V4(v) => arp_ips.contains(&v),
                    _ => false,
                });
            let mut merged = alive_lan;
            let mut rest_alive = discovery::discover_hosts(rest, args.timeout(), args.parallel()).await;
            merged.append(&mut rest_alive);
            merged
        } else if args.ping_icmp || args.ping_timestamp || args.ping_netmask || args.ping_proto.is_some() || !args.ping_sctp.is_empty() {
            #[cfg(windows)]
            npcap::ensure_available()?;
            // Run echo/timestamp first via the existing helper, then
            // fold in netmask/proto/SCTP results when configured.
            let mut alive = if args.ping_icmp || args.ping_timestamp {
                icmp_ping::icmp_discover_kind(targets.clone(), args.timeout(), args.ping_timestamp)?
            } else {
                Vec::new()
            };
            let already: std::collections::HashSet<std::net::IpAddr> =
                alive.iter().map(|t| t.ip).collect();
            let proto_ping = args.ping_proto;
            let want_netmask = args.ping_netmask;
            let sctp_port: Option<u16> = if args.ping_sctp.is_empty() {
                None
            } else {
                args.ping_sctp.parse().ok().or(Some(80))
            };
            let to = args.timeout();
            for t in &targets {
                if already.contains(&t.ip) {
                    continue;
                }
                if let std::net::IpAddr::V4(v4) = t.ip {
                    let up = (want_netmask && icmp_ping::icmp_netmask(v4, to))
                        || (proto_ping.map(|p| icmp_ping::icmp_proto_ping(v4, p, to)).unwrap_or(false))
                        || (sctp_port.map(|p| sctp_scan::sctp_ping(v4, p, to)).unwrap_or(false));
                    if up {
                        alive.push(t.clone());
                    }
                }
            }
            alive
        } else {
            // Default discovery: TCP-connect ping, then an ICMP echo
            // fallback for IPv4 hosts it missed (lab bug 0.D — a host that
            // only answers ICMP, or RSTs on a port outside the probe set,
            // was wrongly marked down). ICMP needs raw sockets (root on
            // Linux / Npcap on Windows); it fails closed otherwise, so the
            // TCP result still stands.
            let all = targets.clone();
            let mut alive =
                discovery::discover_hosts(targets, args.timeout(), args.parallel()).await;
            let up: std::collections::HashSet<std::net::IpAddr> =
                alive.iter().map(|t| t.ip).collect();
            for t in all {
                if up.contains(&t.ip) {
                    continue;
                }
                if let std::net::IpAddr::V4(v4) = t.ip {
                    if icmp_ping::icmp_echo(v4, args.timeout()) {
                        alive.push(t);
                    }
                }
            }
            alive
        };
        if args.verbose > 0 {
            println!("{}/{} hosts responded to ping", targets.len(), before);
        }
    }

    if args.ping_only {
        // Richer host-discovery output: for each up host show PTR (shared DNS
        // cache), latency and MAC + vendor hint from the ARP sweep — not just
        // "Host is up". The enriched fields also ride into --oN/--oG/--oJ so a
        // `-sn` sweep is a useful inventory, closer to `nmap -sn` + more.
        let mut hosts: Vec<HostResult> = Vec::with_capacity(targets.len());
        println!("RustyMap host-discovery report — {} host(s) up\n", targets.len());
        println!(
            "  {:<20} {:<4} {:>9}  {:<17}  HOSTNAME / VENDOR",
            "ADDRESS", "FAM", "LATENCY", "MAC"
        );
        // Fallback MAC source (lab v0.99 SN-1): the OS neighbor table holds the
        // MACs of hosts we just reached even when the ARP-sweep map didn't carry
        // them to here (e.g. hosts found via TCP/ICMP discovery, proxy-ARP LANs).
        let os_macs = net_util::neighbor_macs();
        for t in targets.iter_mut() {
            // Keep a known hostname, else reverse-resolve (unless --no-dns).
            if t.hostname.as_deref().map(str::is_empty).unwrap_or(true) && !args.no_dns {
                if let Some(name) = dns_cache::reverse(t.ip).await {
                    t.hostname = Some(name);
                }
            }
            let (mac_arr, rtt): (Option<[u8; 6]>, Option<std::time::Duration>) = match t.ip {
                std::net::IpAddr::V4(v) => (
                    arp_alive
                        .get(&v)
                        .map(|m| [m.0, m.1, m.2, m.3, m.4, m.5])
                        .or_else(|| os_macs.get(&v).copied()),
                    arp_rtt.get(&v).copied(),
                ),
                _ => (None, None),
            };
            let fam = if t.ip.is_ipv4() { "v4" } else { "v6" };
            let lat = rtt
                .map(|r| format!("{:.1}ms", r.as_secs_f64() * 1000.0))
                .unwrap_or_else(|| "-".into());
            let mac_str = mac_arr
                .map(|m| {
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        m[0], m[1], m[2], m[3], m[4], m[5]
                    )
                })
                .unwrap_or_else(|| "-".into());
            let vendor = mac_arr
                .and_then(|m| crate::device_fp::is_mobile_oui(&m))
                .map(|v| format!(" [{}]", v))
                .unwrap_or_default();
            let host = t.hostname.clone().filter(|h| !h.is_empty()).unwrap_or_default();
            println!(
                "  {:<20} {:<4} {:>9}  {:<17}  {}{}",
                t.ip, fam, lat, mac_str, host, vendor
            );
            hosts.push(HostResult {
                target: t.clone(),
                up: true,
                ports: Vec::new(),
                elapsed: rtt.unwrap_or_default(),
                os: None,
                device: None,
                mac: mac_arr,
            });
        }
        let elapsed = t_start.elapsed().as_secs_f64();
        println!(
            "\nRustyMap done: {} host{} up, scanned in {:.2}s",
            targets.len(),
            if targets.len() == 1 { "" } else { "s" },
            elapsed
        );
        audit.event("scan_end", json!({ "mode": "ping_only", "up": targets.len() }));

        // -sn still honours the interop output flags (like `nmap -sn -oA`).
        // Report formats (HTML/MD/PDF/template) are skipped below — a bare
        // ping sweep has nothing to render.
        if let Some(p) = &args.output_normal {
            output::write_normal(p, &hosts, elapsed)?;
        }
        if let Some(p) = &args.output_grepable {
            output::write_grepable(p, &hosts)?;
        }
        if let Some(p) = &args.output_json {
            let json = json_out::to_json_string(&hosts, &scan_type_str, started_at, elapsed, &[])?;
            json_out::write_json(p, &json)?;
        }
        if let Some(p) = &args.output_jsonl {
            // JSON-lines: one object per host, stream-friendly (Fase 36).
            json_out::write_json(p, &json_out::to_jsonl_string(&hosts)?)?;
        }
        if let Some(p) = &args.output_xml {
            let args_line: String = std::env::args().collect::<Vec<_>>().join(" ");
            xml_out::write_xml_styled(
                p, &hosts, &scan_type_str, started_at, elapsed, &args_line,
                args.stylesheet.as_deref(),
            )?;
        }
        if args.output_html.is_some()
            || args.output_markdown.is_some()
            || args.output_pdf.is_some()
            || args.template_path.is_some()
        {
            eprintln!(
                "[--sn] report formats (--oH/--oMd/--oP/--template) are skipped in ping-only \
                 mode; use --oN/--oG/--oJ/--oX for host-discovery output."
            );
        }
        return Ok(());
    }

    // -sL: list scan — resolve targets (with PTR + AAAA where available)
    // and print them, no probe traffic at all. Improves on nmap by
    // surfacing OUI vendor when a MAC is known and showing IPv4/IPv6 mix.
    if matches!(scan_type, ScanType::List) {
        println!(
            "\n{:<22} {:<6}  {:<22}  HOSTNAME / NOTE",
            "ADDRESS", "FAM", "PTR"
        );
        for t in &targets {
            let fam = if t.ip.is_ipv4() { "ipv4" } else { "ipv6" };
            let ptr = if !args.no_dns {
                dns_cache::reverse(t.ip).await.unwrap_or_else(|| "-".into())
            } else {
                "-".into()
            };
            let hint = t.hostname.clone().unwrap_or_default();
            println!("{:<22} {:<6}  {:<22}  {}", t.ip, fam, ptr, hint);
        }
        println!("\nResolved {} target(s) — no probes sent (-sL).", targets.len());
        audit.event("scan_end", json!({ "mode": "list", "count": targets.len() }));
        return Ok(());
    }

    // 3) Port scan — resolve port list with -F (top 100) > --top-ports > -p.
    // Bug-25 / Bug-24 (v0.66.5 + b in v0.66.6): warn loudly when the
    // user combines conflicting port-selection flags so they know
    // which one was effectively ignored. Previous behavior was silent
    // precedence.
    let p_was_set_explicitly = args.ports_explicit();
    if args.fast && (args.top_ports.is_some() || args.all_ports || p_was_set_explicitly) {
        eprintln!(
            "[!] -F is taking precedence — --top-ports / --all-ports / -p were ignored. \
             Drop -F if you want any of those to take effect."
        );
    } else if args.top_ports.is_some() && (args.all_ports || p_was_set_explicitly) {
        eprintln!(
            "[!] --top-ports is taking precedence — --all-ports / -p were ignored. \
             Drop --top-ports if you want -p / --all-ports to take effect."
        );
    } else if args.all_ports && p_was_set_explicitly {
        // Bug-24b: --all-ports + -p — --all-ports wins via effective_ports().
        eprintln!(
            "[!] --all-ports is taking precedence — -p '{}' was ignored. \
             Drop --all-ports if you want -p to take effect.",
            args.ports_spec()
        );
    }
    // UDP has its own frequency ranking — using the TCP top-ports list for
    // a UDP scan misses tftp/ntp/snmp/dhcp/isakmp/upnp (lab bug B1).
    let is_udp = matches!(scan_type, ScanType::Udp);
    let mut port_vec = if args.fast {
        if is_udp { top_ports::top_udp(100) } else { top_ports::top(100) }
    } else if let Some(n) = args.top_ports {
        if is_udp { top_ports::top_udp(n as usize) } else { top_ports::top(n as usize) }
    } else if !p_was_set_explicitly && !args.all_ports {
        // No explicit -p: default to the nmap-style top-1000 BY FREQUENCY
        // (not a sequential 1-1000 sweep, which misses common high ports
        // like 5357/9080 — lab bug B4).
        if is_udp { top_ports::top_udp(1000) } else { top_ports::top(1000) }
    } else {
        ports::parse_ports(&args.effective_ports())?
    };

    // --exclude-ports: drop matching ports from the list. Accepts numeric
    // specs (22, 80-90, etc.) and service names — both the canonical
    // service_name() label and a small alias table covering the names
    // pentesters actually type (ssh/smb/rdp/web/…).
    if let Some(spec) = &args.exclude_ports {
        let aliases: &[(&str, &[u16])] = &[
            ("ssh", &[22]),
            ("smb", &[139, 445]),
            ("netbios", &[137, 138, 139]),
            ("rdp", &[3389]),
            ("web", &[80, 443, 8080, 8443]),
            ("http", &[80, 8080]),
            ("https", &[443, 8443]),
            ("mail", &[25, 110, 143, 465, 587, 993, 995]),
            ("dns", &[53]),
            ("ftp", &[20, 21, 990]),
            ("ldap", &[389, 636]),
            ("vnc", &[5900, 5901]),
            ("telnet", &[23]),
            ("vpn", &[500, 1701, 1723, 4500]),
            ("db", &[1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]),
            ("ics", &[102, 502, 20000, 44818]),
        ];
        let mut to_drop: std::collections::HashSet<u16> = std::collections::HashSet::new();
        for piece in spec.split(',') {
            let p = piece.trim();
            if p.is_empty() { continue; }
            if let Ok(parsed) = ports::parse_ports(p) {
                to_drop.extend(parsed.iter().copied());
                continue;
            }
            let needle = p.to_lowercase();
            if let Some((_, ports)) = aliases.iter().find(|(k, _)| *k == needle) {
                to_drop.extend(ports.iter().copied());
                continue;
            }
            for port in 1u16..=65535 {
                if ports::service_name(port).map(|s| s.eq_ignore_ascii_case(&needle))
                    .unwrap_or(false)
                {
                    to_drop.insert(port);
                }
            }
        }
        let before = port_vec.len();
        port_vec.retain(|p| !to_drop.contains(p));
        if args.verbose > 0 && before != port_vec.len() {
            println!("Excluded {} port(s) via --exclude-ports", before - port_vec.len());
        }
    }

    // -r overrides --randomize-ports (nmap semantics)
    if args.randomize_ports && !args.no_randomize_ports {
        use rand::seq::SliceRandom;
        port_vec.shuffle(&mut rand::thread_rng());
        if args.verbose > 0 { println!("Port order randomized"); }
    }
    let port_list = Arc::new(port_vec);
    if args.verbose > 0 {
        println!(
            "Scanning {} port(s) per host using {:?} scan",
            port_list.len(),
            scan_type
        );
    }

    // 4) Begin DB scan record (or reuse the one we are resuming)
    let scan_id: Option<i64> = if let Some(sid) = resumed_scan_id {
        Some(sid)
    } else if let Some(ref mut db) = db_handle {
        Some(db.begin_scan(
            &started_at.to_rfc3339(),
            &scan_type_str,
            &args.targets.join(","),
            &args.effective_ports(),
        )?)
    } else {
        None
    };

    let timeout_dur = args.timeout();
    let parallel = args.parallel();
    // Retain closed/filtered results by default so the report can show
    // their states (nmap-style "Not shown: N closed ports"), instead of
    // silently dropping every non-open port (lab bug 0.A: 10/13 ports were
    // invisible). `--open` suppresses them entirely. The output layer
    // collapses large runs and only lists individual non-open ports when
    // there are few or `-v` is set, so the default stays readable.
    let show_closed = !args.only_open;

    // --progress: a DETERMINATE bar driven by the real ports-resolved counter
    // (the scan_stats hot-path the connect + raw loops bump), so it shows a
    // true %/ETA instead of just a spinner. A background task copies the
    // lock-free counter into the bar position; it's stopped at scan end.
    #[allow(clippy::type_complexity)]
    let progress_bar: Option<(
        indicatif::ProgressBar,
        tokio::task::JoinHandle<()>,
        Arc<std::sync::atomic::AtomicBool>,
    )> = if args.progress {
        let total = (targets.len() as u64) * (port_list.len() as u64).max(1);
        let total = total.max(1);
        let pb = indicatif::ProgressBar::new(total);
        pb.set_style(
            indicatif::ProgressStyle::with_template(
                "{spinner:.cyan} [{elapsed_precise}] {bar:28.cyan/blue} {pos}/{len} ({percent}%) ETA {eta}  {msg}",
            )
            .unwrap()
            .progress_chars("=>-")
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
        );
        pb.set_message(format!(
            "{:?} · {} host(s) · {} port(s)",
            scan_type,
            targets.len(),
            port_list.len()
        ));
        pb.enable_steady_tick(std::time::Duration::from_millis(120));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let pbc = pb.clone();
        let h = tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_millis(150));
            loop {
                t.tick().await;
                if stop_c.load(Ordering::Relaxed) {
                    break;
                }
                pbc.set_position(scan_stats::global().ports_done().min(total));
            }
        });
        Some((pb, h, stop))
    } else {
        None
    };

    // --scan-stats: spawn the detailed-counters reporter. It reads the
    // process-global ScanStats that the connect + raw scan loops now bump
    // (ports_done / sent / replied / open / filtered), so the line shows real
    // numbers instead of zeros.
    let scan_stats_handle: Option<(tokio::task::JoinHandle<()>, Arc<std::sync::atomic::AtomicBool>)> =
        if args.scan_stats_every_secs > 0 {
            let interval = std::time::Duration::from_secs(args.scan_stats_every_secs);
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stats = scan_stats::global();
            let h = scan_stats::spawn_reporter(stats, std::time::Instant::now(), interval, stop.clone());
            Some((h, stop))
        } else {
            None
        };

    // --stats-every: spawn a tick that prints elapsed time periodically.
    let stats_handle: Option<(tokio::task::JoinHandle<()>, Arc<std::sync::atomic::AtomicBool>)> =
        if args.stats_every_secs > 0 {
            let interval = std::time::Duration::from_secs(args.stats_every_secs);
            let stop: Arc<std::sync::atomic::AtomicBool> =
                Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let scan_t = scan_type_str.clone();
            let nhosts = targets.len();
            let scan_started = std::time::Instant::now();
            let h = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    if stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                    eprintln!(
                        "[stats] elapsed {:.1}s scanning {} ({} target(s))",
                        scan_started.elapsed().as_secs_f64(),
                        scan_t,
                        nhosts
                    );
                }
            });
            Some((h, stop))
        } else {
            None
        };

    let limiter: Option<Arc<AdaptiveLimiter>> = if args.adaptive {
        let min_p = (parallel / 10).max(4);
        let max_p = parallel * 4;
        let init = parallel.max(min_p).min(max_p);
        let lim = AdaptiveLimiter::new(init, min_p, max_p, args.verbose > 0);
        lim.spawn_adjuster(500);
        if args.verbose > 0 {
            println!("Adaptive rate limiter: start={} min={} max={}", init, min_p, max_p);
        }
        Some(lim)
    } else {
        None
    };

    let results: Vec<HostResult> = match scan_type {
        ScanType::Connect => {
            // --host-parallel: install the shared GLOBAL fd budget (= the probe
            // pool width) so scanning many hosts at once can't exceed the OS fd
            // limit. Only when opted in; otherwise the default path is untouched.
            if args.host_parallel > 0 {
                scanner::set_sweep_fd_budget(parallel);
            }
            run_connect(
                targets,
                port_list.clone(),
                timeout_dur,
                parallel,
                show_closed,
                Arc::clone(&cancel),
                limiter.clone(),
                std::time::Duration::from_millis(args.scan_delay_ms),
                std::time::Duration::from_secs(args.host_timeout_secs),
                args.host_parallel,
            )
            .await
        }
        ScanType::Syn if syn_emulated_active => {
            run_syn_emu(
                targets,
                port_list.clone(),
                timeout_dur,
                parallel,
                show_closed,
                Arc::clone(&cancel),
                limiter.clone(),
                std::time::Duration::from_millis(args.scan_delay_ms),
            )
            .await
        }
        ScanType::Syn | ScanType::Fin | ScanType::Null | ScanType::Xmas | ScanType::Ack | ScanType::Window | ScanType::Maimon => {
            let kind = match scan_type {
                ScanType::Syn => RawTcpKind::Syn,
                ScanType::Fin => RawTcpKind::Fin,
                ScanType::Null => RawTcpKind::Null,
                ScanType::Xmas => RawTcpKind::Xmas,
                ScanType::Ack => RawTcpKind::Ack,
                ScanType::Window => RawTcpKind::Window,
                ScanType::Maimon => RawTcpKind::Maimon,
                _ => unreachable!(),
            };
            let evasion_cfg = build_evasion_config(&args)?;
            if evasion_cfg.is_active() {
                eprintln!("[evasion] {}", evasion_cfg.summary());
            }
            if args.trace_raw {
                raw_scan::set_trace(true);
                eprintln!("[trace-raw] enabled — every tx/rx packet will be logged to stderr");
            }
            let any_v6 = targets.iter().any(|t| t.ip.is_ipv6());
            // Review #13: be explicit instead of silently reporting IPv6 hosts
            // "down" — the raw pnet TCP channel is IPv4-only here.
            if any_v6 {
                eprintln!(
                    "[!] raw TCP scans (-sS/-sF/-sN/-sX/-sA/-sW/-sM) do not support IPv6 \
                     targets — those hosts will be reported down. Use --sT (connect scan) for IPv6."
                );
            }
            let scanner = Arc::new(RawTcpScanner::new(evasion_cfg, args.max_rate)?);
            // Fast engine is OPT-IN (per-probe is the default); --fast-engine
            // selects it, --legacy-engine forces the per-probe path and wins
            // if both are given (v0.95.1 re-added it for forward-compat — it
            // becomes the real opt-out once the fast engine is re-promoted).
            let use_fast = args.fast_engine && !args.legacy_engine;
            if use_fast {
                eprintln!("[fast-engine] opt-in raw engine active (burst-send + async collect, cwnd)");
            }
            let result = run_raw_tcp(targets, port_list.clone(), kind, scanner, timeout_dur, parallel, use_fast, args.min_rate, std::time::Duration::from_secs(args.host_timeout_secs), show_closed).await;
            // Post-scan sanity check: if we sent packets but rx_count is 0,
            // the kernel (or a firewall) is silently swallowing responses
            // before they reach our raw socket. IPv6 conntrack drops the
            // unsolicited SYN-ACK especially often (lab N2), so point at
            // ip6tables when the targets were v6.
            if cfg!(target_os = "linux") && raw_scan::rx_count() == 0 && !result.is_empty() {
                let (ipt, fam) = if any_v6 {
                    ("ip6tables", "IPv6 ")
                } else {
                    ("iptables", "")
                };
                eprintln!(
                    "[!] raw TCP scanner received zero {}packets. On Linux the kernel/firewall is\n    \
                     swallowing the replies before our raw socket sees them — usually conntrack\n    \
                     dropping the unsolicited SYN-ACK as INVALID. Fix with:\n    \
                     \n    \
                     \x20   sudo {} -I INPUT -p tcp --tcp-flags ALL SYN,ACK -j ACCEPT\n    \
                     \n    \
                     then re-run; or fall back to --sT (connect scan, no raw socket needed).",
                    fam, ipt
                );
            }
            result
        }
        ScanType::Udp => {
            let scanner = Arc::new(UdpScanner::new()?);
            run_udp(targets, port_list.clone(), scanner, timeout_dur, parallel).await
        }
        ScanType::Idle => {
            maturity::announce_and_gate("--sI", args.experimental_confirm)?;
            let spec = args.scan_idle.as_ref().unwrap();
            let (zombie_str, zombie_port) = match spec.rsplit_once(':') {
                Some((ip, port)) => (
                    ip,
                    port.parse::<u16>()
                        .map_err(|_| anyhow!("invalid zombie port in --sI '{}'", spec))?,
                ),
                None => (spec.as_str(), 80u16),
            };
            let zombie_ip: std::net::Ipv4Addr = zombie_str
                .parse()
                .map_err(|_| anyhow!("invalid zombie IP in --sI: {}", zombie_str))?;

            let scanner = Arc::new(idle_scan::IdleScanner::new(zombie_ip)?);

            let src = net_util::source_ipv4_for(zombie_ip)
                .map_err(|e| anyhow!("cannot determine source IP for zombie: {}", e))?;
            if args.verbose > 0 {
                println!("[idle] qualifying zombie {}:{}...", zombie_ip, zombie_port);
            }
            scanner
                .qualify(src, zombie_port, timeout_dur)
                .map_err(|e| anyhow!("zombie unusable: {}", e))?;
            if args.verbose > 0 {
                println!("[idle] zombie OK — starting scan");
            }

            run_idle(targets, port_list.clone(), scanner, zombie_port, timeout_dur).await
        }
        ScanType::List => unreachable!("-sL is handled before the dispatch"),
        ScanType::SctpInit | ScanType::SctpCookie => {
            let kind = match scan_type {
                ScanType::SctpInit => sctp_scan::SctpScanKind::Init,
                ScanType::SctpCookie => sctp_scan::SctpScanKind::CookieEcho,
                _ => unreachable!(),
            };
            let mut out = Vec::with_capacity(targets.len());
            for t in &targets {
                let r = tokio::task::spawn_blocking({
                    let target = t.clone();
                    let ports = port_list.clone();
                    let to = timeout_dur;
                    move || sctp_scan::sctp_scan(target, &ports, kind, to)
                })
                .await
                .unwrap_or_else(|_| crate::scanner::HostResult {
                    target: t.clone(),
                    up: false,
                    ports: vec![],
                    elapsed: std::time::Duration::from_millis(0),
                    os: None,
                    device: None,
                    mac: None,
                });
                out.push(r);
            }
            out
        }
        ScanType::IpProto => {
            // IP protocol scan operates per host (not per port) — run a
            // dedicated scanner and short-circuit the rest of the pipeline.
            for t in &targets {
                let v4 = match t.ip {
                    std::net::IpAddr::V4(v) => v,
                    std::net::IpAddr::V6(_) => {
                        eprintln!("[!] --sO: skipping IPv6 target {} (not yet supported)", t.ip);
                        continue;
                    }
                };
                match ip_proto_scan::scan(v4, timeout_dur) {
                    Ok(rows) => ip_proto_scan::print_report(v4, &rows),
                    Err(e) => eprintln!("[!] --sO {}: {}", v4, e),
                }
            }
            audit.event("scan_end", json!({ "mode": "ip_proto", "hosts": targets.len() }));
            return Ok(());
        }
    };

    let was_cancelled = cancel.load(Ordering::Relaxed);

    // 4.5) Service/version probing on open ports
    let mut results = results;
    if args.service_version && !was_cancelled {
        if args.verbose > 0 { println!("Probing services on open ports..."); }
        probe_services(&mut results, timeout_dur, args.version_intensity).await;
    }

    // 4.6) OS fingerprinting
    if args.os_fingerprint && !was_cancelled {
        if args.verbose > 0 { println!("Fingerprinting OS..."); }
        for h in results.iter_mut() {
            if !h.up { continue; }
            // --osscan-limit: skip hosts whose ports are all Filtered (no
            // TTL/banner signal to fingerprint from). Saves time on
            // firewalled targets where -O would just guess.
            if args.osscan_limit {
                let has_signal = h.ports.iter().any(|p| matches!(
                    p.state,
                    PortState::Open | PortState::Closed | PortState::Unfiltered
                ));
                if !has_signal { continue; }
            }
            h.os = Some(os_fp::fingerprint(h, timeout_dur));
        }
    }

    // 4.65) Attach ARP-discovered MAC addresses to the host results so
    // the OUI vendor lookup, device classification, and the report's
    // "MAC Address" line can all use them (nmap parity for LAN scans).
    if !arp_alive.is_empty() {
        for h in results.iter_mut() {
            if let std::net::IpAddr::V4(v) = h.target.ip {
                if let Some(mac) = arp_alive.get(&v) {
                    h.mac = Some([mac.0, mac.1, mac.2, mac.3, mac.4, mac.5]);
                }
            }
        }
    }

    // 4.7) Device classification (free — uses existing ports/banners/OS hint)
    if !was_cancelled {
        for h in results.iter_mut() {
            if h.up {
                let guess = device_fp::classify(h, h.mac.as_ref());
                if guess.class != device_fp::DeviceClass::Unknown || guess.vendor.is_some() {
                    h.device = Some(guess);
                }
            }
        }
    }

    // 4.8) Deep vendor probe: HTTP GET on any open HTTP-ish port, extract
    // title/Server header and match against per-vendor model/firmware
    // patterns. Active (one TCP connect + GET per host), so gated by
    // --sV to keep the default scan fast.
    if !was_cancelled && args.service_version {
        let probe_t = timeout_dur.min(std::time::Duration::from_secs(3));
        for h in results.iter_mut() {
            if !h.up { continue; }
            let open_ports: Vec<u16> = h
                .ports
                .iter()
                .filter(|p| p.state == PortState::Open)
                .map(|p| p.port)
                .collect();
            if open_ports.is_empty() { continue; }
            if let Some(hint) = vendor_probe::probe(h.target.ip, &open_ports, probe_t).await {
                let dev = h.device.get_or_insert(device_fp::DeviceGuess {
                    class: device_fp::DeviceClass::Unknown,
                    confidence: 0,
                    vendor: None,
                    model: None,
                    firmware: None,
                    hints: Vec::new(),
                });
                if let Some(v) = hint.vendor { dev.vendor.get_or_insert(v); }
                if let Some(m) = hint.model { dev.model.get_or_insert(m); }
                if let Some(f) = hint.firmware { dev.firmware.get_or_insert(f); }
                if let Some(t) = hint.title { dev.hints.push(format!("title: {}", t)); }
                if let Some(s) = hint.server { dev.hints.push(format!("Server: {}", s)); }
                // Surface web tech as a single comma-joined hint line.
                if !hint.web_techs.is_empty() {
                    let techs: Vec<String> = hint.web_techs.iter().map(|h| h.label()).collect();
                    dev.hints.push(format!("tech: {}", techs.join(" · ")));
                }
            }
        }
    }

    // 5) Output — fold in any results carried forward from --resume-from
    // so reports cover the full host list, not just this session.
    let mut sorted: Vec<HostResult> = results;
    // Honor --Pn (effective_skip_discovery) post-scan: stealth raw scans
    // (-sF/-sN/-sX/-sA/-sW/-sM) compute host.up from "did any probe yield
    // an interesting state?" — but on a fully-firewalled or quiet target,
    // every probe legitimately gets no response and the host gets marked
    // down even though the user said "treat as up". Fase 24 bug #8.
    if effective_skip_discovery {
        for h in sorted.iter_mut() {
            h.up = true;
        }
    }
    // Bug-06 (v0.66.3): for ARP-discovered LAN hosts, replace
    // host.elapsed (scan wall-clock, dominated by filtered-port
    // timeouts) with the real ARP reply RTT so the displayed
    // "latency" reflects actual proximity, not the timeout.
    if !arp_rtt.is_empty() {
        for h in sorted.iter_mut() {
            if let std::net::IpAddr::V4(v) = h.target.ip {
                if let Some(rtt) = arp_rtt.get(&v) {
                    h.elapsed = *rtt;
                }
            }
        }
    }
    if !resumed_completed.is_empty() {
        sorted.extend(resumed_completed.clone());
    }
    // Optional checkpoint flush at scan-end (covers the "scan ran to
    // completion successfully" case too — file becomes the canonical
    // record).
    if let Some(path) = &args.checkpoint {
        let state = resume::ScanState {
            schema_version: 1,
            started_at: started_at.to_rfc3339(),
            last_flushed_at: chrono::Local::now().to_rfc3339(),
            scan_type: scan_type_str.clone(),
            ports: port_list.to_vec(),
            args_line: std::env::args().collect::<Vec<_>>().join(" "),
            completed: sorted.clone(),
            pending: Vec::new(),
        };
        if let Err(e) = resume::save(std::path::Path::new(path), &state) {
            eprintln!("[!] checkpoint write failed: {}", e);
        } else if args.verbose > 0 {
            eprintln!("[checkpoint] state written to {}", path);
        }
    }
    sorted.sort_by_key(|h| h.target.ip);
    for h in &sorted {
        // `--oX -` & friends stream a machine format to stdout; the human
        // host report would corrupt it, so skip console rendering (nmap does).
        if stdout_sink {
            break;
        }
        let mut h_view = h.clone();
        if args.only_open {
            h_view.ports.retain(|p| p.state == PortState::Open);
        }
        output::print_host_with_reason(&h_view, args.verbose, &scan_type_str, args.reason);
        // Optional: top-N OS candidates with confidence percentages.
        if args.osscan_guess_top > 0 {
            if let Some(primary) = &h.os {
                let list = os_fp_multi::rank(h, primary.clone(), args.osscan_guess_top);
                os_fp_multi::print_candidates(&h.target.display(), &list);
            }
        }
        // Optional: CPE 2.3 strings — the OS guess plus an application CPE
        // for every open port that carried a detected service product.
        if args.cpe_out {
            if let Some(g) = &h.os {
                let c = cpe::from_family(&g.family, None);
                println!("  CPE: {}", c.raw);
            }
            for p in &h.ports {
                if p.state != PortState::Open {
                    continue;
                }
                if let Some(prod) = p.service.as_ref().and_then(|s| s.product.as_deref()) {
                    let version = p.service.as_ref().and_then(|s| s.version.as_deref());
                    let c = cpe::from_service(prod, version);
                    println!("  CPE (tcp/{}): {}", p.port, c.raw);
                }
            }
        }
    }

    if let Some((handle, stop)) = stats_handle {
        stop.store(true, Ordering::Relaxed);
        handle.abort();
        let _ = handle.await;
    }
    if let Some((handle, stop)) = scan_stats_handle {
        stop.store(true, Ordering::Relaxed);
        handle.abort();
        let _ = handle.await;
    }
    if let Some((pb, h, stop)) = progress_bar {
        stop.store(true, Ordering::Relaxed);
        pb.set_position(scan_stats::global().ports_done());
        pb.finish_and_clear();
        h.abort();
    }
    // NOTE: the "RustyMap done: scanned in X" summary is printed LAST
    // (after CVE correlation + script findings), not here — those phases
    // run below and can do slow network I/O, so timing them in keeps the
    // reported duration honest against wall-clock (lab bug #2). This also
    // matches nmap, which prints its "done" line at the very end.

    // CVE correlation (requires -sV to have populated service info).
    // Use --cve-db when given, otherwise fall back to the built-in DB
    // unless the user opts out with --no-builtin-cves.
    //
    // Findings derived here are also handed to --msf-import (below) so a
    // scan-driven import populates MSF's vulns table, not just hosts/services.
    let mut import_findings: Vec<compliance::Finding> = Vec::new();
    {
        let db = if let Some(path) = &args.cve_db {
            match cve::load_db(path) {
                Ok(d) => Some(d),
                Err(e) => {
                    eprintln!("[!] CVE DB error: {}", e);
                    None
                }
            }
        } else if !args.no_builtin_cves {
            Some(cve::builtin_db())
        } else {
            None
        };
        if let Some(d) = db {
            let mut hits = cve::correlate(&d, &sorted);
            // Tag each hit with KEV / public-exploit availability from the
            // synced exploit-refs catalog, if present (review #16).
            cve::enrich_with_exploits(&mut hits);
            // Keep the correlation compute (exit code, msf/file findings) but
            // don't print to stdout when a format is streaming there.
            if !stdout_sink {
                cve::print_hits(&hits);
            }
            audit.event(
                "cve_correlated",
                json!({ "hits": hits.len(), "kev": hits.iter().filter(|h| h.kev).count() }),
            );
            // Correlated CVEs are a security-relevant finding → exit code 1.
            exit::note_findings(!hits.is_empty());

            // One Finding per correlated CVE — shared by --msf-suggest and
            // --msf-import so the two agree on what the scan found.
            let cve_findings: Vec<compliance::Finding> = hits
                .iter()
                .map(|h| {
                    compliance::Finding::new("cve", format!("{}:{}", h.host, h.port), &h.cve)
                })
                .collect();

            // --msf-suggest: for every correlated CVE, search msfrpcd for
            // matching modules and print pre-filled RHOSTS fire lines. Purely
            // read-only (module.search); never fires. Needs --msf-url + auth.
            if args.msf_suggest && !hits.is_empty() {
                if let Some(url) = args.msf_url.clone() {
                    let conn = msf_rpc::ConnectArgs {
                        url,
                        username: args.msf_user.clone(),
                        password: args.msf_pass.clone(),
                        token: args.msf_token.clone(),
                        timeout_secs: 30,
                        accept_invalid_certs: args.msf_insecure,
                    };
                    match msf_rpc::Client::connect(conn).await {
                        Ok(client) => {
                            match msf_suggest::suggest_for_findings(&client, &cve_findings).await {
                                Ok(sugs) => {
                                    msf_suggest::print_suggestions(&sugs);
                                    audit.event("msf_suggest", json!({ "findings": sugs.len() }));
                                }
                                Err(e) => eprintln!("[!] --msf-suggest: {}", e),
                            }
                        }
                        Err(e) => eprintln!("[!] --msf-suggest connect: {}", e),
                    }
                } else {
                    eprintln!(
                        "[!] --msf-suggest needs --msf-url (+ --msf-user/--msf-pass or --msf-token)"
                    );
                }
            }
            import_findings = cve_findings;
        }
    }

    // --msf-import <workspace>: push the completed scan (hosts + open
    // services + CVE findings) into the user's MSF workspace. This runs
    // AFTER the scan — unlike the standalone pre-scan path — so it imports
    // the real results the lab run found empty. Read-only on our side
    // (db.report_host / db.report_service / db.report_vuln). Needs
    // --msf-url + auth.
    if let Some(ws) = &args.msf_import {
        if let Some(url) = args.msf_url.clone() {
            let conn = msf_rpc::ConnectArgs {
                url,
                username: args.msf_user.clone(),
                password: args.msf_pass.clone(),
                token: args.msf_token.clone(),
                timeout_secs: 30,
                accept_invalid_certs: args.msf_insecure,
            };
            match msf_rpc::Client::connect(conn).await {
                Ok(client) => match msf_import::push(&client, ws, &sorted, &import_findings).await {
                    Ok(stats) => {
                        msf_import::print_stats(ws, &stats);
                        audit.event(
                            "msf_import",
                            json!({
                                "workspace": ws,
                                "hosts": stats.hosts_pushed,
                                "services": stats.services_pushed,
                                "vulns": stats.vulns_pushed,
                            }),
                        );
                    }
                    Err(e) => eprintln!("[!] --msf-import: {}", e),
                },
                Err(e) => eprintln!("[!] --msf-import connect: {}", e),
            }
        } else {
            eprintln!("[!] --msf-import needs --msf-url (+ --msf-user/--msf-pass or --msf-token)");
        }
    }

    // TLS protocol/cipher enumeration on every TLS-likely open port.
    // --tls-grade implies --ssl-enum since grading needs the version
    // matrix as input.
    let want_tls_work = args.ssl_enum || args.tls_grade;
    if want_tls_work && !was_cancelled {
        for h in sorted.iter().filter(|h| h.up) {
            for p in &h.ports {
                if p.state != PortState::Open || !tls_probe::likely_tls(p.port) {
                    continue;
                }
                let timeout = timeout_dur.min(std::time::Duration::from_secs(3));
                match tls_enum::enumerate(h.target.ip, p.port, h.target.hostname.as_deref(), timeout).await {
                    Ok(e) => {
                        let label = h.target.display();
                        let host_port = format!("{}:{}", h.target.ip, p.port);
                        let dep = if e.has_deprecated() { " ⚠ deprecated TLS supported".to_string() } else { String::new() };
                        println!("[ssl-enum] {} :{} → {}{}", label, p.port, e.summary(), dep);
                        // Full accepted-cipher list (sslscan-style), weak
                        // suites flagged so SWEET32/RC4/CBC stand out.
                        for c in &e.ciphers {
                            let weak = e.weak_ciphers.iter().any(|w| w == c);
                            if weak {
                                println!("           cipher: {}  ⚠ weak", c);
                            } else {
                                println!("           cipher: {}", c);
                            }
                        }
                        if !e.weak_ciphers.is_empty() {
                            compliance_findings.push(compliance::Finding::new(
                                "tls_weak_ciphers",
                                &host_port,
                                format!("{} weak cipher suite(s): {}",
                                    e.weak_ciphers.len(), e.weak_ciphers.join(", ")),
                            ));
                            exit::note_findings(true);
                        }
                        compliance_findings.push(compliance::Finding::new(
                            "tls_evaluated",
                            &host_port,
                            e.summary(),
                        ));
                        if e.has_deprecated() {
                            exit::note_findings(true);
                            audit.event(
                                "tls_deprecated",
                                json!({
                                    "host": h.target.ip.to_string(),
                                    "port": p.port,
                                    "tls10": e.tls10,
                                    "tls11": e.tls11,
                                }),
                            );
                            compliance_findings.push(compliance::Finding::new(
                                "tls_protocol_legacy",
                                &host_port,
                                format!("TLS 1.0={} 1.1={}", e.tls10, e.tls11),
                            ));
                        }
                        if !e.tls12 && !e.tls13 {
                            compliance_findings.push(compliance::Finding::new(
                                "tls_no_modern",
                                &host_port,
                                "neither TLS 1.2 nor 1.3 negotiated",
                            ));
                        }
                        if args.tls_grade {
                            let g = tls_grade::grade(h.target.ip, p.port, &e, timeout).await;
                            let grade_str = g.grade.as_deref().unwrap_or("?");
                            println!("[tls-grade] {} :{} → {}", label, p.port, grade_str);
                            for d in &g.detail {
                                println!("            · {}", d);
                            }
                            if g.heartbleed || g.sslv2 || g.sslv3 {
                                audit.event(
                                    "tls_classic_vuln",
                                    json!({
                                        "host": h.target.ip.to_string(),
                                        "port": p.port,
                                        "sslv2": g.sslv2,
                                        "sslv3": g.sslv3,
                                        "heartbleed": g.heartbleed,
                                        "grade": grade_str,
                                    }),
                                );
                                let mut bits = Vec::new();
                                if g.sslv2 { bits.push("SSLv2/DROWN"); }
                                if g.sslv3 { bits.push("SSLv3/POODLE"); }
                                if g.heartbleed { bits.push("Heartbleed"); }
                                compliance_findings.push(compliance::Finding::new(
                                    "tls_classic_vuln",
                                    &host_port,
                                    bits.join(", "),
                                ));
                            }
                            if g.detail.iter().any(|d| d.contains("RC4") || d.contains("CBC") || d.contains("3DES")) {
                                compliance_findings.push(compliance::Finding::new(
                                    "tls_weak_cipher",
                                    &host_port,
                                    g.detail.join("; "),
                                ));
                            }
                        }
                    }
                    Err(e) => eprintln!("[!] ssl-enum {}:{}: {}", h.target.display(), p.port, e),
                }
            }
        }
    }

    // Per-protocol authenticated-service audits (no creds tested,
    // just protocol-capability enumeration).
    let want_ssh = args.ssh_audit || args.auth_audit;
    let want_smb = args.smb_audit || args.auth_audit;
    let want_rdp = args.rdp_audit || args.auth_audit;
    let want_smtp = args.smtp_audit || args.auth_audit;
    if (want_ssh || want_smb || want_rdp || want_smtp) && !was_cancelled {
        let auth_dur = timeout_dur.min(std::time::Duration::from_secs(8));
        let mut audited_anything = false;
        for h in sorted.iter().filter(|h| h.up) {
            let host_label = h.target.display();
            for p in &h.ports {
                if p.state != PortState::Open {
                    continue;
                }
                let host_port = format!("{}:{}", h.target.ip, p.port);
                // A dedicated --{ssh,smb,rdp,smtp}-audit with an explicit `-p`
                // means "audit this protocol on the port(s) I named" — so probe
                // them even on a non-standard port (lab bug N6: `--ssh-audit -p
                // 2222` used to be skipped unless -sV had identified SSH there).
                // Each protocol's handshake self-validates and errors out cleanly
                // on a mismatched service. The --auth-audit *shortcut* stays
                // conservative (standard ports only) so a broad multi-protocol
                // sweep doesn't hammer every open port.
                let explicit = args.ports.is_some();
                let do_ssh = want_ssh
                    && (p.port == 22 || service_is_ssh(&p.service) || (args.ssh_audit && explicit));
                let do_smb = want_smb
                    && (p.port == 445 || p.port == 139 || (args.smb_audit && explicit));
                let do_rdp = want_rdp && (p.port == 3389 || (args.rdp_audit && explicit));
                let do_smtp = want_smtp
                    && (p.port == 25 || p.port == 465 || p.port == 587 || (args.smtp_audit && explicit));
                if do_ssh || do_smb || do_rdp || do_smtp {
                    audited_anything = true;
                }
                if do_ssh {
                    match ssh_audit::audit(h.target.ip, p.port, auth_dur).await {
                        Ok(a) => {
                            ssh_audit::print_report(&host_label, p.port, &a);
                            compliance_findings.push(compliance::Finding::new("ssh_evaluated", &host_port, ""));
                            if a.has_weakness() {
                                audit.event(
                                    "ssh_audit",
                                    json!({
                                        "host": h.target.ip.to_string(),
                                        "port": p.port,
                                        "findings": a.findings,
                                    }),
                                );
                                for f in &a.findings {
                                    let kind = if f.starts_with("KEX ") {
                                        "ssh_weak_kex"
                                    } else if f.starts_with("cipher ") {
                                        "ssh_weak_cipher"
                                    } else if f.starts_with("MAC ") {
                                        "ssh_weak_mac"
                                    } else {
                                        "ssh_weak_kex"
                                    };
                                    compliance_findings.push(compliance::Finding::new(kind, &host_port, f));
                                }
                            }
                        }
                        Err(e) => eprintln!("[!] ssh-audit {}:{}: {}", host_label, p.port, e),
                    }
                }
                if do_smb {
                    match smb_audit::audit(h.target.ip, p.port, auth_dur).await {
                        Ok(a) => {
                            smb_audit::print_report(&host_label, p.port, &a);
                            compliance_findings.push(compliance::Finding::new("smb_evaluated", &host_port, &a.dialect));
                            if a.has_weakness() {
                                audit.event(
                                    "smb_audit",
                                    json!({
                                        "host": h.target.ip.to_string(),
                                        "port": p.port,
                                        "dialect": a.dialect,
                                        "findings": a.findings,
                                    }),
                                );
                                if a.smbv1_supported {
                                    compliance_findings.push(compliance::Finding::new(
                                        "smb_v1", &host_port, "SMBv1 negotiated",
                                    ));
                                }
                                if !a.signing_required {
                                    compliance_findings.push(compliance::Finding::new(
                                        "smb_no_signing", &host_port, format!("signing_required={}", a.signing_required),
                                    ));
                                }
                            }
                        }
                        Err(e) => eprintln!("[!] smb-audit {}:{}: {}", host_label, p.port, e),
                    }
                }
                if do_rdp {
                    match rdp_audit::audit(h.target.ip, p.port, auth_dur).await {
                        Ok(a) => {
                            rdp_audit::print_report(&host_label, p.port, &a);
                            compliance_findings.push(compliance::Finding::new("rdp_evaluated", &host_port, ""));
                            if a.has_weakness() {
                                audit.event(
                                    "rdp_audit",
                                    json!({
                                        "host": h.target.ip.to_string(),
                                        "port": p.port,
                                        "selected": a.protocol_name,
                                        "findings": a.findings,
                                    }),
                                );
                                if a.findings.iter().any(|f| f.contains("NLA") || f.contains("BlueKeep")) {
                                    compliance_findings.push(compliance::Finding::new(
                                        "rdp_no_nla", &host_port, a.findings.join("; "),
                                    ));
                                }
                            }
                        }
                        Err(e) => eprintln!("[!] rdp-audit {}:{}: {}", host_label, p.port, e),
                    }
                }
                if do_smtp {
                    match smtp_audit::audit(h.target.ip, p.port, auth_dur).await {
                        Ok(a) => {
                            smtp_audit::print_report(&host_label, p.port, &a);
                            compliance_findings.push(compliance::Finding::new("smtp_evaluated", &host_port, ""));
                            if a.has_weakness() {
                                audit.event(
                                    "smtp_audit",
                                    json!({
                                        "host": h.target.ip.to_string(),
                                        "port": p.port,
                                        "starttls": a.starttls_succeeded,
                                        "findings": a.findings,
                                    }),
                                );
                                for f in &a.findings {
                                    let kind = if f.contains("STARTTLS") {
                                        "smtp_starttls_missing"
                                    } else if f.contains("AUTH") || f.contains("PLAIN") || f.contains("LOGIN") {
                                        "smtp_clear_creds"
                                    } else {
                                        continue;
                                    };
                                    compliance_findings.push(compliance::Finding::new(kind, &host_port, f));
                                }
                            }
                        }
                        Err(e) => eprintln!("[!] smtp-audit {}:{}: {}", host_label, p.port, e),
                    }
                }
            }
        }
        // Fase 24 bug #11: --auth-audit was silent when none of the
        // open ports matched the audited protocols' standard ports
        // (e.g. only 554/1935/8000/9000 open). Now we tell the user.
        if !audited_anything {
            let mut wanted = Vec::new();
            if want_ssh { wanted.push("SSH:22"); }
            if want_smb { wanted.push("SMB:139,445"); }
            if want_rdp { wanted.push("RDP:3389"); }
            if want_smtp { wanted.push("SMTP:25,465,587"); }
            eprintln!(
                "[i] --auth-audit / --{{ssh,smb,rdp,smtp}}-audit ran but no open \
                 port matched the protocols' standard ports ({}). To audit a \
                 service on a non-standard port, use its dedicated flag with an \
                 explicit -p (e.g. `--ssh-audit -p 2222`), which probes exactly \
                 the port(s) you name.",
                wanted.join(" ")
            );
        }
    }

    // HTTP path enumeration on every up host with an open HTTP port
    if args.http_enum && !was_cancelled {
        for h in sorted.iter().filter(|h| h.up) {
            let host_label = h.target.display();
            let timeout = timeout_dur.min(std::time::Duration::from_secs(3));
            match http_enum::scan_host(h, timeout).await {
                Ok(findings) if !findings.is_empty() => {
                    http_enum::print_findings(&host_label, &findings);
                    audit.event(
                        "http_enum",
                        json!({
                            "host": h.target.ip.to_string(),
                            "findings": findings.len(),
                        }),
                    );
                }
                Ok(_) => {}
                Err(e) => eprintln!("[!] http-enum {}: {}", host_label, e),
            }
        }
    }

    // Traceroute + topology (skipped entirely when streaming a format to
    // stdout — its hops aren't in the XML and would corrupt the stream).
    if args.traceroute && !stdout_sink {
        let mut traces = Vec::new();
        println!("\n-- Traceroute --");
        for h in sorted.iter().filter(|h| h.up) {
            // Prefer a TCP-based trace to an open port (traverses firewalls
            // that drop ICMP/UDP); fall back to the default probe if the
            // host has no open port to aim at.
            let open: Vec<u16> = h
                .ports
                .iter()
                .filter(|p| p.state == PortState::Open)
                .map(|p| p.port)
                .collect();
            let tcp_port = [443u16, 80, 22]
                .iter()
                .copied()
                .find(|p| open.contains(p))
                .or_else(|| open.first().copied());
            match traceroute::trace(&h.target, args.trace_hops, tcp_port).await {
                Ok(tr) => {
                    println!("{}:", h.target.display());
                    for hop in &tr.hops {
                        match hop.ip {
                            Some(ip) => println!("  {:>2}  {}", hop.ttl, ip),
                            None => println!("  {:>2}  *", hop.ttl),
                        }
                    }
                    traces.push(tr);
                }
                Err(e) => eprintln!("[!] traceroute {}: {}", h.target.display(), e),
            }
        }
        if let Some(path) = &args.topology {
            let dot = traceroute::render_dot(&traces);
            if let Err(e) = std::fs::write(path, dot) {
                eprintln!("[!] failed to write topology to {}: {}", path, e);
            } else {
                println!("[topology] wrote {} (render with: dot -Tpng {} -o topology.png)", path, path);
            }
        }
        audit.event("traceroute", json!({ "hosts": traces.len() }));
    }

    // Run Rhai scripts: explicit --script first, then built-in scripts
    // (unless the user passed --no-builtin-scripts).
    let parsed_args: Vec<(String, String)> = args
        .script_args
        .iter()
        .filter_map(|spec| {
            spec.split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    // Script engines use reqwest::blocking (HTTP probes) internally.
    // Calling them directly here would create and drop reqwest's own
    // runtime inside our async runtime, which panics ("Cannot drop a
    // runtime in a context where blocking is not allowed"). This only
    // surfaced once remote-host discovery started working (lab bug #1),
    // because HTTP scripts finally had a live web port to probe. Offload
    // to a blocking thread, the canonical fix for blocking reqwest in
    // async code.
    // Built-in scripts auto-run only in a "triage" context — a bare
    // `rustymap <host>` (no scan-type flag) or `-sV`/`-A`. On an EXPLICIT raw
    // port scan (`--sS`/`--sT -F`/…) they are skipped, because firing ~117
    // scripts against every open port is what made small scans look 25-64×
    // slower than nmap and surfaced ports outside `-p` (v0.81 A1 residual +
    // bug #1/#4). `--force-scripts` overrides. Also skip on broad sweeps.
    const SCRIPT_SWEEP_LIMIT: usize = 8;
    // 1.7b: collect script findings so -oJ can carry them (schema_version 2).
    let mut script_findings: Vec<scripting::Finding> = Vec::new();
    let script_host_count = sorted.len();
    let script_sweep = script_host_count > SCRIPT_SWEEP_LIMIT && !args.force_scripts;
    // Triage = default scan (no explicit scan-type) OR depth requested.
    let scripts_in_context =
        args.service_version || args.aggressive || !args.explicit_scan_type() || args.force_scripts;
    if args.script_stats {
        scripting::stats_reset_and_enable();
    }
    if !args.no_builtin_scripts
        && args.script_path.is_none()
        && !script_sweep
        && scripts_in_context
    {
        let scripts = scripting::builtin_scripts();
        let sorted_for_scripts = sorted.clone();
        let args_for_scripts = parsed_args.clone();
        let f = tokio::task::spawn_blocking(move || {
            scripting::run_inline(&scripts, &sorted_for_scripts, &args_for_scripts)
        })
        .await
        .unwrap_or_default();
        if !stdout_sink {
            scripting::print_findings(&f);
        }
        if !f.is_empty() {
            audit.event("scripts_builtin_run", json!({ "count": f.len() }));
            exit::note_findings(true);
        }
        script_findings.extend(f);
    } else if !args.no_builtin_scripts && args.script_path.is_none() && script_sweep && !stdout_sink {
        println!(
            "[scripts] {} hosts up — built-in scripts skipped on sweeps (opt-in at scale). \
             Re-run against a single host, or pass --force-scripts.",
            script_host_count
        );
        audit.event("scripts_builtin_skipped_sweep", json!({ "hosts": script_host_count }));
    }
    if let Some(sp) = &args.script_path {
        let sp = sp.clone();
        let sorted_for_scripts = sorted.clone();
        let args_for_scripts = parsed_args.clone();
        let result = tokio::task::spawn_blocking(move || {
            scripting::run_scripts(&sp, &sorted_for_scripts, &args_for_scripts)
        })
        .await;
        match result {
            Ok(Ok(f)) => {
                if !stdout_sink {
                    scripting::print_findings(&f);
                }
                audit.event("scripts_run", json!({ "count": f.len() }));
                exit::note_findings(!f.is_empty());
                script_findings.extend(f);
            }
            Ok(Err(e)) => eprintln!("[!] script error: {}", e),
            Err(e) => eprintln!("[!] script task panicked: {}", e),
        }
    }
    // 2.1b: declarative signatures (built-in + --signatures), evaluated like
    // scripts and merged into the same finding stream. Built-ins embed the 173
    // migrated sigs (2.4); --signatures loads additional user sigs. They run
    // under the same script context the migrated .rhai used to, so behaviour is
    // at parity now that those scripts are gone.
    {
        let mut sigs = if args.no_builtin_scripts {
            signatures::Signatures::empty()
        } else {
            signatures::builtin()
        };
        if let Some(dir) = &args.signatures {
            match signatures::Signatures::load_dir(std::path::Path::new(dir)) {
                Ok(user) => {
                    if let Err(e) = sigs.merge(user) {
                        eprintln!("[!] signatures: {}", e);
                    }
                }
                Err(e) => eprintln!("[!] signatures: {}", e),
            }
        }
        if !sigs.is_empty() && !script_sweep && (scripts_in_context || args.signatures.is_some()) {
            let sorted_for_sigs = sorted.clone();
            let args_for_sigs = parsed_args.clone();
            let sig_findings = tokio::task::spawn_blocking(move || {
                scripting::run_signatures(&sigs, &sorted_for_sigs, &args_for_sigs)
            })
            .await
            .unwrap_or_default();
            if !stdout_sink {
                scripting::print_findings(&sig_findings);
            }
            if !sig_findings.is_empty() {
                audit.event("signatures_run", json!({ "count": sig_findings.len() }));
                exit::note_findings(true);
            }
            script_findings.extend(sig_findings);
        }
    }
    if args.script_stats && !stdout_sink {
        scripting::print_script_stats();
    }

    // --port-script: run a user-supplied external script/command (any language)
    // once per open port (user request #5). Findings flow into the summary,
    // SARIF, reports and the exit code like any other finding.
    if let Some(cmd) = &args.port_script {
        let pf = port_script::run(&sorted, cmd, timeout_dur);
        if !pf.is_empty() {
            exit::note_findings(true);
            audit.event("port_script", json!({ "script": cmd, "findings": pf.len() }));
            compliance_findings.extend(pf);
        }
    }

    // Honest end-of-run summary: total wall time including CVE correlation
    // and script findings (which ran above). Printed here, last, nmap-style.
    // This same total feeds the DB record and every report writer below,
    // so console and file outputs agree.
    let elapsed = t_start.elapsed().as_secs_f64();
    if !stdout_sink {
        output::print_summary(&sorted, elapsed);
    }

    // 6) Persist to DB and run diff
    let mut diffs: std::collections::HashMap<String, db::PortDiff> = std::collections::HashMap::new();
    if let (Some(ref mut db), Some(sid)) = (db_handle.as_mut(), scan_id) {
        for h in &sorted {
            db.insert_host(sid, h)?;
        }
        let status = if was_cancelled { "aborted" } else { "complete" };
        db.finalize_scan(sid, elapsed, status)?;
        audit.event("db_persisted", json!({ "scan_id": sid, "status": status }));

        // Always compute diffs when a previous scan exists — reports use them
        // regardless of whether --diff was passed for stdout printing.
        for h in &sorted {
            let state: Vec<(u16, PortState)> =
                h.ports.iter().map(|p| (p.port, p.state)).collect();
            if let Some(d) = db::diff_host_vs_previous(db, sid, &h.target.ip.to_string(), &state)? {
                diffs.insert(h.target.ip.to_string(), d);
            }
        }
        if args.show_diff && !diffs.is_empty() {
            println!("\n-- Diff vs previous scan --");
            for h in &sorted {
                if let Some(d) = diffs.get(&h.target.ip.to_string()) {
                    print_diff(&h.target.display(), d);
                }
            }
        }
    }

    // 7) Files out
    if let Some(p) = &args.output_normal {
        output::write_normal(p, &sorted, elapsed)?;
    }
    if let Some(p) = &args.output_grepable {
        output::write_grepable(p, &sorted)?;
    }
    if let Some(p) = &args.output_json {
        let json = json_out::to_json_string(&sorted, &scan_type_str, started_at, elapsed, &script_findings)?;
        json_out::write_json(p, &json)?;
    }
    if let Some(p) = &args.output_jsonl {
        // JSON-lines: one object per host, stream-friendly (Fase 36).
        json_out::write_json(p, &json_out::to_jsonl_string(&sorted)?)?;
    }
    if let Some(p) = &args.output_html {
        report::write_html(p, &sorted, &scan_type_str, started_at, elapsed, &diffs)?;
    }
    if let Some(p) = &args.output_xml {
        let args_line: String = std::env::args().collect::<Vec<_>>().join(" ");
        xml_out::write_xml_styled(
            p, &sorted, &scan_type_str, started_at, elapsed, &args_line,
            args.stylesheet.as_deref(),
        )?;
    }
    if let Some(p) = &args.output_markdown {
        report::write_markdown(p, &sorted, &scan_type_str, started_at, elapsed, &diffs)?;
    }
    if let (Some(tpl), Some(out)) = (&args.template_path, &args.output_template) {
        report::write_custom(tpl, out, &sorted, &scan_type_str, started_at, elapsed, &diffs)?;
    } else if args.template_path.is_some() ^ args.output_template.is_some() {
        return Err(exit::config_err("--template and --oT must be used together"));
    }
    if let Some(p) = &args.output_pdf {
        pdf_out::write_pdf(std::path::Path::new(p), &sorted, &scan_type_str, started_at, elapsed)?;
    }
    if args.threat_intel_match {
        let cache = threat_intel::load();
        if cache.ips.is_empty() && cache.domains.is_empty() {
            eprintln!("[threat-intel] cache empty — run --threat-intel-misp first");
        } else {
            let targets: Vec<(String, Option<String>)> = sorted
                .iter()
                .map(|h| (h.target.ip.to_string(), h.target.hostname.clone()))
                .collect();
            let matches = threat_intel::match_targets(&cache, &targets);
            threat_intel::print(&matches);
            for m in &matches {
                let prov: Vec<String> = m
                    .provenance
                    .iter()
                    .map(|(eid, cat)| format!("event {} ({})", eid, cat))
                    .collect();
                compliance_findings.push(compliance::Finding::new(
                    "threat_intel_match",
                    &m.host,
                    format!("{} {} — {}", m.ioc_type, m.ioc_value, prov.join(", ")),
                ));
                audit.event(
                    "threat_intel_match",
                    json!({
                        "host": m.host,
                        "ioc_type": m.ioc_type,
                        "ioc_value": m.ioc_value,
                        "provenance": m.provenance,
                    }),
                );
            }
        }
    }
    if let (Some(fmt_str), Some(out)) = (&args.siem_format, &args.siem_out) {
        match siem::SiemFormat::parse(fmt_str) {
            Some(fmt) => {
                siem::write(fmt, std::path::Path::new(out), &sorted, &compliance_findings)?;
                println!("[siem] {} events written to {}", fmt.label(), out);
            }
            None => eprintln!("[!] unknown --siem-format '{}'", fmt_str),
        }
    } else if args.siem_format.is_some() ^ args.siem_out.is_some() {
        eprintln!("[!] --siem-format and --siem-out must be used together");
    }
    if let Some(out) = &args.sarif {
        sarif::write(
            std::path::Path::new(out),
            &sorted,
            &compliance_findings,
            env!("CARGO_PKG_VERSION"),
        )?;
        println!("[sarif] SARIF 2.1.0 written to {}", out);
    }
    if let Some(p) = &args.output_svg {
        topology_svg::write(std::path::Path::new(p), &sorted)?;
    }
    if let Some(baseline) = &args.diff_against {
        // Bug-11 (v0.66.4): a failed baseline parse used to print a
        // warning and exit 0, so automation pipelines (CI, cron, SIEM
        // feeders) couldn't detect that the diff didn't actually run.
        // Propagate the error so the process exits non-zero.
        let d = baseline_diff::diff_against(std::path::Path::new(baseline), &sorted)
            .map_err(|e| anyhow!("--diff-against {}: {}", baseline, e))?;
        baseline_diff::print(&d);
    }
    // Findings footer: explicit --exec-summary, or by default in the rich
    // console style (a consolidated, severity-aware verdict at the end).
    if args.executive_summary || output::is_rich() {
        let summary = exec_summary::build(&sorted, elapsed);
        exec_summary::print(&summary);
    }

    // Compliance evaluation. Hooks into the findings collected by the
    // post-scan audit blocks above. Coverage markers (one per host with
    // open ports) ensure controls covering port exposure aren't N/A.
    if let Some(fw_str) = &args.compliance {
        let fw = compliance::Framework::parse(fw_str)
            .ok_or_else(|| exit::config_err(format!("unknown framework '{}': pci-dss|hipaa|nist-800-53|iso-27001|cis", fw_str)))?;
        for h in sorted.iter().filter(|h| h.up) {
            let host_label = h.target.ip.to_string();
            compliance_findings.push(compliance::Finding::new(
                "port_state_evaluated",
                &host_label,
                format!("{} ports scanned", h.ports.len()),
            ));
            for p in &h.ports {
                if p.state == PortState::Open {
                    compliance_findings.push(compliance::Finding::new(
                        "port_open_unrestricted",
                        format!("{}:{}", host_label, p.port),
                        format!("port {} reachable", p.port),
                    ));
                }
            }
        }
        let eval = compliance::evaluate(fw, &compliance_findings);
        compliance::print_report(&eval);
        if let Some(out) = &args.compliance_report {
            compliance::write_markdown(&eval, std::path::Path::new(out))?;
            println!("\n[compliance] markdown report written to {}", out);
        }
        audit.event(
            "compliance_eval",
            json!({
                "framework": eval.framework_label,
                "passed": eval.passed,
                "failed": eval.failed,
                "not_applicable": eval.not_applicable,
            }),
        );
    }

    // Append to per-user history (best-effort — IO errors are
    // logged but never fail the scan).
    if !was_cancelled {
        let entry = history::HistoryEntry {
            timestamp: chrono::Local::now().to_rfc3339(),
            targets: args.targets.clone(),
            hosts_total: sorted.len(),
            hosts_up: sorted.iter().filter(|h| h.up).count(),
            open_ports: sorted
                .iter()
                .map(|h| h.ports.iter().filter(|p| p.state == PortState::Open).count())
                .sum(),
            elapsed_secs: elapsed,
            args: std::env::args().collect::<Vec<_>>().join(" "),
        };
        if let Err(e) = history::append(&entry) {
            eprintln!("[!] history append failed: {}", e);
        }
    }

    audit.event(
        "scan_end",
        json!({
            "hosts_total": sorted.len(),
            "hosts_up": sorted.iter().filter(|h| h.up).count(),
            "elapsed_secs": elapsed,
            "cancelled": was_cancelled,
        }),
    );

    // --notify: webhook summary. Built from script findings only
    // (cve correlation already in audit log; webhook should be a
    // wake-me-up signal, not a full report).
    if let Some(spec) = &args.notify {
        let findings_for_notify: Vec<(String, String, String)> = Vec::new();
        let summary = notify::Summary::build(&sorted, elapsed, &findings_for_notify);
        match notify::send(spec, &summary).await {
            Ok(()) => audit.event("notify_sent", json!({ "url": spec })),
            Err(e) => eprintln!("[!] --notify {}: {}", spec, e),
        }
    }

    if args.tui {
        if let Err(e) = tui::run(&sorted) {
            eprintln!("[!] TUI error: {}", e);
        }
    }

    if was_cancelled {
        eprintln!("[!] Scan aborted; partial results saved.");
        std::process::exit(exit::INTERRUPTED as i32);
    }

    // Scheduling mode: re-exec self with same args after the configured interval.
    if let Some(spec) = &args.every {
        let dur = profile::parse_duration(spec)
            .ok_or_else(|| {
                exit::config_err(format!(
                    "invalid --every spec '{}' — use a duration like 30s, 5m, 1h or 1d",
                    spec
                ))
            })?;
        eprintln!("[schedule] next run in {:?}", dur);
        tokio::time::sleep(dur).await;
        let exe = std::env::current_exe()?;
        let mut cmd = std::process::Command::new(exe);
        cmd.args(std::env::args().skip(1));
        let status = cmd.status()?;
        std::process::exit(status.code().unwrap_or(0));
    }

    Ok(())
}

/// True when the user's CLI args trigger a probe / utility mode that
/// returns early in `main()` before the scan + file-output stage. Used
/// to warn when `--oA` etc. are combined with these and would otherwise
/// silently produce no output files.
/// Ensure a web target carries a scheme: a bare `host` / `host:port` / `ip`
/// becomes `http://…`. Without it, `Url::parse` inside the web probes fails
/// with "relative URL without a base" (lab v0.86.0 Bug #2: --cms-detect,
/// --owasp-scan, --web-crawl rejected a bare host).
fn normalize_url(target: &str) -> String {
    if target.contains("://") {
        target.to_string()
    } else {
        format!("http://{}", target)
    }
}

fn is_probe_only_invocation(args: &cli::Cli) -> bool {
    args.brute_protocol.is_some()
        || args.cve_for.is_some()
        || args.cve_db.is_some()
        || args.update_cve_db
        || args.update_exploit_refs
        || args.threat_intel_misp.is_some()
        || args.threat_intel_match
        || args.msf_ping
        || (args.msf_import.is_some() && args.targets.is_empty())
        || args.msf_suggest_cve.is_some()
        || args.msf_fire.is_some()
        || args.vuln_ssl_ccs.is_some()
        || args.vuln_ssl_dh.is_some()
        || args.vuln_known_key.is_some()
        || args.vuln_ms17_010.is_some()
        || args.snmp_enum.is_some()
        || args.ldap_enum.is_some()
        || args.smb_deep.is_some()
        || args.rpc_dump.is_some()
        || args.dhcp_discover
        || args.mdns_discover
        || args.llmnr_probe
        || args.wsdd_probe
        || args.nbt_broadcast
        || args.ble_scan.is_some()
        || args.os_fp_v6.is_some()
        || args.os_fp_v6_multi.is_some()
        || args.osdb_submit.is_some()
        || args.container_scan.is_some()
        || args.ics_scan.is_some()
        || args.iot_discover.is_some()
        || args.apk_scan.is_some()
        || args.ipa_scan.is_some()
        || args.web_crawl.is_some()
        || args.owasp_scan.is_some()
        || args.cms_detect.is_some()
        || args.http_methods.is_some()
        || args.shellshock.is_some()
        || args.webdav_probe.is_some()
        || args.csp_cors.is_some()
        || args.script_help
        || args.iflist
        || args.check_update
        || args.self_update
        || args.install_npcap
}

fn print_diff(host_disp: &str, d: &db::PortDiff) {
    if d.new_open.is_empty() && d.closed_now.is_empty() && d.state_changes.is_empty() {
        return;
    }
    println!("{}", host_disp);
    for p in &d.new_open {
        println!("  + {}/tcp now open", p);
    }
    for p in &d.closed_now {
        println!("  - {}/tcp no longer open", p);
    }
    for (p, old, new) in &d.state_changes {
        println!("  ~ {}/tcp {} -> {}", p, old, new);
    }
}

fn run_vault(args: &Cli) -> Result<()> {
    let path = std::path::PathBuf::from(&args.vault_path);
    let pw = if let Ok(p) = std::env::var("RUSTYMAP_VAULT_PW") {
        p
    } else {
        rpassword::prompt_password("Vault password: ")
            .map_err(|e| anyhow!("password: {}", e))?
    };

    if let Some(spec) = &args.vault_add {
        let (name, rest) = spec.split_once('=').ok_or_else(|| anyhow!("format: name=user:secret:kind[:note]"))?;
        let parts: Vec<&str> = rest.splitn(4, ':').collect();
        if parts.len() < 3 { return Err(anyhow!("need user:secret:kind[:note]")); }
        let entry = vault::VaultEntry {
            username: parts[0].to_string(),
            secret: parts[1].to_string(),
            kind: parts[2].to_string(),
            note: parts.get(3).map(|s| s.to_string()),
        };
        vault::add(&path, &pw, name, entry)?;
        println!("+ added credential '{}'", name);
        return Ok(());
    }
    if let Some(name) = &args.vault_remove {
        let was = vault::remove(&path, &pw, name)?;
        println!("{}removed '{}'", if was { "" } else { "(not found) " }, name);
        return Ok(());
    }
    if args.vault_list {
        let rows = vault::list(&path, &pw)?;
        if rows.is_empty() { println!("(vault empty)"); return Ok(()); }
        println!("{:<20} {:<18} {:<10} NOTE", "NAME", "USERNAME", "KIND");
        for (n, e) in rows {
            println!("{:<20} {:<18} {:<10} {}", n, e.username, e.kind, e.note.unwrap_or_default());
        }
        return Ok(());
    }
    Ok(())
}

fn run_add_tags(args: &Cli) -> Result<()> {
    let path = resolve_db_path(&args.db_path);
    let mut db = Db::open(&path)?;
    for spec in &args.add_tags {
        let (loc, tag) = spec.split_once('=').ok_or_else(|| anyhow!("--tag format: ip[:port]=tagname, got '{}'", spec))?;
        let (ip, port) = if let Some((ip, port)) = loc.rsplit_once(':') {
            (ip.to_string(), Some(port.parse::<u16>()?))
        } else {
            (loc.to_string(), None)
        };
        db.add_tag(&ip, port, tag, None)?;
        println!("+ tag {} = {} on {}{}", tag, loc, ip, port.map(|p| format!(":{}", p)).unwrap_or_default());
    }
    Ok(())
}

fn run_list_tags(args: &Cli) -> Result<()> {
    let path = resolve_db_path(&args.db_path);
    let db = Db::open(&path)?;
    let rows = db.list_tags(args.tag_ip.as_deref())?;
    if rows.is_empty() {
        println!("(no tags)");
        return Ok(());
    }
    println!("{:<18} {:<8} {:<20} {:<25} NOTE", "IP", "PORT", "TAG", "CREATED");
    for (ip, port, tag, note, created) in rows {
        let port_s = port.map(|p| p.to_string()).unwrap_or_default();
        println!(
            "{:<18} {:<8} {:<20} {:<25} {}",
            ip,
            port_s,
            tag,
            created,
            note.unwrap_or_default()
        );
    }
    Ok(())
}

/// True when a detected service looks like SSH, so `--ssh-audit` can cover SSH
/// on a non-standard port (e.g. 2222), not just :22 (lab bug N6). Needs `-sV`
/// to have identified the service; without it we fall back to the standard port.
fn service_is_ssh(svc: &Option<service_probe::ServiceInfo>) -> bool {
    let Some(s) = svc else { return false };
    let hay = format!(
        "{} {}",
        s.product.as_deref().unwrap_or(""),
        s.banner.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    hay.contains("ssh")
}

async fn probe_services(
    hosts: &mut [HostResult],
    timeout_dur: std::time::Duration,
    intensity: u8,
) {
    use futures::stream::{self, StreamExt};
    // Use a shorter timeout for banner probing (at most 3s, or scan timeout if lower)
    let probe_timeout = timeout_dur.min(std::time::Duration::from_secs(3));
    // Flatten every (host, open-port) probe across ALL up hosts into one
    // stream so a multi-host `-sV` sweep probes hosts concurrently instead of
    // strictly one host at a time. The old `for h in hosts` loop serialized
    // them — 50 hosts × ~1s of banner-grabbing was ~50s wall-clock even though
    // the work is independent and I/O-bound. Jobs are keyed by (host_idx,
    // port_idx) and written back afterwards, so the reported order is unchanged.
    // A single GLOBAL concurrency cap bounds the total open fd count (lab
    // bug-09: unbounded connect() fan-out hits EMFILE and mis-scans) — kept
    // deliberately modest since this runs after the port scan. Single-host
    // behaviour is unchanged-to-better (one host's open ports still cap at
    // PROBE_FANOUT, vs the old 32).
    const PROBE_FANOUT: usize = 64;
    #[allow(clippy::type_complexity)]
    let jobs: Vec<(usize, usize, std::net::IpAddr, u16, Option<String>)> = hosts
        .iter()
        .enumerate()
        .filter(|(_, h)| h.up)
        .flat_map(|(hi, h)| {
            let ip = h.target.ip;
            let hostname = h.target.hostname.clone();
            h.ports
                .iter()
                .enumerate()
                .filter(|(_, p)| p.state == PortState::Open)
                .map(move |(pi, p)| (hi, pi, ip, p.port, hostname.clone()))
                .collect::<Vec<_>>()
        })
        .collect();

    let results: Vec<(usize, usize, Option<service_probe::ServiceInfo>)> = stream::iter(jobs)
        .map(|(hi, pi, ip, port, host)| async move {
            (hi, pi, service_probe::probe(ip, port, probe_timeout, host.as_deref(), intensity).await)
        })
        .buffer_unordered(PROBE_FANOUT)
        .collect()
        .await;

    for (hi, pi, info) in results {
        hosts[hi].ports[pi].service = info;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_connect(
    targets: Vec<target::Target>,
    ports: Arc<Vec<u16>>,
    timeout_dur: std::time::Duration,
    parallel: usize,
    show_closed: bool,
    cancel: Cancel,
    limiter: Option<Arc<AdaptiveLimiter>>,
    scan_delay: std::time::Duration,
    host_timeout: std::time::Duration,
    host_parallel: usize,
) -> Vec<HostResult> {
    // `--host-parallel N` overrides the automatic host concurrency. It is safe
    // to raise because the connect path draws from a single global fd budget
    // (installed by the caller) — total in-flight connects stay bounded no
    // matter how many hosts run at once. 0 = automatic (unchanged default).
    let host_concurrency = if host_parallel > 0 {
        host_parallel.min(targets.len().max(1))
    } else {
        match targets.len() {
            0..=1 => 1,
            2..=10 => 4,
            11..=50 => 8,
            _ => 16,
        }
    };
    stream::iter(targets)
        .map(|t| {
            let ports = Arc::clone(&ports);
            let cancel = Arc::clone(&cancel);
            let limiter = limiter.clone();
            async move {
                let panic_target = t.clone();
                isolate_host(panic_target, async move {
                    let target_clone = t.clone();
                    let fut = scanner::tcp_connect_scan(t, ports, timeout_dur, parallel, show_closed, cancel, limiter, scan_delay);
                    if host_timeout.is_zero() {
                        fut.await
                    } else {
                        match tokio::time::timeout(host_timeout, fut).await {
                            Ok(r) => r,
                            Err(_) => HostResult {
                                target: target_clone,
                                up: false,
                                ports: vec![],
                                elapsed: host_timeout,
                                os: None,
                                device: None,
                                mac: None,
                            },
                        }
                    }
                })
                .await
            }
        })
        .buffer_unordered(host_concurrency)
        .collect()
        .await
}

/// Run one host's scan future, catching a panic so a single malformed target
/// or an unforeseen parser bug degrades to a reported-down host instead of
/// aborting the whole sweep (hardening phase 4 — "one bad host doesn't kill
/// the scan"). The response parsers are fuzz-proven not to panic; this is
/// defense-in-depth for the unexpected. The scan's shared state is atomics /
/// non-poisoning mutexes, so a caught unwind leaves nothing inconsistent.
async fn isolate_host<F>(target: target::Target, fut: F) -> HostResult
where
    F: std::future::Future<Output = HostResult>,
{
    use futures::future::FutureExt;
    match std::panic::AssertUnwindSafe(fut).catch_unwind().await {
        Ok(h) => h,
        Err(_) => {
            eprintln!("[!] scan of {} panicked — host skipped (reported down)", target.ip);
            HostResult {
                target,
                up: false,
                ports: vec![],
                elapsed: std::time::Duration::ZERO,
                os: None,
                device: None,
                mac: None,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_syn_emu(
    targets: Vec<target::Target>,
    ports: Arc<Vec<u16>>,
    timeout_dur: std::time::Duration,
    parallel: usize,
    show_closed: bool,
    cancel: Cancel,
    limiter: Option<Arc<AdaptiveLimiter>>,
    scan_delay: std::time::Duration,
) -> Vec<HostResult> {
    let host_concurrency = match targets.len() {
        0..=1 => 1,
        2..=10 => 4,
        11..=50 => 8,
        _ => 16,
    };
    stream::iter(targets)
        .map(|t| {
            let ports = Arc::clone(&ports);
            let cancel = Arc::clone(&cancel);
            let limiter = limiter.clone();
            async move {
                let panic_target = t.clone();
                isolate_host(panic_target, async move {
                    syn_emu::run_syn_emulated(
                        t,
                        ports,
                        timeout_dur,
                        parallel,
                        show_closed,
                        cancel,
                        limiter,
                        scan_delay,
                    )
                    .await
                })
                .await
            }
        })
        .buffer_unordered(host_concurrency)
        .collect()
        .await
}

/// Resolve the scan-history DB path (review #8). Precedence: an explicit
/// `--db` wins; else an existing `rustymap.db` in the cwd is kept (so older
/// runs keep finding their history); else a per-user data dir
/// (`~/.local/share/rustymap/…` on Linux, `%APPDATA%\rustymap\…` on Windows),
/// created if missing. Falls back to `rustymap.db` in the cwd if no data dir
/// is available.
fn resolve_db_path(explicit: &Option<String>) -> String {
    if let Some(p) = explicit {
        return p.clone();
    }
    if std::path::Path::new("rustymap.db").exists() {
        return "rustymap.db".to_string();
    }
    if let Some(dirs) = directories::ProjectDirs::from("", "", "rustymap") {
        let dir = dirs.data_dir();
        if std::fs::create_dir_all(dir).is_ok() {
            return dir.join("rustymap.db").to_string_lossy().into_owned();
        }
    }
    "rustymap.db".to_string()
}

#[allow(clippy::too_many_arguments)]
async fn run_raw_tcp(
    targets: Vec<target::Target>,
    ports: Arc<Vec<u16>>,
    kind: RawTcpKind,
    scanner_arc: Arc<RawTcpScanner>,
    timeout_dur: std::time::Duration,
    parallel: usize,
    fast: bool,
    min_rate: u32,
    host_timeout: std::time::Duration,
    show_closed: bool,
) -> Vec<HostResult> {
    // --max-rate is enforced globally by scanner.global_rate (review #2), set
    // when the shared RawTcpScanner was built, so it is no longer threaded here.
    // Scan hosts with BOUNDED CONCURRENCY instead of one-at-a-time (lab v0.99
    // #8/#9: a /24 raw sweep was dominated by per-host wall time because the
    // raw path ran hosts sequentially, unlike the connect path). The shared
    // RawTcpScanner is safe across concurrent hosts — sends are Mutex-serialized
    // and replies are demuxed by (ip,port). Concurrency is capped LOW because
    // the per-probe path already spawns up to `parallel` OS threads *per host*;
    // a high host-concurrency would explode the thread count.
    let host_concurrency = match targets.len() {
        0..=1 => 1,
        2..=16 => 3,
        _ => 4,
    };
    stream::iter(targets)
        .map(|t| {
            let ports = Arc::clone(&ports);
            let scanner_arc = Arc::clone(&scanner_arc);
            async move {
                let panic_target = t.clone();
                tokio::task::spawn_blocking(move || {
                    if fast {
                        // Fase 30 engine + Fase 31 congestion window.
                        raw_scan::run_raw_tcp_fast(
                            t, ports, kind, scanner_arc, timeout_dur, parallel, min_rate,
                            host_timeout, show_closed,
                        )
                    } else {
                        raw_scan::run_raw_tcp_scan(
                            t, ports, kind, scanner_arc, timeout_dur, parallel, host_timeout,
                            show_closed,
                        )
                    }
                })
                .await
                // spawn_blocking already isolates a panic into a JoinError;
                // don't re-panic on it (that would abort the whole sweep) —
                // degrade to a reported-down host and keep scanning (phase 4).
                .unwrap_or_else(|_| {
                    eprintln!(
                        "[!] raw scan of {} panicked — host skipped (reported down)",
                        panic_target.ip
                    );
                    HostResult {
                        target: panic_target,
                        up: false,
                        ports: vec![],
                        elapsed: std::time::Duration::ZERO,
                        os: None,
                        device: None,
                        mac: None,
                    }
                })
            }
        })
        .buffer_unordered(host_concurrency)
        .collect()
        .await
}

async fn run_idle(
    targets: Vec<target::Target>,
    ports: Arc<Vec<u16>>,
    scanner_arc: Arc<idle_scan::IdleScanner>,
    zombie_port: u16,
    timeout_dur: std::time::Duration,
) -> Vec<HostResult> {
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let ports = Arc::clone(&ports);
        let scanner_arc = Arc::clone(&scanner_arc);
        let panic_target = t.clone();
        let r = tokio::task::spawn_blocking(move || {
            idle_scan::run_idle_scan(t, ports, scanner_arc, zombie_port, timeout_dur)
        })
        .await
        // spawn_blocking isolates a panic into a JoinError; degrade to a
        // reported-down host instead of re-panicking (which would abort the
        // whole scan). Same fix as the raw/connect/syn dispatchers.
        .unwrap_or_else(|_| {
            eprintln!("[!] idle scan of {} panicked — host skipped (reported down)", panic_target.ip);
            HostResult {
                target: panic_target,
                up: false,
                ports: vec![],
                elapsed: std::time::Duration::ZERO,
                os: None,
                device: None,
                mac: None,
            }
        });
        out.push(r);
    }
    out
}

async fn run_udp(
    targets: Vec<target::Target>,
    ports: Arc<Vec<u16>>,
    scanner_arc: Arc<UdpScanner>,
    timeout_dur: std::time::Duration,
    parallel: usize,
) -> Vec<HostResult> {
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let ports = Arc::clone(&ports);
        let scanner_arc = Arc::clone(&scanner_arc);
        let panic_target = t.clone();
        let r = tokio::task::spawn_blocking(move || {
            udp_scan::run_udp_scan(t, ports, scanner_arc, timeout_dur, parallel)
        })
        .await
        // As above: a panicked UDP scan of one host degrades to reported-down
        // instead of aborting the whole sweep.
        .unwrap_or_else(|_| {
            eprintln!("[!] udp scan of {} panicked — host skipped (reported down)", panic_target.ip);
            HostResult {
                target: panic_target,
                up: false,
                ports: vec![],
                elapsed: std::time::Duration::ZERO,
                os: None,
                device: None,
                mac: None,
            }
        });
        out.push(r);
    }
    out
}

/// Parse an IPv4-options spec into raw bytes for the IP header options field.
/// Accepted forms:
///   - `record-route`     → option type 7 with 39-byte buffer
///   - `timestamp`        → option type 68 with default flags
///   - `lsrr 10.0.0.1,…`  → loose source routing (option 131)
///   - `ssrr 10.0.0.1,…`  → strict source routing (option 137)
///   - hex string `0704...` (any length, will be NOP-padded to multiple of 4)
/// First existing system path for an nmap data file (`nmap-os-db` /
/// `nmap-service-probes`) across the common install locations + $HOME, so
/// RustyMap can auto-load the real GPL databases when nmap is installed.
fn find_nmap_data_file(filename: &str) -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = vec![
        format!("/usr/share/nmap/{filename}").into(),
        format!("/usr/local/share/nmap/{filename}").into(),
        format!("/opt/homebrew/share/nmap/{filename}").into(),
        format!(r"C:\Program Files (x86)\Nmap\{filename}").into(),
        format!(r"C:\Program Files\Nmap\{filename}").into(),
    ];
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let mut p = std::path::PathBuf::from(home);
        p.push(filename);
        candidates.push(p);
    }
    candidates.into_iter().find(|p| p.exists())
}

/// Parse a `--data-hex`/`--data` blob into raw payload bytes. Tolerates
/// whitespace and an optional `0x`/`0X` prefix (nmap accepts `--data
/// 0xdeadbeef`). Errors on odd length or a non-hex digit.
fn parse_data_hex(h: &str) -> Result<Vec<u8>> {
    let mut cleaned: String = h.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = cleaned.strip_prefix("0x").or_else(|| cleaned.strip_prefix("0X")) {
        cleaned = rest.to_string();
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(anyhow!("--data/--data-hex needs an even number of hex digits"));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        bytes.push(
            u8::from_str_radix(&cleaned[i..i + 2], 16)
                .map_err(|_| anyhow!("invalid hex byte at offset {}", i))?,
        );
    }
    Ok(bytes)
}

fn parse_ip_options(spec: &str) -> Result<Vec<u8>> {
    let s = spec.trim().to_lowercase();
    let mut bytes: Vec<u8> = if let Some(rest) = s.strip_prefix("lsrr ") {
        build_source_route(0x83, rest)?
    } else if let Some(rest) = s.strip_prefix("ssrr ") {
        build_source_route(0x89, rest)?
    } else if s == "record-route" || s == "rr" {
        // Type 7, length 39, pointer 4 — 9 slots of 4 bytes each
        let mut v = vec![0u8; 39];
        v[0] = 0x07;
        v[1] = 39;
        v[2] = 4;
        v
    } else if s == "timestamp" || s == "ts" {
        // Type 68, length 36, pointer 5, oflw=0/flag=0
        let mut v = vec![0u8; 36];
        v[0] = 68;
        v[1] = 36;
        v[2] = 5;
        v[3] = 0;
        v
    } else {
        // Raw hex
        let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        if !cleaned.len().is_multiple_of(2) {
            return Err(anyhow!("--ip-options hex needs even length"));
        }
        (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| anyhow!("--ip-options: invalid hex"))?
    };
    // IP header IHL is in 32-bit words — pad with NOP (0x01) to multiple of 4.
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0x01);
    }
    if bytes.len() > 40 {
        return Err(anyhow!("--ip-options: max 40 bytes (IPv4 limit)"));
    }
    Ok(bytes)
}

fn build_source_route(opt_type: u8, ip_csv: &str) -> Result<Vec<u8>> {
    let ips: Vec<std::net::Ipv4Addr> = ip_csv
        .split(',')
        .map(|s| s.trim().parse::<std::net::Ipv4Addr>())
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| anyhow!("--ip-options src-route: invalid IP ({})", e))?;
    if ips.is_empty() {
        return Err(anyhow!("--ip-options src-route needs at least one IP"));
    }
    let length = 3 + ips.len() * 4;
    if length > 40 {
        return Err(anyhow!("--ip-options src-route: too many hops (max 9)"));
    }
    let mut out = vec![0u8; length];
    out[0] = opt_type;
    out[1] = length as u8;
    out[2] = 4; // pointer to first IP
    for (i, ip) in ips.iter().enumerate() {
        let off = 3 + i * 4;
        out[off..off + 4].copy_from_slice(&ip.octets());
    }
    Ok(out)
}

fn apply_scan_type_str(args: &mut Cli, s: &str) -> Result<()> {
    args.scan_connect = false;
    args.scan_syn = false;
    args.scan_fin = false;
    args.scan_null = false;
    args.scan_xmas = false;
    args.scan_ack = false;
    args.scan_window = false;
    args.scan_maimon = false;
    args.scan_list = false;
    args.scan_udp = false;
    match s {
        "Connect" => args.scan_connect = true,
        "Syn" => args.scan_syn = true,
        "Fin" => args.scan_fin = true,
        "Null" => args.scan_null = true,
        "Xmas" => args.scan_xmas = true,
        "Ack" => args.scan_ack = true,
        "Window" => args.scan_window = true,
        "Maimon" => args.scan_maimon = true,
        "List" => return Err(anyhow!("--resume not supported for list scans (-sL)")),
        "Udp" => args.scan_udp = true,
        "Idle" => return Err(anyhow!("--resume not supported for Idle scans")),
        "IpProto" => return Err(anyhow!("--resume not supported for --sO scans")),
        other => return Err(anyhow!("unknown saved scan_type '{}'", other)),
    }
    Ok(())
}

fn build_evasion_config(args: &Cli) -> Result<evasion::EvasionConfig> {
    // Start from preset if provided, else default.
    let mut cfg = if let Some(name) = &args.evasion_preset {
        let preset = evasion::EvasionPreset::from_name(name)
            .ok_or_else(|| exit::config_err(format!("unknown --evasion preset '{}' (stealth|aggressive|paranoid|ghost)", name)))?;
        preset.to_config()
    } else {
        evasion::EvasionConfig::default()
    };

    // Explicit CLI flags override preset fields.
    if args.source_port.is_some() {
        cfg.source_port = args.source_port;
    }
    if let Some(ref d) = args.decoys {
        cfg.decoys = d
            .split(',')
            .map(|s| s.trim().parse::<std::net::Ipv4Addr>())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("invalid decoy IP: {}", e))?;
    }
    if let Some(ttl) = args.ip_ttl {
        cfg.ip_ttl = ttl;
    }
    if args.data_length > 0 {
        cfg.data_length = args.data_length;
    }
    if args.decoy_random > 0 {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        for _ in 0..args.decoy_random {
            // Random non-private RFC 6890 unicast IP, avoiding 10/8, 172.16/12,
            // 192.168/16, 127/8, 0/8, 224/4, 240/4 to look like an external decoy.
            loop {
                let a: u8 = rng.gen_range(1..=223);
                if matches!(a, 0 | 10 | 127 | 169 | 172 | 192 | 224..=255) {
                    continue;
                }
                let b: u8 = rng.gen();
                let c: u8 = rng.gen();
                let d: u8 = rng.gen_range(1..=254);
                cfg.decoys.push(std::net::Ipv4Addr::new(a, b, c, d));
                break;
            }
        }
    }
    if let Some(s) = &args.data_string {
        cfg.data_payload = s.as_bytes().to_vec();
    }
    if let Some(h) = &args.data_hex {
        cfg.data_payload = parse_data_hex(h)?;
    }
    if let Some(s) = &args.source_spoof {
        let ip: std::net::Ipv4Addr = s
            .parse()
            .map_err(|_| anyhow!("--source-ip wants an IPv4 address, got '{}'", s))?;
        // Improvement over nmap: warn (not error) if the spoofed IP is
        // not reachable from any local interface, since replies will be
        // delivered to that IP and never seen by us.
        let routable = pnet::datalink::interfaces().iter().any(|iface| {
            iface.ips.iter().any(|n| match n {
                pnet::ipnetwork::IpNetwork::V4(net) => net.contains(ip),
                _ => false,
            })
        });
        if !routable {
            eprintln!(
                "[!] -S {}: spoofed IP not in any local subnet — replies will be lost. \
                 Useful only for blind probes or decoy padding.",
                ip
            );
        }
        cfg.source_spoof_ip = Some(ip);
    }
    if let Some(spec) = &args.ip_options {
        cfg.ip_options = parse_ip_options(spec)?;
    }
    if args.fragment {
        cfg.fragment = true;
    }
    if let Some(mtu) = args.mtu {
        cfg.frag_mtu = mtu;
    }
    if args.bad_checksum {
        cfg.bad_checksum = true;
    }
    if let Some(ref name) = args.stack_profile {
        let sp = evasion::StackProfile::from_name(name).ok_or_else(|| {
            exit::config_err(format!("unknown --stack-profile '{}' (windows11|linux6|macos|freebsd|android14)", name))
        })?;
        cfg.stack_profile = sp;
        // Inherit stack's TTL if user didn't explicitly override --ip-ttl
        if args.ip_ttl.is_none() {
            cfg.ip_ttl = sp.ttl();
        }
    }
    if args.jitter_ms > 0 {
        cfg.jitter = evasion::JitterMode::Gaussian(args.jitter_ms);
    }
    if args.rotate_evasion {
        cfg.rotate = true;
    }
    if args.frag_overlap {
        cfg.frag_overlap = true;
        cfg.fragment = true; // overlap implies fragmentation
    }
    if args.frag_random_order {
        cfg.frag_random_order = true;
        cfg.fragment = true; // random order implies fragmentation
    }
    if let Some(ref s) = args.scanflags {
        let flags = evasion::parse_scanflags(s).map_err(|e| anyhow!("--scanflags: {}", e))?;
        cfg.custom_flags = Some(flags);
    }
    if args.ttl_jitter > 0 {
        cfg.ttl_jitter = args.ttl_jitter;
    }
    if args.decoy_preping {
        cfg.decoy_preping = true;
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_hex_parses_plain_and_0x() {
        assert_eq!(parse_data_hex("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(parse_data_hex("0xDEADBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(parse_data_hex("de ad be ef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(parse_data_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn data_hex_rejects_bad_input() {
        assert!(parse_data_hex("abc").is_err()); // odd length
        assert!(parse_data_hex("zz").is_err()); // non-hex
    }

    #[test]
    fn data_alias_parses_like_data_hex() {
        // nmap-compatible `--data` resolves to the same field as `--data-hex`.
        use clap::Parser;
        let a = crate::cli::Cli::try_parse_from(["rustymap", "--data", "0xcafe", "127.0.0.1"]).unwrap();
        assert_eq!(a.data_hex.as_deref(), Some("0xcafe"));
        let b = crate::cli::Cli::try_parse_from(["rustymap", "--data-hex", "cafe", "127.0.0.1"]).unwrap();
        assert_eq!(b.data_hex.as_deref(), Some("cafe"));
    }

    #[tokio::test]
    async fn isolate_host_catches_panic_and_reports_down() {
        // Phase 4: a panicking host future must degrade to a reported-down
        // host (so the sweep continues), and a normal result must pass through.
        async fn boom() -> HostResult {
            panic!("parser blew up")
        }
        let t = crate::target::Target {
            ip: "10.1.2.3".parse().unwrap(),
            hostname: None,
            zone: None,
        };
        let downed = isolate_host(t.clone(), boom()).await;
        assert!(!downed.up);
        assert_eq!(downed.target.ip.to_string(), "10.1.2.3");

        let passthrough = isolate_host(t.clone(), async move {
            HostResult {
                target: t,
                up: true,
                ports: vec![],
                elapsed: std::time::Duration::ZERO,
                os: None,
                device: None,
                mac: None,
            }
        })
        .await;
        assert!(passthrough.up);
    }
}
