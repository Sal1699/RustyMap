use clap::{Parser, ValueEnum};
use clap_complete::Shell;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "rustymap",
    version,
    about = "RustyMap - Rust port of nmap (+ TLS/JARM, web-scan, CVE, scripting, MSF)",
    long_about = "RustyMap is a feature-complete network scanner in Rust: an nmap-compatible \
                  port (SYN/connect/UDP/stealth/idle scans, service + OS detection, \
                  nmap-compatible output) plus TLS/JARM analysis, web-scan, CVE correlation, \
                  Rhai scripting and Metasploit integration.\n\
                  \n\
                  QUICK START\n\
                  \x20 rustymap 192.168.1.0/24                 discover + scan top-1000 ports\n\
                  \x20 rustymap --sS --sV -O 10.0.0.5          SYN scan + service/OS detection\n\
                  \x20 rustymap --sn 10.0.0.0/24               ping sweep (host discovery only)\n\
                  \x20 rustymap --profile homelab-discover 10.0.0.0/24   curated preset\n\
                  \n\
                  FLAG SYNTAX: scan-type and detection flags use the DOUBLE-dash long form \
                  (--sS --sT --sU --sV --sn --Pn --oN --oX ...). Only a few have short forms \
                  (-p -A -O -F -v -D -f -S -e -n -t -d -b -r).\n\
                  \n\
                  See `rustymap --guide` for the grouped reference with examples, and \
                  `rustymap --examples` for task recipes. Raw scans (--sS/--sU/-O) need root \
                  on Linux or Npcap on Windows. Exit codes: 0 clean / 1 findings / 2 scan \
                  error / 3 config error / 130 interrupted."
)]
pub struct Cli {
    /// Target specification: IP, hostname, CIDR (10.0.0.0/24), range (10.0.0.1-50)
    #[arg(num_args = 0..)]
    pub targets: Vec<String>,

    /// Port specification: 22, 1-1000, 22,80,443, or - for 1-65535.
    /// Unset (None) means "no explicit -p" → the default top-1000-by-frequency
    /// scan; an explicit `-p 1-1000` scans ports 1-1000 sequentially. (v0.82.1:
    /// was a `String` defaulting to "1-1000", which made an explicit
    /// `-p 1-1000` indistinguishable from the default.)
    #[arg(short = 'p', long = "ports")]
    pub ports: Option<String>,

    /// Scan all 65535 ports (shortcut for -p-)
    #[arg(long = "all-ports")]
    pub all_ports: bool,

    /// Fast scan — alias for --top-ports 100
    #[arg(short = 'F', long = "fast")]
    pub fast: bool,

    /// Don't randomize port order (overrides --randomize-ports)
    #[arg(short = 'r', long = "no-randomize-ports")]
    pub no_randomize_ports: bool,

    /// Exclude these ports (numbers, ranges, or service names: ssh,rdp,smb,…)
    #[arg(long = "exclude-ports", value_name = "SPEC")]
    pub exclude_ports: Option<String>,

    /// Service detection aggressiveness (0=light, 9=all probes; default 5).
    /// Below 7 the TLS deep-probe is skipped, halving scan time on TLS ports.
    #[arg(long = "version-intensity", value_name = "0-9", default_value_t = 5,
          value_parser = clap::value_parser!(u8).range(0..=9))]
    pub version_intensity: u8,

    /// ARP discovery on LAN (auto-used when target is in same subnet)
    #[arg(long = "PR")]
    pub ping_arp: bool,

    /// TCP SYN ping for host discovery (optional comma port list)
    #[arg(long = "PS", value_name = "PORTS")]
    pub ping_syn: Option<String>,

    /// TCP ACK ping for host discovery (optional comma port list)
    #[arg(long = "PA", value_name = "PORTS")]
    pub ping_ack: Option<String>,

    /// UDP ping for host discovery (optional comma port list)
    #[arg(long = "PU", value_name = "PORTS")]
    pub ping_udp: Option<String>,

    /// TCP connect scan (no privileges required)
    #[arg(long = "sT", group = "scan_type")]
    pub scan_connect: bool,

    /// TCP SYN (half-open) scan — raw socket, requires root/admin
    #[arg(long = "sS", group = "scan_type")]
    pub scan_syn: bool,

    /// TCP FIN scan. Mutually exclusive with other scan types (only one
    /// scan strategy runs per invocation — for multiple, run rustymap
    /// twice with different flags).
    #[arg(long = "sF", group = "scan_type")]
    pub scan_fin: bool,

    /// TCP NULL scan. Mutually exclusive with other scan types.
    #[arg(long = "sN", group = "scan_type")]
    pub scan_null: bool,

    /// TCP Xmas scan. Mutually exclusive with other scan types.
    #[arg(long = "sX", group = "scan_type")]
    pub scan_xmas: bool,

    /// TCP ACK scan (firewall mapping)
    #[arg(long = "sA", group = "scan_type")]
    pub scan_ack: bool,

    /// TCP Window scan — like ACK but examines RST window value
    #[arg(long = "sW", group = "scan_type")]
    pub scan_window: bool,

    /// TCP Maimon scan — FIN+ACK probe (BSD-derived stacks)
    #[arg(long = "sM", group = "scan_type")]
    pub scan_maimon: bool,

    /// List scan — resolve targets (with PTR/AAAA) and exit, no probing
    #[arg(long = "sL", group = "scan_type")]
    pub scan_list: bool,

    /// UDP scan
    #[arg(long = "sU", group = "scan_type")]
    pub scan_udp: bool,

    /// SCTP INIT scan — `-sY` in nmap. Sends a chunk-1 INIT and
    /// classifies INIT-ACK→open / ABORT→closed / no reply→filtered.
    /// Requires raw IP (root/CAP_NET_RAW or Npcap).
    #[arg(long = "sY", group = "scan_type")]
    pub scan_sctp_init: bool,

    /// SCTP COOKIE-ECHO scan — `-sZ` in nmap. Useful past stateless
    /// firewalls that pass the chunk through; ABORT→closed.
    #[arg(long = "sZ", group = "scan_type")]
    pub scan_sctp_cookie: bool,

    /// FTP bounce scan (`-b`): scan the positional target(s) THROUGH a relay
    /// FTP server's PORT command. Spec: `[user:pass@]ftp-host[:port]`
    /// (default anonymous / 21). Most modern servers refuse cross-host PORT
    /// (good); this flags misconfigured, bounce-capable relays.
    #[arg(short = 'b', long = "ftp-bounce", value_name = "RELAY")]
    pub ftp_bounce: Option<String>,

    /// QUIC / HTTP-3 detection scan: probe the target's UDP port(s) with a
    /// QUIC Version-Negotiation trigger and enumerate supported QUIC
    /// versions. Uses `-p` (default 443 when only TCP ports were given).
    #[arg(long = "quic")]
    pub quic: bool,

    /// Web attack-surface scan: for each open HTTP(S) port, grade security
    /// headers (A–F), detect WAF/CDN, and probe curated sensitive paths
    /// (.env, .git, Actuator, Swagger, backups, metrics…). No privileges.
    #[arg(long = "web-scan")]
    pub web_scan: bool,

    /// HTTPS/TLS deep scan: TLS version-support matrix (1.0–1.3), ALPN
    /// (HTTP/2·HTTP/1.1) negotiation, and HSTS analysis per TLS port.
    #[arg(long = "tls-scan")]
    pub tls_scan: bool,

    /// IPv6 /64 sweep: a full /64 is unscannable (2^64), so probe the
    /// common manually-assigned IIDs (::1, ::53, ::80, ::443, vanity…) via
    /// TCP connect and report live hosts with their address intel.
    #[arg(long = "ipv6-sweep", value_name = "PREFIX")]
    pub ipv6_sweep: Option<String>,

    /// SCTP INIT ping for host discovery — `-PY` in nmap.
    #[arg(long = "PY", value_name = "PORT", default_value = "")]
    pub ping_sctp: String,

    /// ICMP Address Mask ping (type 17) — `-PM` in nmap.
    #[arg(long = "PM")]
    pub ping_netmask: bool,

    /// IP-protocol ping — `-PO PROTO` in nmap. Sends a bare IP
    /// packet with the requested protocol number; any reply (or
    /// proto-unreachable ICMP) confirms the host is up. Common
    /// values: 1 (ICMP), 17 (UDP), 132 (SCTP), 47 (GRE).
    #[arg(long = "PO", value_name = "PROTO")]
    pub ping_proto: Option<u8>,

    /// [ALPHA — requires --experimental-confirm] IPv6 OS fingerprint
    /// (best-effort). Probes a single port and classifies into Windows /
    /// Unix-like / network-gear / unknown. Confidence capped at 70% —
    /// IPv6 fingerprinting has fewer signals than v4 stack-fp.
    #[arg(long = "os-fp-v6", value_name = "HOST")]
    pub os_fp_v6: Option<String>,

    /// Probe port for --os-fp-v6 (default 80)
    #[arg(long = "os-fp-v6-port", default_value_t = 80)]
    pub os_fp_v6_port: u16,

    /// Checkpoint scan progress to FILE.state every N targets so the
    /// run can be resumed after interruption.
    #[arg(long = "checkpoint", value_name = "FILE.state")]
    pub checkpoint: Option<String>,

    /// Resume an interrupted scan from a checkpoint file written by
    /// --checkpoint. Skips targets already completed and continues
    /// with the rest.
    #[arg(long = "resume-from", value_name = "FILE.state")]
    pub resume_from: Option<String>,

    /// Embed an XSL stylesheet PI in --oX output so opening the file
    /// in a browser renders the report.
    #[arg(long = "stylesheet", value_name = "URL")]
    pub stylesheet: Option<String>,

    /// Generate N random *public* IPv4 targets for measurement scans.
    /// Skips RFC 1918 / 5735 / 6598 / 6890 reserved ranges. Refuses
    /// to run without --internet-consent.
    #[arg(long = "iR", value_name = "N", default_value_t = 0)]
    pub random_targets: usize,

    /// Confirms authorisation for `--iR` random Internet scanning.
    /// Required by the safety gate.
    #[arg(long = "internet-consent")]
    pub internet_consent: bool,

    /// SNMP v1 enumeration: tries common community strings against
    /// UDP/161 and fetches MIB-2 system OIDs on the first match.
    #[arg(long = "snmp-enum", value_name = "HOST")]
    pub snmp_enum: Option<String>,

    /// Additional community strings for --snmp-enum (comma-separated).
    /// Curated defaults (public, private, cisco, …) are always tried.
    #[arg(long = "snmp-community", value_name = "CSV")]
    pub snmp_community: Option<String>,

    /// NetBIOS Name Service NBSTAT query (UDP/137). Returns the
    /// remote name table + MAC address + role flags.
    #[arg(long = "nbt-enum", value_name = "HOST")]
    pub nbt_enum: Option<String>,

    /// LDAP anonymous bind + rootDSE enumeration. Default port 389.
    #[arg(long = "ldap-enum", value_name = "HOST")]
    pub ldap_enum: Option<String>,

    /// LDAP port override (default 389; use 636 for LDAPS).
    #[arg(long = "ldap-port", default_value_t = 389)]
    pub ldap_port: u16,

    /// RPC portmap dump (`-sR` in nmap). TCP/UDP 111 — enumerates
    /// every registered RPC program (NFS, mountd, nlockmgr, …).
    #[arg(long = "sR", value_name = "HOST")]
    pub rpc_dump: Option<String>,

    /// Use UDP/111 for --sR instead of TCP/111.
    #[arg(long = "rpc-udp")]
    pub rpc_udp: bool,

    /// SMB pre-auth deep enum via NTLMSSP CHALLENGE. Pulls NetBIOS
    /// + DNS hostname / domain / forest + OS version. No credentials.
    #[arg(long = "smb-deep", value_name = "HOST")]
    pub smb_deep: Option<String>,

    /// CMS fingerprint (WordPress / Joomla / Drupal). Pulls a version
    /// when the install leaves a recognisable marker (meta-generator,
    /// readme.html, CHANGELOG.txt, manifests).
    #[arg(long = "cms-detect", value_name = "URL")]
    pub cms_detect: Option<String>,

    /// HTTP method enumeration: OPTIONS + probe of PUT/DELETE/MOVE/
    /// COPY/MKCOL/PROPFIND/TRACE/PATCH against a non-existent path.
    /// Flags PUT-accepted as critical.
    #[arg(long = "http-methods", value_name = "URL")]
    pub http_methods: Option<String>,

    /// Shellshock probe (CVE-2014-6271). Sends an exploit payload in
    /// header positions a bash-CGI host would pass through, scans
    /// common CGI paths, looks for token echo in the response.
    #[arg(long = "shellshock", value_name = "URL")]
    pub shellshock: Option<String>,

    /// WebDAV probe: PROPFIND + Allow/DAV header parse. Flags IIS 6.0
    /// (CVE-2017-7269) and anonymous-writable shares.
    #[arg(long = "webdav-probe", value_name = "URL")]
    pub webdav_probe: Option<String>,

    /// Deep CSP/CORS audit: unsafe-inline / unsafe-eval / wildcards /
    /// missing directives in CSP, Origin reflection with credentials
    /// in CORS.
    #[arg(long = "csp-cors", value_name = "URL")]
    pub csp_cors: Option<String>,

    /// SMB MS17-010 / EternalBlue vulnerability indicator. Trans2
    /// session-setup probe — STATUS_INSUFF_SERVER_RESOURCES =
    /// vulnerable, STATUS_NOT_IMPLEMENTED = patched.
    #[arg(long = "vuln-ms17-010", value_name = "HOST")]
    pub vuln_ms17_010: Option<String>,

    /// TLS ChangeCipherSpec injection (CVE-2014-0224). Vulnerable
    /// openssl < 1.0.1h accepts an early CCS record.
    #[arg(long = "vuln-ssl-ccs", value_name = "HOST")]
    pub vuln_ssl_ccs: Option<String>,

    /// Logjam check — TLS DH parameter audit (CVE-2015-4000).
    /// Tries export-DHE first; if rejected, captures DH prime length
    /// and classifies < 1024 bits as critical.
    #[arg(long = "vuln-ssl-dh", value_name = "HOST")]
    pub vuln_ssl_dh: Option<String>,

    /// Probe port for --vuln-ssl-* checks (default 443).
    #[arg(long = "vuln-ssl-port", default_value_t = 443)]
    pub vuln_ssl_port: u16,

    /// Compromised-pubkey lookup. SHA-256 of the leaf cert's SPKI vs
    /// embedded DB + ~/.cache/rustymap/known_keys.txt.
    #[arg(long = "vuln-known-key", value_name = "HOST")]
    pub vuln_known_key: Option<String>,

    /// Version → CVE matcher against the local NVD cache. Pass either
    /// a banner ("openssh 7.4p1") or "PRODUCT:VERSION".
    #[arg(long = "cve-for", value_name = "BANNER")]
    pub cve_for: Option<String>,

    /// Result cap for --cve-for (default 25).
    #[arg(long = "cve-for-limit", default_value_t = 25)]
    pub cve_for_limit: usize,

    /// DHCP DISCOVER broadcast — harvest DHCP server offers (rogue
    /// server check + DHCP option inventory).
    #[arg(long = "dhcp-discover")]
    pub dhcp_discover: bool,

    /// mDNS multicast discovery (224.0.0.251:5353). Sends a PTR
    /// query for `_services._dns-sd._udp.local`; collects responses
    /// from every Bonjour/Avahi/strict responder on the LAN.
    #[arg(long = "mdns-discover")]
    pub mdns_discover: bool,

    /// LLMNR multicast probe (224.0.0.252:5355). Asks for a bogus
    /// name; anything that answers is poisoning-vulnerable.
    #[arg(long = "llmnr-probe")]
    pub llmnr_probe: bool,

    /// Override the probe name for --llmnr-probe (default a
    /// deliberately unique sentinel).
    #[arg(long = "llmnr-probe-name", default_value = "rustymap-LLMNR-probe")]
    pub llmnr_probe_name: String,

    /// WS-Discovery probe (239.255.255.250:3702). Enumerates Windows
    /// hosts and modern printers/cameras on the segment.
    #[arg(long = "wsdd-probe")]
    pub wsdd_probe: bool,

    /// NetBIOS Name Service broadcast sweep (UDP/137 to 255.255.255.255).
    #[arg(long = "nbt-broadcast")]
    pub nbt_broadcast: bool,

    /// Seconds to wait for replies on broadcast/multicast discovery
    /// (default 3).
    #[arg(long = "discover-wait", default_value_t = 3u64)]
    pub discover_wait_secs: u64,

    /// Print top-N OS candidates with confidence percentages
    /// alongside the primary OS guess (nmap-style `--osscan-guess`).
    #[arg(long = "osscan-guess", default_value_t = 0)]
    pub osscan_guess_top: usize,

    /// Emit CPE 2.3 strings alongside the OS guess.
    #[arg(long = "cpe-out")]
    pub cpe_out: bool,

    /// [ALPHA — requires --experimental-confirm] Generate a community
    /// OS-DB submission pack for HOST, using LABEL as the human-readable
    /// fingerprint name. Output goes to stdout, or to --osdb-submit-out FILE.
    #[arg(long = "osdb-submit", value_name = "HOST:LABEL")]
    pub osdb_submit: Option<String>,

    /// Write --osdb-submit pack to file.
    #[arg(long = "osdb-submit-out", value_name = "FILE")]
    pub osdb_submit_out: Option<String>,

    /// Multi-port IPv6 OS fingerprint — probes the listed ports and
    /// combines signals (confidence ceiling 85% when ≥2 ports agree).
    #[arg(long = "os-fp-v6-multi", value_name = "HOST")]
    pub os_fp_v6_multi: Option<String>,

    /// Ports for --os-fp-v6-multi (default 22,80,443).
    #[arg(long = "os-fp-v6-ports", default_value = "22,80,443")]
    pub os_fp_v6_ports: String,

    /// Metasploit msfrpcd endpoint (e.g. https://127.0.0.1:55553/api/1.0).
    #[arg(long = "msf-url", value_name = "URL")]
    pub msf_url: Option<String>,

    /// MSF username (for auth.login). Use --msf-token to skip.
    #[arg(long = "msf-user", value_name = "USER")]
    pub msf_user: Option<String>,

    /// MSF password (for auth.login). Use --msf-token to skip.
    #[arg(long = "msf-pass", value_name = "PASS")]
    pub msf_pass: Option<String>,

    /// Pre-issued permanent token (skip auth.login).
    #[arg(long = "msf-token", value_name = "TOKEN")]
    pub msf_token: Option<String>,

    /// Accept invalid msfrpcd TLS certificates.
    #[arg(long = "msf-insecure")]
    pub msf_insecure: bool,

    /// Test the MSF connection (calls core.version) and exit.
    #[arg(long = "msf-ping")]
    pub msf_ping: bool,

    /// Import the most recent scan into MSF workspace NAME via
    /// db.report_host / db.report_service / db.report_vuln.
    #[arg(long = "msf-import", value_name = "WORKSPACE")]
    pub msf_import: Option<String>,

    /// Look up MSF modules matching a CVE id (read-only module.search).
    #[arg(long = "msf-suggest-cve", value_name = "CVE")]
    pub msf_suggest_cve: Option<String>,

    /// After the scan, look up MSF modules for EVERY CVE correlated on the
    /// targets and print pre-filled RHOSTS fire lines (read-only module.search,
    /// never fires). Needs --msf-url (+ --msf-user/--msf-pass or --msf-token).
    #[arg(long = "msf-suggest")]
    pub msf_suggest: bool,

    /// Fire an MSF module. Requires --msf-fire-confirm + stdin prompt.
    /// Auxiliary-only by default; --msf-fire-exploits opts in to
    /// exploit-class modules.
    #[arg(long = "msf-fire", value_name = "MODULE")]
    pub msf_fire: Option<String>,

    /// Required safety flag — without it --msf-fire is rejected.
    #[arg(long = "msf-fire-confirm")]
    pub msf_fire_confirm: bool,

    /// Promote --msf-fire to allow `exploit` modules (default
    /// `auxiliary` only).
    #[arg(long = "msf-fire-exploits")]
    pub msf_fire_exploits: bool,

    /// Allow `manual` / `low` rank modules with --msf-fire.
    #[arg(long = "msf-fire-allow-low")]
    pub msf_fire_allow_low: bool,

    /// Datastore option KEY=VALUE for --msf-fire (repeatable).
    #[arg(long = "msf-fire-opt", value_name = "KEY=VALUE")]
    pub msf_fire_opt: Vec<String>,

    /// Credential bruteforce protocol — one of:
    /// ftp | http-basic | http-form | telnet | smtp | pop3 | imap | snmp
    #[arg(long = "brute-protocol", value_name = "PROTO")]
    pub brute_protocol: Option<String>,

    /// Target HOST[:PORT] for --brute-protocol. Port defaults to the
    /// protocol's well-known value.
    #[arg(long = "brute-target", value_name = "HOST[:PORT]")]
    pub brute_target: Option<String>,

    /// Username list file (one per line). Ignored when
    /// --brute-default-creds-only is set.
    #[arg(long = "brute-userlist", value_name = "FILE")]
    pub brute_userlist: Option<String>,

    /// Password list file (one per line).
    #[arg(long = "brute-passlist", value_name = "FILE")]
    pub brute_passlist: Option<String>,

    /// File of "user:pass" pairs (one per line).
    #[arg(long = "brute-userpass", value_name = "FILE")]
    pub brute_userpass: Option<String>,

    /// Single test pair "user:pass" — useful for verifying a known
    /// credential without writing a wordlist file.
    #[arg(long = "brute-pair", value_name = "USER:PASS")]
    pub brute_pair: Option<String>,

    /// Attempts per second (default 1).
    #[arg(long = "brute-rate", default_value_t = 1u32)]
    pub brute_rate: u32,

    /// Hard cap on total attempts (default 1000).
    #[arg(long = "brute-max-tries", default_value_t = 1000)]
    pub brute_max_tries: usize,

    /// Stop at the first successful pair (default on).
    #[arg(long = "brute-stop-on-success", default_value_t = true)]
    pub brute_stop_on_success: bool,

    /// Use the ~120-pair curated vendor-default list and skip the
    /// --brute-confirm-authorized gate.
    #[arg(long = "brute-default-creds-only")]
    pub brute_default_creds_only: bool,

    /// Mandatory consent flag for any bruteforce mode beyond
    /// --brute-default-creds-only.
    #[arg(long = "brute-confirm-authorized")]
    pub brute_confirm_authorized: bool,

    /// Acknowledge running Alpha-tier features (see `--guide` maturity matrix
    /// for the list). Without this flag, Alpha features refuse to run.
    #[arg(long = "experimental-confirm")]
    pub experimental_confirm: bool,

    /// HTTP-form spec for --brute-protocol http-form:
    /// `url=URL,user=FIELD,pass=FIELD,fail=MARKER`
    #[arg(long = "brute-form-spec", value_name = "SPEC")]
    pub brute_form_spec: Option<String>,

    /// HTTP URL for --brute-protocol http-basic.
    #[arg(long = "brute-http-url", value_name = "URL")]
    pub brute_http_url: Option<String>,

    /// [ALPHA — requires --experimental-confirm] Idle (zombie) scan —
    /// spoofs probes via a zombie with incremental IP ID. Requires
    /// root/admin AND a zombie host with predictable IPID; modern OSes
    /// use randomized IPID so most zombies don't actually work.
    #[arg(long = "sI", value_name = "ZOMBIE[:PORT]", group = "scan_type")]
    pub scan_idle: Option<String>,

    /// Skip host discovery, scan all hosts as if up
    #[arg(long = "Pn")]
    pub skip_discovery: bool,

    /// Force host discovery before an ACK/Window/Maimon scan. By default
    /// those scans imply -Pn since the whole point is bypassing
    /// stateful firewalls that also drop discovery probes.
    #[arg(long = "discover-on-ack")]
    pub discover_on_ack: bool,

    /// Ping scan only (no port scan)
    #[arg(long = "sn")]
    pub ping_only: bool,

    /// ICMP echo ping for host discovery (raw, requires root/admin)
    #[arg(long = "PE")]
    pub ping_icmp: bool,

    /// Timing template 0-5 (0=paranoid, 5=insane)
    #[arg(short = 't', long = "timing", default_value_t = 3,
          value_parser = clap::value_parser!(u8).range(0..=5))]
    pub timing: u8,

    /// Max parallel connections
    #[arg(long = "max-parallel", default_value_t = 500)]
    pub max_parallel: usize,

    /// Max simultaneous in-flight host groups (nmap-style
    /// `--max-hostgroup`). Caps the batch size below `--max-parallel`
    /// when you want a slower ramp on big target lists. 0 = use
    /// `--max-parallel` as the cap.
    #[arg(long = "max-hostgroup", default_value_t = 0)]
    pub max_hostgroup: usize,

    /// [opt-in] Scan this many HOSTS concurrently on a connect-scan sweep
    /// (overrides the automatic 1→16 host concurrency). A single GLOBAL fd
    /// budget (= --max-parallel) is shared across them, so total in-flight
    /// connects stay under the OS limit regardless of how many hosts run at
    /// once. 0 = automatic (default behaviour, unchanged). Needs lab tuning.
    #[arg(long = "host-parallel", default_value_t = 0)]
    pub host_parallel: usize,

    /// Connection timeout in milliseconds
    #[arg(long = "timeout", default_value_t = 1500)]
    pub timeout_ms: u64,

    /// Verbose output (-v, -vv)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Debug output level (-d, -dd, -ddd). Tagged by category: [net]/[probe]/[parse]/[scan]
    #[arg(short = 'd', long = "debug", action = clap::ArgAction::Count)]
    pub debug: u8,

    /// Trace rhai script execution as JSON Lines (pipe into jq for filtering)
    #[arg(long = "script-trace")]
    pub script_trace: bool,

    /// Print per-script network statistics (requests, bytes, time, per-port
    /// totals) at the end of the scan — profiling the script phase.
    #[arg(long = "script-stats")]
    pub script_stats: bool,

    /// Disable the script perimeter check (DANGEROUS): scripts may contact any
    /// host, not just the target under exam. Only for trusted --script code.
    #[arg(long = "script-unsafe-scope")]
    pub script_unsafe_scope: bool,

    /// Per-script wall-clock timeout in seconds (default 30). A script that
    /// exceeds it is terminated; the rest keep running.
    #[arg(long = "script-timeout", default_value_t = 30)]
    pub script_timeout: u64,

    /// Max scripts running at once (0 = auto: min(CPUs*4, 32)). 1 = sequential.
    #[arg(long = "script-concurrency", default_value_t = 0)]
    pub script_concurrency: usize,

    /// Load declarative signatures (*.toml, recursive) from a directory, in
    /// addition to the built-ins. Evaluated like scripts (Fase 2).
    #[arg(long = "signatures", value_name = "DIR")]
    pub signatures: Option<String>,

    /// Append to output files instead of overwriting
    #[arg(long = "append-output")]
    pub append_output: bool,

    /// Retry filtered/no-response ports up to N times before giving up.
    /// Default 2 — a single-shot connect (0) misses slow/proxied ports such
    /// as VirtualBox-Slirp-forwarded services (lab bug B12). Pass 0 for the
    /// fastest, most aggressive scan.
    #[arg(long = "max-retries", default_value_t = 2u8)]
    pub max_retries: u8,

    /// Opt-in fast raw engine (Fase 30): burst-send + async poll-collect for
    /// the --sS/--sA/--sW/--sF/--sN/--sX/--sM raw scans (on Linux a sendmmsg(2)
    /// batch) with a congestion window (Fase 31). Faster on sweeps and SYN
    /// ranges; opt-in pending the full-port re-validation before it becomes
    /// default.
    #[arg(long = "fast-engine")]
    pub fast_engine: bool,

    /// Force the legacy per-probe raw engine (the current default). Wins over
    /// --fast-engine if both are given; the explicit opt-out once the fast
    /// engine is promoted to default.
    #[arg(long = "legacy-engine")]
    pub legacy_engine: bool,

    /// IP protocol scan — discover which IP protocols (TCP/UDP/ICMP/GRE/…) the target supports
    #[arg(long = "sO", group = "scan_type")]
    pub scan_ipproto: bool,

    /// Spoof source IP on raw scans (warn if IP is not locally reachable)
    #[arg(short = 'S', long = "source-ip", value_name = "IP")]
    pub source_spoof: Option<String>,

    /// IPv4 options: record-route | timestamp | lsrr IP1,IP2,... | ssrr IP1,... | hex 070C04...
    #[arg(long = "ip-options", value_name = "SPEC")]
    pub ip_options: Option<String>,

    /// Light service-version probing (alias for --version-intensity 2)
    #[arg(long = "version-light", conflicts_with = "version_all")]
    pub version_light: bool,

    /// All service-version probes including TLS handshake (alias for --version-intensity 9)
    #[arg(long = "version-all", conflicts_with = "version_light")]
    pub version_all: bool,

    /// ICMP timestamp ping (type 13) — useful when ICMP echo is filtered
    #[arg(long = "PP")]
    pub ping_timestamp: bool,

    /// Bind scan to a specific network interface
    #[arg(short = 'e', long = "iface-scan", value_name = "IFACE")]
    pub iface_scan: Option<String>,

    /// Read --script-arg pairs from FILE (one key=val per line, # comments ok)
    #[arg(long = "script-args-file", value_name = "FILE")]
    pub script_args_file: Option<String>,

    /// Only run -O on hosts with at least one open or closed port (skip silent hosts)
    #[arg(long = "osscan-limit")]
    pub osscan_limit: bool,

    /// Cap adaptive scan delay growth at MS milliseconds
    #[arg(long = "max-scan-delay", default_value_t = 0u64)]
    pub max_scan_delay_ms: u64,

    /// Tunnel TCP-connect probes through proxies (socks5://host:port,http://host:port,…)
    #[arg(long = "proxies", value_name = "URLS")]
    pub proxies: Option<String>,

    /// Spoof MAC address. Accepts XX:XX:XX:XX:XX:XX or vendor name (vmware|apple|samsung|cisco|random)
    #[arg(long = "spoof-mac", value_name = "MAC|VENDOR")]
    pub spoof_mac: Option<String>,

    /// Load nmap's nmap-os-db file (GPLv2 — keep on user disk, parsed at runtime)
    #[arg(long = "nmap-os-db", value_name = "FILE")]
    pub nmap_os_db: Option<String>,

    /// Load nmap's nmap-service-probes file (parses `match` lines as extra detection rules)
    #[arg(long = "nmap-service-probes", value_name = "FILE")]
    pub nmap_service_probes: Option<String>,

    /// Write normal output to file
    #[arg(long = "oN")]
    pub output_normal: Option<String>,

    /// Write grepable output to file
    #[arg(long = "oG")]
    pub output_grepable: Option<String>,

    /// Write JSON output to file (schema v1)
    #[arg(long = "oJ")]
    pub output_json: Option<String>,

    /// JSON-lines output (one compact JSON object per host, ndjson) to FILE —
    /// stream-friendly for jq / log pipelines (Fase 36).
    #[arg(long = "oJL")]
    pub output_jsonl: Option<String>,

    /// SQLite database path for persistent scan history. Default: ./rustymap.db
    /// if one already exists, else a per-user data dir (e.g. ~/.local/share/rustymap)
    #[arg(long = "db")]
    pub db_path: Option<String>,

    /// Disable writing to SQLite (by default scans are persisted)
    #[arg(long = "no-db")]
    pub no_db: bool,

    /// Show diff against previous scan of each host (requires --db)
    #[arg(long = "diff")]
    pub show_diff: bool,

    /// JSONL audit log path (records all actions with timestamps)
    #[arg(long = "audit-log")]
    pub audit_log: Option<String>,

    /// Add tag to ip (format: ip=tag or ip:port=tag), can repeat
    #[arg(long = "tag", value_name = "SPEC")]
    pub add_tags: Vec<String>,

    /// List all tags stored in db and exit
    #[arg(long = "list-tags")]
    pub list_tags: bool,

    /// Filter --list-tags by IP
    #[arg(long = "tag-ip")]
    pub tag_ip: Option<String>,

    /// Disable colored output
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Force colored output even when stdout is piped or NO_COLOR/CI is set
    #[arg(long = "color")]
    pub color: bool,

    /// Console output style: rich (professional, descriptive — default) or
    /// terse (compact nmap-like table). Machine formats (--oN/--oG/--oJ/--oX)
    /// are unaffected.
    #[arg(long = "output-style", value_name = "STYLE", default_value = "rich")]
    pub output_style: String,

    /// Stampa la guida estesa con esempi e categorie
    #[arg(long = "guide")]
    pub guide: bool,

    /// Run an internal no-privilege smoke test (spawns common commands
    /// against 127.0.0.1 and checks none crash), then exit
    #[arg(long = "self-test")]
    pub self_test: bool,

    /// Never do DNS resolution
    #[arg(short = 'n', long = "no-dns")]
    pub no_dns: bool,

    /// Scan a named host even if it resolves to loopback. Default: refuse — a
    /// DNS catch-all / typo must not silently scan localhost (lab bug 0.B)
    #[arg(long = "scan-loopback")]
    pub scan_loopback: bool,

    /// Enable adaptive rate limiting (auto-tune concurrency based on timeouts)
    #[arg(long = "adaptive")]
    pub adaptive: bool,

    /// Probe open ports for service/version info (banner grab + active probes)
    #[arg(long = "sV")]
    pub service_version: bool,

    /// Enable OS fingerprinting (TTL + port/banner heuristics)
    #[arg(short = 'O', long = "os")]
    pub os_fingerprint: bool,

    /// Run Rhai scripts from path (file or directory of *.rhai)
    #[arg(long = "script")]
    pub script_path: Option<String>,

    /// CVE DB JSON file to correlate against -sV results
    #[arg(long = "cve-db")]
    pub cve_db: Option<String>,

    /// Randomize port scan order (evasion)
    #[arg(long = "randomize-ports")]
    pub randomize_ports: bool,

    /// Delay in milliseconds between probes per host (evasion)
    #[arg(long = "scan-delay", default_value_t = 0)]
    pub scan_delay_ms: u64,

    /// Comma-separated decoy source IPs for raw scans (e.g. 10.0.0.5,10.0.0.6)
    #[arg(short = 'D', long = "decoys")]
    pub decoys: Option<String>,

    /// Fixed source port for raw scans (evasion, e.g. 53, 80, 88)
    #[arg(long = "source-port")]
    pub source_port: Option<u16>,

    /// Custom IP TTL for raw scan probes (default 64). `--ttl` is a
    /// nmap-style alias.
    #[arg(long = "ip-ttl", visible_alias = "ttl")]
    pub ip_ttl: Option<u8>,

    /// Per-probe TTL jitter (±N). Randomizes IP TTL on every probe.
    #[arg(long = "ttl-jitter", default_value_t = 0)]
    pub ttl_jitter: u8,

    /// Before sending decoys, warm the firewall with benign SYNs from each decoy to 80/443.
    #[arg(long = "decoy-preping")]
    pub decoy_preping: bool,

    /// Append N random bytes to probe packets (evasion)
    #[arg(long = "data-length", default_value_t = 0)]
    pub data_length: usize,

    /// Fragment probe packets into tiny IP fragments (evasion)
    #[arg(short = 'f', long = "fragment")]
    pub fragment: bool,

    /// MTU for fragment size in bytes (default 8, must be multiple of 8)
    #[arg(long = "mtu")]
    pub mtu: Option<u16>,

    /// Send probes with bad TCP checksum (detect stateful firewalls/IDS)
    #[arg(long = "badsum")]
    pub bad_checksum: bool,

    /// Evasion preset: stealth, aggressive, paranoid
    #[arg(long = "evasion")]
    pub evasion_preset: Option<String>,

    /// TCP/IP stack fingerprint profile (windows11, linux6, macos, freebsd, android14)
    #[arg(long = "stack-profile")]
    pub stack_profile: Option<String>,

    /// Custom TCP flags (hex: 0x02, names: SYN,FIN,ECE,CWR)
    #[arg(long = "scanflags")]
    pub scanflags: Option<String>,

    /// Jitter between probes in ms (gaussian distribution)
    #[arg(long = "jitter", default_value_t = 0)]
    pub jitter_ms: u64,

    /// Rotate evasion parameters per probe (TTL, source port, padding)
    #[arg(long = "rotate-evasion")]
    pub rotate_evasion: bool,

    /// Use overlapping IP fragments (advanced evasion, technique 2)
    #[arg(long = "frag-overlap")]
    pub frag_overlap: bool,

    /// Emit IP fragments in random order (Fase 35; implies --fragment)
    #[arg(long = "frag-random-order")]
    pub frag_random_order: bool,

    /// Vault file path (encrypted credentials store)
    #[arg(long = "vault", default_value = "rustymap-vault.json")]
    pub vault_path: String,

    /// Add credential to vault: name=user:secret:kind[:note]
    #[arg(long = "vault-add")]
    pub vault_add: Option<String>,

    /// List credentials in vault (prompts for password)
    #[arg(long = "vault-list")]
    pub vault_list: bool,

    /// Remove credential by name from vault
    #[arg(long = "vault-remove")]
    pub vault_remove: Option<String>,

    /// Load scan profile from TOML (e.g. profiles/pci-lite.toml)
    #[arg(long = "profile")]
    pub profile: Option<String>,

    /// Repeat scan every N[s|m|h|d] (scheduling mode)
    #[arg(long = "every")]
    pub every: Option<String>,

    /// Start the web dashboard (reads from --db) and exit
    #[arg(long = "serve")]
    pub serve: bool,

    /// Address to bind web UI (default 127.0.0.1:8088)
    #[arg(long = "serve-addr", default_value = "127.0.0.1:8088")]
    pub serve_addr: String,

    /// Download and install Npcap runtime (requires admin on Windows)
    #[arg(long = "install-npcap")]
    pub install_npcap: bool,

    /// Force --sS to use the driver-less SO_LINGER=0 emulation path
    /// (auto-selected on Windows when Npcap is missing).
    #[arg(long = "syn-emulated")]
    pub syn_emulated: bool,

    /// Resume an interrupted scan by id (auto-loads original targets/ports/scan-type).
    /// Use 'last' to pick the most recent in-progress scan.
    #[arg(long = "resume", value_name = "ID|last")]
    pub resume: Option<String>,

    /// Drop IPv6 addresses from the target list after DNS resolution
    #[arg(long = "ipv4-only", conflicts_with = "ipv6_only")]
    pub ipv4_only: bool,

    /// Drop IPv4 addresses from the target list after DNS resolution
    #[arg(long = "ipv6-only", conflicts_with = "ipv4_only")]
    pub ipv6_only: bool,

    /// Run a traceroute against each up host (uses system tracert/traceroute)
    #[arg(long = "traceroute")]
    pub traceroute: bool,

    /// Max hops for --traceroute (default 20)
    #[arg(long = "trace-hops", default_value_t = 20)]
    pub trace_hops: u8,

    /// Write a Graphviz DOT topology file from traceroute results
    #[arg(long = "topology", value_name = "FILE")]
    pub topology: Option<String>,

    /// Open a TUI results browser after the scan completes
    #[arg(long = "tui")]
    pub tui: bool,

    /// Exclude these IPs/CIDRs/ranges from scanning (can repeat, comma-list ok)
    #[arg(long = "exclude", value_name = "SPEC")]
    pub exclude: Vec<String>,

    /// File with one host/CIDR/range per line to exclude
    #[arg(long = "exclude-file", value_name = "FILE")]
    pub exclude_file: Option<String>,

    /// Aggressive scan: implies --sV -O --traceroute and runs scripts/ if present
    #[arg(short = 'A', long = "aggressive")]
    pub aggressive: bool,

    /// Scan the N most common ports (1..=65535, overrides -p when set)
    #[arg(long = "top-ports", value_name = "N",
          value_parser = clap::value_parser!(u32).range(1..=65535))]
    pub top_ports: Option<u32>,

    /// Annotate each port with the reason for its state (syn-ack, conn-refused, no-response…)
    #[arg(long = "reason")]
    pub reason: bool,

    /// Randomize the host scan order
    #[arg(long = "randomize-hosts")]
    pub randomize_hosts: bool,

    /// Write all output formats with this filename prefix (.txt .gnmap .json .html .md)
    #[arg(long = "oA", value_name = "PREFIX")]
    pub output_all: Option<String>,

    /// Force reverse DNS lookup on every target IP (even those given as IPs)
    #[arg(short = 'R', long = "force-reverse-dns")]
    pub force_reverse_dns: bool,

    /// Give up on a host after N seconds (0 = no timeout)
    #[arg(long = "host-timeout", default_value_t = 0u64)]
    pub host_timeout_secs: u64,

    /// Print scan progress every N seconds (0 = off)
    #[arg(long = "stats-every", default_value_t = 0u64)]
    pub stats_every_secs: u64,

    /// Print detailed scan stats every N seconds: probes/sec, RTT,
    /// peak parallel, open/filtered counts, RSS. 0 = off.
    #[arg(long = "scan-stats", default_value_t = 0u64)]
    pub scan_stats_every_secs: u64,

    /// Append this ASCII string as payload on probe packets (raw scans)
    #[arg(long = "data-string", value_name = "STR")]
    pub data_string: Option<String>,

    /// Append this hex blob as payload on probe packets (e.g. deadbeef or
    /// 0xdeadbeef). `--data` is the nmap-compatible alias.
    #[arg(long = "data-hex", visible_alias = "data", value_name = "HEX")]
    pub data_hex: Option<String>,

    /// Pass an argument to Rhai scripts (e.g. --script-arg key=val, repeatable)
    #[arg(long = "script-arg", value_name = "KEY=VAL")]
    pub script_args: Vec<String>,

    /// List recorded scans from the SQLite database and exit
    #[arg(long = "list-scans")]
    pub list_scans: bool,

    /// Show only open ports (suppress closed/filtered even when -v is set)
    #[arg(long = "open")]
    pub only_open: bool,

    /// Read targets from a file (one per line, # comments ok)
    #[arg(long = "iL", alias = "input-list", value_name = "FILE")]
    pub input_list: Option<String>,

    /// Write nmap-compatible XML output to file
    #[arg(long = "oX", value_name = "FILE")]
    pub output_xml: Option<String>,

    /// Generate N random decoy source IPs (in addition to --decoys)
    #[arg(long = "decoy-random", value_name = "N", default_value_t = 0)]
    pub decoy_random: u8,

    /// Cap probe throughput to N packets/sec (0 = unlimited)
    #[arg(long = "max-rate", value_name = "PPS", default_value_t = 0)]
    pub max_rate: u32,

    /// Floor for the raw fast-engine congestion window: keep sending at roughly
    /// at least N packets/sec even when back-off kicks in (0 = no floor). Fase
    /// 31 congestion control; only affects `--fast-engine`.
    #[arg(long = "min-rate", value_name = "PPS", default_value_t = 0)]
    pub min_rate: u32,

    /// Skip the CVE database baked into the binary (only use --cve-db)
    #[arg(long = "no-builtin-cves")]
    pub no_builtin_cves: bool,

    /// Skip the rhai scripts baked into the binary (only use --script)
    #[arg(long = "no-builtin-scripts")]
    pub no_builtin_scripts: bool,

    /// Force built-in scripts to run even on multi-host sweeps. By default
    /// they auto-run only for focused scans (≤8 hosts); on a larger sweep
    /// they are skipped to stay quiet and fast (nmap keeps scripts opt-in at
    /// scale). This flag overrides that and runs them on every host.
    #[arg(long = "force-scripts")]
    pub force_scripts: bool,

    /// Run an external script/command (ANY language) once per OPEN port. The
    /// program is executed directly (no shell) as `CMD <ip> <port> tcp` with
    /// RUSTYMAP_IP/PORT/PROTO/HOST in the env; non-empty stdout becomes a
    /// finding. Bounded by --timeout per invocation. Runs your code — opt-in.
    #[arg(long = "port-script", value_name = "CMD")]
    pub port_script: Option<String>,

    /// Print common usage recipes and exit
    #[arg(long = "examples")]
    pub examples: bool,

    /// Allow target lists larger than 4096 hosts without prompting
    #[arg(long = "confirm-large")]
    pub confirm_large: bool,

    /// Print shell completion script and exit (bash | zsh | fish | powershell | elvish)
    #[arg(long = "completions", value_name = "SHELL")]
    pub completions: Option<Shell>,

    /// Log every raw TCP send/recv (useful for debugging --sS on Linux)
    #[arg(long = "trace-raw")]
    pub trace_raw: bool,

    /// Bluetooth LE scan: listen for BLE advertisements for N seconds and exit
    #[arg(long = "ble-scan", value_name = "SECONDS")]
    pub ble_scan: Option<u64>,

    /// List network interfaces (with route-to-target hint when target given) and exit
    #[arg(long = "iflist")]
    pub iflist: bool,

    /// List built-in and user-provided rhai scripts with descriptions and exit
    #[arg(long = "script-help")]
    pub script_help: bool,

    /// Sniff DNS queries/responses on local network (requires admin + Npcap)
    #[arg(long = "dns-sniff")]
    pub dns_sniff: bool,

    /// Spoof DNS responses: domain=ip (can repeat). Requires admin + Npcap.
    #[arg(long = "dns-spoof", value_name = "DOMAIN=IP")]
    pub dns_spoof: Vec<String>,

    /// DNS subdomain enumeration via brute-force
    #[arg(long = "dns-enum")]
    pub dns_enum: Option<String>,

    /// Wordlist file for --dns-enum (default: built-in ~100 words)
    #[arg(long = "dns-wordlist")]
    pub dns_wordlist: Option<String>,

    /// Reverse-DNS sweep over CIDR (e.g. 10.0.0.0/24)
    #[arg(long = "dns-reverse", value_name = "CIDR")]
    pub dns_reverse: Option<String>,

    /// Enumerate subdomains via Certificate Transparency logs (crt.sh).
    /// Passive recon — no probes against the target.
    #[arg(long = "dns-ct", value_name = "APEX")]
    pub dns_ct: Option<String>,

    /// HTTP path enumeration on each open HTTP port after the scan.
    /// Curated list of ~80 admin/config/leak paths; classifies by status.
    #[arg(long = "http-enum")]
    pub http_enum: bool,

    /// TLS protocol/version enumeration on TLS-likely ports (testssl-light)
    #[arg(long = "ssl-enum")]
    pub ssl_enum: bool,

    /// Send scan summary to webhook on completion
    /// (ntfy://topic | slack://hook-url | https://your-webhook)
    #[arg(long = "notify", value_name = "URL")]
    pub notify: Option<String>,

    /// Show a real progress bar during the scan (indicatif)
    #[arg(long = "progress")]
    pub progress: bool,

    /// Refresh the local NVD CVE cache (~/.cache/rustymap/nvd.sqlite).
    /// Pulls the last 5 years from services.nvd.nist.gov and exits.
    #[arg(long = "update-cve-db")]
    pub update_cve_db: bool,

    /// Refresh the exploit-reference catalog (CISA KEV + ExploitDB +
    /// Nuclei). Cached at ~/.cache/rustymap/exploit_refs.json.
    #[arg(long = "update-exploit-refs")]
    pub update_exploit_refs: bool,

    /// Subdomain-takeover check on a host or apex domain.
    /// Resolves CNAMEs and matches against 17 known dangling-provider
    /// fingerprints (S3, Heroku, GitHub Pages, Azure, …).
    #[arg(long = "takeover-check", value_name = "DOMAIN")]
    pub takeover_check: Option<String>,

    /// Origin-IP discovery for a domain behind a CDN/WAF.
    /// Combines MX records, SPF ip4: declarations, and a list of
    /// commonly-forgotten subdomains; HIGH confidence when ≥2 sources
    /// agree.
    #[arg(long = "origin-discovery", value_name = "DOMAIN")]
    pub origin_discovery: Option<String>,

    /// DNS security-posture audit (DNSSEC chain, CAA, DANE/TLSA,
    /// SPF/DMARC qualifiers, MX failover).
    #[arg(long = "dns-security", value_name = "DOMAIN")]
    pub dns_security: Option<String>,

    /// TLS posture grade A+/F + SSLv2/SSLv3/Heartbleed PoC.
    /// Read-only — Heartbleed PoC inspects only the response header,
    /// never reads leaked memory.
    #[arg(long = "tls-grade")]
    pub tls_grade: bool,

    /// SSH KEX/cipher/host-key/MAC audit (RFC 4253 KEXINIT enum).
    /// No auth, no KEX completed — just reads server's algorithm
    /// name-lists and flags weak entries.
    #[arg(long = "ssh-audit")]
    pub ssh_audit: bool,

    /// SMB dialect + signing audit (sends SMBv1 NEGOTIATE, parses
    /// SMB1/SMB2 response). Flags SMBv1 enabled or signing-not-required.
    #[arg(long = "smb-audit")]
    pub smb_audit: bool,

    /// RDP X.224 negotiation audit. Flags legacy RDP (no TLS) and
    /// missing CredSSP/NLA — BlueKeep-class indicator.
    #[arg(long = "rdp-audit")]
    pub rdp_audit: bool,

    /// SMTP STARTTLS + AUTH-mechanism audit on 25/465/587. Flags
    /// cleartext PLAIN/LOGIN, missing STARTTLS, VRFY/EXPN open.
    #[arg(long = "smtp-audit")]
    pub smtp_audit: bool,

    /// Shortcut: --ssh-audit + --smb-audit + --rdp-audit + --smtp-audit.
    #[arg(long = "auth-audit")]
    pub auth_audit: bool,

    /// [ALPHA — requires --experimental-confirm] Web crawl from a seed
    /// URL — BFS with robots.txt respect, records every URL + form +
    /// parameter discovered. Slower than ZAP, no JS rendering.
    #[arg(long = "web-crawl", value_name = "URL")]
    pub web_crawl: Option<String>,

    /// Max crawl depth from the seed (default 3)
    #[arg(long = "crawl-depth", default_value_t = 3)]
    pub crawl_depth: usize,

    /// Max URLs to visit during the crawl (default 200)
    #[arg(long = "crawl-max-urls", default_value_t = 200)]
    pub crawl_max_urls: usize,

    /// Cookie header sent during --web-crawl (e.g. "session=abc; csrf=…")
    #[arg(long = "web-cookie", value_name = "HEADER")]
    pub web_cookie: Option<String>,

    /// Ignore robots.txt during --web-crawl (default: respect it).
    #[arg(long = "no-robots")]
    pub no_robots: bool,

    /// [ALPHA — requires --experimental-confirm] Run OWASP active probes
    /// (XSS, SQLi, open-redirect, SSRF) on every parameter discovered by
    /// --web-crawl. Implies --web-crawl when given a URL. High false-
    /// positive rate; dedicated tools (ZAP, sqlmap) outperform on real
    /// engagements.
    #[arg(long = "owasp-scan", value_name = "URL")]
    pub owasp_scan: Option<String>,

    /// Restrict OWASP probes to comma-separated set: xss,sqli,redirect,ssrf,cmdi,lfi
    #[arg(long = "owasp-checks", value_name = "LIST")]
    pub owasp_checks: Option<String>,

    /// Public-bucket enumeration across S3 / GCS / Azure Blob.
    /// Generates ~30 name permutations from the seed (apex domain or
    /// org name) and probes each — flags PUBLIC_LIST and EXISTS.
    #[arg(long = "cloud-buckets", value_name = "SEED")]
    pub cloud_buckets: Option<String>,

    /// Max number of seed permutations to probe (default 30)
    #[arg(long = "cloud-buckets-limit", default_value_t = 30)]
    pub cloud_buckets_limit: usize,

    /// Probe the cloud-instance metadata service (169.254.169.254).
    /// Identifies AWS / GCP / Azure / OpenStack and pulls instance-id,
    /// region, IAM role. Useful from inside a VM to confirm SSRF blast
    /// radius.
    #[arg(long = "cloud-metadata")]
    pub cloud_metadata: bool,

    /// Run --cloud-metadata via a SSRF prefix (URL the target is
    /// vulnerable to). The IMDS path is appended URL-encoded.
    #[arg(long = "cloud-metadata-via", value_name = "URL_PREFIX")]
    pub cloud_metadata_via: Option<String>,

    /// Cloud / CDN provider fingerprint for a domain (CNAME chain +
    /// PTR rules → AWS / GCP / Azure / Cloudflare / Akamai / Fastly /
    /// Vercel / Netlify / GitHub Pages).
    #[arg(long = "cloud-fingerprint", value_name = "DOMAIN")]
    pub cloud_fingerprint: Option<String>,

    /// [ALPHA — requires --experimental-confirm] Static analysis of an
    /// Android APK: AndroidManifest.xml string-pool parse, classes.dex
    /// sweep for SSL-pinning libraries and hardcoded secrets. High FP
    /// rate vs mobsf.
    #[arg(long = "apk-scan", value_name = "FILE")]
    pub apk_scan: Option<String>,

    /// [ALPHA — requires --experimental-confirm] Static analysis of an
    /// iOS IPA: Info.plist parse, Mach-O sweep for TrustKit / pinning
    /// libs and hardcoded secrets. Only Info.plist + Mach-O strings —
    /// no entitlements or embedded provisioning profile parsing.
    #[arg(long = "ipa-scan", value_name = "FILE")]
    pub ipa_scan: Option<String>,

    /// Compliance evaluation against a built-in framework template.
    /// One of: pci-dss | hipaa | nist-800-53 | iso-27001 | cis.
    /// Maps every finding emitted by the scan (TLS / DNS / SSH / SMB /
    /// RDP / SMTP / web / mobile / cloud) to the relevant control IDs
    /// and prints a PASS/FAIL/N/A matrix.
    #[arg(long = "compliance", value_name = "FRAMEWORK")]
    pub compliance: Option<String>,

    /// Write the compliance evaluation as a Markdown report to FILE.
    #[arg(long = "compliance-report", value_name = "FILE.md")]
    pub compliance_report: Option<String>,

    /// Print an executive-summary block at end of scan (hosts up,
    /// open-port total, top services, sensitive exposures).
    #[arg(long = "executive-summary")]
    pub executive_summary: bool,

    /// Write a PDF report (printpdf, no system deps) to FILE.pdf.
    #[arg(long = "oP", value_name = "FILE.pdf")]
    pub output_pdf: Option<String>,

    /// Write a self-contained SVG topology map (no Graphviz needed)
    /// to FILE.svg. Hub-and-spoke layout with port chips coloured by
    /// service-tier severity.
    #[arg(long = "oSvg", value_name = "FILE.svg")]
    pub output_svg: Option<String>,

    /// Diff the current scan against a previously-saved JSON output
    /// (--oJ). Reports new/closed ports, new/gone hosts, state
    /// changes. Works without --db.
    #[arg(long = "diff-against", value_name = "FILE.json")]
    pub diff_against: Option<String>,

    /// Interactive scan-builder wizard. Walks through prompts and
    /// either runs the assembled scan or saves it to a profile file.
    #[arg(long = "wizard")]
    pub wizard: bool,

    /// Probe a host's common ports and print the rustymap flags
    /// most worth running next given what's open.
    #[arg(long = "recommend", value_name = "HOST")]
    pub recommend: Option<String>,

    /// Persist the current invocation as a TOML profile usable with
    /// `--profile`. Captures non-default scan settings only.
    #[arg(long = "save-profile", value_name = "FILE.toml")]
    pub save_profile: Option<String>,

    /// Show the last N scans recorded in ~/.config/rustymap/history.jsonl
    /// (default 20). Each scan is appended on successful completion.
    #[arg(long = "history", value_name = "N", num_args = 0..=1, default_missing_value = "20")]
    pub history: Option<usize>,

    /// Truncate the scan-history file.
    #[arg(long = "history-clear")]
    pub history_clear: bool,

    /// SIEM-friendly output format. One of: cef | leef | ecs | syslog.
    /// Pair with --siem-out to write the events to file.
    #[arg(long = "siem-format", value_name = "FORMAT")]
    pub siem_format: Option<String>,

    /// Write the SIEM-formatted events to FILE.
    #[arg(long = "siem-out", value_name = "FILE")]
    pub siem_out: Option<String>,

    /// Write findings + open ports as SARIF 2.1.0 to FILE (CI code-scanning). Fase 36.
    #[arg(long = "sarif", value_name = "FILE")]
    pub sarif: Option<String>,

    /// [ALPHA — requires --experimental-confirm] Sync MISP IoCs from
    /// URL into the local cache and exit. Pair with --misp-api-key.
    /// Pull-only; no de-duplication across syncs; minimal rate-limit
    /// handling.
    #[arg(long = "threat-intel-misp", value_name = "URL")]
    pub threat_intel_misp: Option<String>,

    /// MISP API key (used with --threat-intel-misp).
    #[arg(long = "misp-api-key", value_name = "KEY")]
    pub misp_api_key: Option<String>,

    /// MISP days-back window for sync (default 30).
    #[arg(long = "misp-days", default_value_t = 30)]
    pub misp_days: u32,

    /// Match scan targets against the cached MISP IoCs (~/.cache/
    /// rustymap/misp.json). Surfaces hits as critical findings.
    #[arg(long = "threat-intel-match")]
    pub threat_intel_match: bool,

    /// [ALPHA — requires --experimental-confirm] ICS/SCADA protocol
    /// probe: Modbus/TCP (502), Siemens S7 (102), DNP3 (20000),
    /// EtherNet/IP (44818), BACnet/IP (47808 UDP). Read-only — single
    /// well-formed request per protocol. Validated against Conpot
    /// honeypots only; real PLCs may behave differently.
    #[arg(long = "ics-scan", value_name = "HOST")]
    pub ics_scan: Option<String>,

    /// IoT unicast discovery — mDNS / SSDP / CoAP probes against
    /// the supplied host. Useful for embedded targets that respond
    /// to unicast variants of the usual multicast queries.
    #[arg(long = "iot-discover", value_name = "HOST")]
    pub iot_discover: Option<String>,

    /// Detect a mobile DEVICE on the network (Fase 34): Android ADB (tcp/5555),
    /// iOS lockdownd (tcp/62078), Apple mDNS. One host, not a CIDR.
    #[arg(long = "mobile-discover", value_name = "HOST")]
    pub mobile_discover: Option<String>,

    /// Print the JA3/JA4 TLS client fingerprint of a real browser (Fase 35):
    /// chrome | firefox | safari | all. Reference for mimicry / comparison.
    #[arg(long = "ja3", value_name = "BROWSER")]
    pub ja3: Option<String>,

    /// Container & orchestrator surface — Docker remote API
    /// (2375/2376), Kubernetes API (6443/8443), Kubelet (10250/10255),
    /// etcd (2379/2380), Consul (8500). Tags each finding UNAUTHED /
    /// LOCKED so you can prioritise.
    #[arg(long = "container-scan", value_name = "HOST")]
    pub container_scan: Option<String>,

    /// Static analysis of the planned scan: which IDS / SIEM / WAF /
    /// EDR rules would fire, and how to suppress them. Educational —
    /// no traffic generated.
    #[arg(long = "detect-preview")]
    pub detect_preview: bool,

    /// Randomize the per-probe scan-delay by ±N% (0–100). Breaks the
    /// "constant interval" pattern simple correlators look for.
    /// Has no effect when --scan-delay is 0.
    #[arg(long = "delay-jitter", value_name = "PCT", default_value_t = 0,
          value_parser = clap::value_parser!(u8).range(0..=100))]
    pub delay_jitter: u8,

    /// Plain-language gloss of every flag in the supplied invocation.
    /// Accepts either a single quoted string (`--explain "--sT 10.0.0.5"`)
    /// OR a sequence of args on the command line (`--explain --sT 10.0.0.5`).
    /// Use the literal keyword `last` to explain the most recent run
    /// from --history.
    #[arg(long = "explain", value_name = "ARGS", num_args = 1.., allow_hyphen_values = true)]
    pub explain: Option<Vec<String>>,

    /// List the Rhai-script catalog (built-in + user) with structured
    /// metadata — name, source, category, severity, tags. Honors the
    /// filter flags below.
    #[arg(long = "script-list")]
    pub script_list: bool,

    /// Detailed info on one script (built-in or user). Pass the
    /// script's @name (or file stem if no @name was declared).
    #[arg(long = "script-info", value_name = "NAME")]
    pub script_info: Option<String>,

    /// Filter the catalog by category (e.g. web, db, ssh, tls,
    /// container, smb).
    #[arg(long = "script-category", value_name = "CAT")]
    pub script_category: Option<String>,

    /// Filter the catalog by tag (matches the @tags entry).
    #[arg(long = "script-tag", value_name = "TAG")]
    pub script_tag: Option<String>,

    /// Filter by severity (info|low|medium|high|critical).
    #[arg(long = "script-severity", value_name = "SEV")]
    pub script_severity: Option<String>,

    /// Find scripts that verify the given CVE id (e.g. CVE-2021-44228).
    #[arg(long = "script-cve", value_name = "CVE")]
    pub script_cve: Option<String>,

    /// Export the full plugin catalog to FILE (.json or .md based
    /// on extension).
    #[arg(long = "script-catalog", value_name = "FILE")]
    pub script_catalog: Option<String>,

    /// Self-update to the latest release from GitHub
    #[arg(long = "update")]
    pub self_update: bool,

    /// Check for a newer release without installing
    #[arg(long = "check-update")]
    pub check_update: bool,

    /// Inspect the local exploit_refs cache for a specific CVE.
    /// Prints the JSON entry (kev / exploitdb / metasploit / nuclei)
    /// + the catalog summary so you can verify a sync actually
    /// populated what it should have.
    #[arg(long = "inspect-exploit-cache", value_name = "CVE-XXXX-NNNN")]
    pub inspect_exploit_cache: Option<String>,

    /// Network interface name for dns-sniff/dns-spoof
    #[arg(long = "iface")]
    pub iface: Option<String>,

    /// Write HTML report (default built-in template)
    #[arg(long = "oH")]
    pub output_html: Option<String>,

    /// Write Markdown report (default built-in template)
    #[arg(long = "oMd")]
    pub output_markdown: Option<String>,

    /// Custom Tera template path for report (requires --oT)
    #[arg(long = "template")]
    pub template_path: Option<String>,

    /// Write custom-templated report to file (requires --template)
    #[arg(long = "oT")]
    pub output_template: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanType {
    Connect,
    Syn,
    Fin,
    Null,
    Xmas,
    Ack,
    Window,
    Maimon,
    List,
    Udp,
    Idle,
    IpProto,
    SctpInit,
    SctpCookie,
}

impl Cli {
    /// Did the user explicitly type a scan-type flag (--sS/--sT/--sU/…)?
    /// Drives script auto-run: a bare `rustymap <host>` (triage) or `-sV`/`-A`
    /// runs the built-in scripts, but an explicit raw port scan does NOT — so
    /// it stays fast and nmap-comparable (v0.82 bug #1 / A1 residual overhead).
    pub fn explicit_scan_type(&self) -> bool {
        self.scan_connect
            || self.scan_syn
            || self.scan_fin
            || self.scan_null
            || self.scan_xmas
            || self.scan_ack
            || self.scan_window
            || self.scan_maimon
            || self.scan_udp
            || self.scan_sctp_init
            || self.scan_sctp_cookie
            || self.scan_ipproto
            || self.scan_list
            || self.scan_idle.is_some()
    }

    pub fn scan_type(&self) -> ScanType {
        if self.scan_syn { ScanType::Syn }
        else if self.scan_fin { ScanType::Fin }
        else if self.scan_null { ScanType::Null }
        else if self.scan_xmas { ScanType::Xmas }
        else if self.scan_ack { ScanType::Ack }
        else if self.scan_window { ScanType::Window }
        else if self.scan_maimon { ScanType::Maimon }
        else if self.scan_list { ScanType::List }
        else if self.scan_udp { ScanType::Udp }
        else if self.scan_sctp_init { ScanType::SctpInit }
        else if self.scan_sctp_cookie { ScanType::SctpCookie }
        else if self.scan_idle.is_some() { ScanType::Idle }
        else if self.scan_ipproto { ScanType::IpProto }
        else { ScanType::Connect }
    }

    /// The port spec string, with the default filled in when `-p` was unset.
    pub fn ports_spec(&self) -> String {
        self.ports.clone().unwrap_or_else(|| "1-1000".to_string())
    }

    /// Did the user explicitly pass `-p`? (vs the top-1000-by-freq default.)
    pub fn ports_explicit(&self) -> bool {
        self.ports.is_some()
    }

    pub fn effective_ports(&self) -> String {
        let spec = self.ports_spec();
        if self.all_ports || spec == "-" {
            "1-65535".to_string()
        } else {
            spec
        }
    }

    pub fn timeout(&self) -> std::time::Duration {
        let base = self.timeout_ms;
        let scaled = match self.timing {
            0 => base * 5,
            1 => base * 3,
            2 => base * 2,
            3 => base,
            4 => base / 2,
            5 => base / 4,
            _ => base,
        };
        std::time::Duration::from_millis(scaled.max(100))
    }

    pub fn parallel(&self) -> usize {
        let timing_based = match self.timing {
            0 => 10,
            1 => 50,
            2 => 150,
            3 => self.max_parallel,
            4 => self.max_parallel * 2,
            5 => self.max_parallel * 4,
            _ => self.max_parallel,
        };
        // Bug-09 v0.66.3 → v0.66.7: a port range larger than the base pool
        // used to be batch-bound by the default 500-wide pool. v0.66.3
        // auto-tripled to 1500 — but Linux's default ulimit is 1024 fds, so
        // 1500 concurrent connect() syscalls hit EMFILE and the scanner
        // classified every port as Filtered, returning zero open ports on
        // hosts that actually had ten. Now: scale to 2× (1000), which halves
        // the batch count vs the base default but stays under most default
        // ulimits; fd_safe_cap() below additionally clamps to the live ulimit
        // so tighter limits can't hit the ceiling.
        //
        // v0.111.5: this bump used to fire only for --all-ports / -p-. A large
        // *explicit* range (e.g. -p 1-1000) was left at the 500-wide pool and
        // paid an extra serial batch — the reason a firewalled full-range
        // connect scan ran ~1.6× nmap (998 filtered ports = two 500-wide
        // batches, each bounded by the per-port retry budget). Any explicitly
        // requested range wider than the base pool now gets the same 2× pool
        // that -p- has used (and been Kali-validated at) for releases. The
        // default top-1000 scan is deliberately untouched — the bump needs an
        // explicit -p / --all-ports, so default aggressiveness is unchanged —
        // and fd_safe_cap() still guarantees bug-09 can't return.
        let timing_based = if (self.ports_explicit() || self.all_ports) && self.timing >= 3 {
            let port_count = crate::ports::parse_ports(&self.effective_ports())
                .map(|v| v.len())
                .unwrap_or(0);
            if port_count > self.max_parallel {
                timing_based.max(self.max_parallel * 2)
            } else {
                timing_based
            }
        } else {
            timing_based
        };
        let timing_based = fd_safe_cap(timing_based);
        // --max-hostgroup caps the effective batch size below the
        // timing-derived value (matches nmap's semantics).
        if self.max_hostgroup > 0 {
            timing_based.min(self.max_hostgroup)
        } else {
            timing_based
        }
    }
}

/// Cap a parallel value so it can't request more file descriptors
/// than the OS will let us hold open at once. Bug-09 fix v0.66.7:
/// Linux default soft RLIMIT_NOFILE is 1024 and each concurrent
/// TCP connect() consumes a fd; running 1500 of them in flight
/// at once produced an avalanche of EMFILE → Filtered ports → no
/// open ports reported. On Unix we leave ~64 fds of headroom for
/// stdin/stdout/stderr/log files/network metadata; on Windows the
/// fd model is different so we pass through unchanged.
#[allow(unused_variables)]
fn fd_safe_cap(want: usize) -> usize {
    #[cfg(unix)]
    {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            // Try to raise soft limit toward hard limit (allowed without
            // root). Ignore failures — we'll just cap to whatever soft is.
            if rl.rlim_cur < rl.rlim_max {
                let bumped = libc::rlimit { rlim_cur: rl.rlim_max, rlim_max: rl.rlim_max };
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &bumped) };
                if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
                    return want;
                }
            }
            let soft = rl.rlim_cur as usize;
            let headroom = 64usize;
            let safe = soft.saturating_sub(headroom);
            if want > safe {
                return safe.max(50);
            }
        }
    }
    want
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn cli(args: &[&str]) -> Cli {
        let mut argv = vec!["rustymap"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(&argv).unwrap()
    }

    // v0.111.5: the 2× parallel bump fires for ANY explicitly-requested range
    // wider than the base pool (not just -p- / --all-ports), while the implicit
    // default top-1000 scan is deliberately left at the base width. A tiny
    // --max-parallel keeps the result well under any CI ulimit so fd_safe_cap
    // is a passthrough and the assertions are environment-independent.
    #[test]
    fn parallel_bumps_only_for_explicit_large_ranges() {
        // Implicit default scan (no -p): not bumped — default aggressiveness
        // is unchanged.
        assert_eq!(
            cli(&["--timing", "3", "--max-parallel", "100", "1.2.3.4"]).parallel(),
            100
        );
        // Explicit range that fits in one base batch: not bumped.
        assert_eq!(
            cli(&["--timing", "3", "--max-parallel", "100", "-p", "1-50", "1.2.3.4"]).parallel(),
            100
        );
        // Explicit range wider than the base pool: 2× bump.
        assert_eq!(
            cli(&["--timing", "3", "--max-parallel", "100", "-p", "1-1000", "1.2.3.4"]).parallel(),
            200
        );
    }
}
