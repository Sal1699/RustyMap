# Lab validation matrix

Fase 24 (v0.66.0) introduced explicit feature tiers — see `src/maturity.rs`
and `--guide` (MATURITY MATRIX section).

This file tracks the **actual lab work** that promotes features between
tiers. A feature is only promoted from Beta → Production after a
documented run against a real target with the result compared to a
reference tool.

## Tier ladder

| Tier | Meaning |
|---|---|
| Production | Validated in lab against a reference (nmap / hydra / sslscan / etc.). Trust the output unless explicitly disclaimed. |
| Beta | Passes synthetic tests, likely correct, **not yet validated against real targets**. Spot-check before reporting findings to a stakeholder. |
| Alpha | Known limitations OR freshly landed (<2 weeks). Requires `--experimental-confirm` flag. Treat positive results as hints, not evidence. |

## Promotion procedure

To promote a feature from one tier to the next:

1. Run RustyMap against ≥1 real lab target with the feature enabled
2. Run the reference tool against the same target with equivalent options
3. Compare outputs — flag every divergence
4. Either: fix the divergence and retest, OR document it in the feature's
   `note` field (`src/maturity.rs`) and promote anyway if the divergence
   is acceptable
5. Add a row in the table below with date + result
6. Edit `src/maturity.rs` to bump the tier

## Validation log

| Date | Feature | Lab target | Reference | Result | Notes | Promoted? |
|---|---|---|---|---|---|---|
| _yyyy-mm-dd_ | _e.g. `--brute-protocol ssh`_ | _e.g. ubuntu-22 sshd on 10.0.0.5_ | _hydra ssh://_ | _e.g. ✓ same 3/5 hits_ | _free-form_ | _Beta → Prod_ |
| 2026-05-22 | `[KEV]` badge | OpenSSH banner (`--cve-for "OpenSSH 7.4p1"`) | live CISA KEV feed | ✓ pipeline correct — badge absent is right | **Not a bug.** CVE-2024-6387 (regreSSHion) is NOT in CISA KEV (verified: 1721 entries, zero OpenSSH). No confirmed in-the-wild exploitation → never entered KEV. v0.67.3–0.67.5 chased a badge that was correctly absent. | n/a |
| 2026-10-05 | `-O` OPS/WIN/T1 + SEQ band (v0.79.0) | 127.0.0.1 (Kali 6.19), 10.0.2.2 (VBox Slirp) | `nmap -O -d` 7.99 | ✓ OPS O1-O6/WIN W1-W6/T2-T7/ECN/U1/IE byte-identical; SP/ISR/TS point inside band & band overlaps nmap | Full report: `VALIDATION_0.79.md`. B26 confirmed (gateway TI=RD,CI=RI,II=RI). **B27 found:** T1 line carries redundant W=/O= nmap omits — display-only, scoring safe. | Beta → Prod |
| 2026-10-05 | `--nmap-os-db` match (v0.79.0) | 127.0.0.1, 10.0.2.2 | `nmap -O` | ✓ localhost→Linux 90% (was wrongly "Adtran 95%" pre-B25); gateway→AT&T BGW210 top-1 like nmap, Slirp/QEMU in runner-ups | OPS/WIN/T1 fields + B25 denominator fix pay off. % slightly below nmap (expected, conservative). | Beta → Prod |
| 2026-10-05 | JARM + cert flags (v0.79.0) | cloudflare/google/microsoft/apache, badssl | pyjarm 0.0.5, openssl | ✓ JARM 4/4 byte-identical; self-signed + expired flags correct | B21 stays resolved. | Prod (holds) |
| 2026-10-08 | v0.81.0 six fixes | home /24 (ROUTER/OpenWrt AP/Reolink cam/Win11/printer) | nmap 7.99 + hyperfine | A2 -sV PASS (SSH/DNS/gSOAP/SMB/RPC/VMware identical); A3 SCTP PASS (no more infinite hang); A4 sweep-skip PASS; A5 -O auto-load 6108 fp PASS (Win11 more precise than nmap); A1 PARTIAL | Full report: `VALIDATION_0.81.md`. **Key finding:** A1 residual slowness + bug#1 (ports>1000 on -p 1-1000) share one root — built-in scripts auto-run on bare `--sS`/`-F` (CAM/SERVER many open → ~19s; WIN firewalled → 1.6s beats nmap). Engine is fast; scripts are the overhead. | -sV/SCTP/sweep/-O → Prod; SYN perf → still Beta |
| 2026-10-08 | New bugs (v0.81.0) | same lab | nmap 7.99 | Found 6: #1 scripts surface out-of-range ports, #2 SCTP label tcp≠sctp, #3 SCTP discovery needs --Pn, #4 timing templates weak on small scans, #5 ARP finds 14 vs 18, #6 web-scan FP on always-200 router | Triage in `VALIDATION_0.81.md`; proposed fix: make built-in scripts opt-in on bare scans (closes #1+#4+A1 residual). | n/a |
| 2026-10-09 | v0.82.0 six items | home /24 | nmap 7.99 + hyperfine | **HEADLINE: script opt-in transformed raw speed** — SYN -F 64×-slower→1.6-4.7×-FASTER, timing templates 71-80×-slower→1.1-1.6×-faster, connect -F 24×-slower→8.8×-faster, IP-proto 213×, ping 5.4×. A2/A3 PASS (/sctp label, SCTP -Pn), A4 ARP improved (reaches nmap by round 3). -sV SSH/DNS/gSOAP/SMB/RPC identical. A5 web + A6 MSF PARTIAL. | Full report: `VALIDATION_0.82.md`. RustyMap now competitive-to-faster than nmap on most scan types; nmap still wins -sV-depth/-O-speed. | raw scans → Prod |
| 2026-10-09 | v0.82.1 residual fixes | (code; needs re-run) | nmap 7.99 | Fixed the 3 residuals: #1 -p 1-1000 now sequential not top-1000-by-freq (--ports → Option<String>); #2 web-scan catch-all FP suppressed (marker hit needs body≠soft-404-baseline); #3 --msf-suggest module.search now parses msfrpcd's bare array (was 0 modules). 596/596 tests. | Re-run on Kali: -p 1-1000 exact range, web-scan no .env FP on router, --msf-suggest finds EternalBlue for CVE-2017-0144. | n/a |
| 2026-10-10 | v0.82.1 full re-validation | Kali 192.168.1.79, home /24 | nmap/sslscan/openssl/hydra/msfconsole | **3/3 A-fixes PASS.** Never-tested sweep N1–N13: evasion 6/7 identical to nmap, ssh-audit superior (auto weakness analysis), vuln checks (CCS/shellshock/webdav/known-keys) clear+correct, MSF suggest+fire OK, XML/JSON valid, QUIC v1 OK, brute gated+rate-limited, diff/history OK. | Full report: `VALIDATION_0.82.1.md`. Found 3 code bugs → all fixed in v0.83.0: N8 msf-import imported nothing, N6 ssl-enum ECDHE-only, smb-audit "bogus length 1" on firewall RST. N2 IPv6-raw + N5 broadcast = environment. | most areas → Prod |
| 2026-10-10 | v0.83.0 Fase 28 + 3 lab fixes | (code; needs re-run) | — | Exit-code discipline 0/1/2/3/130 (smoke-tested: config→3, clean→0, clap→3); `--color`+CI/TTY auto-detect (verified pipe strips ANSI, --color forces); curated `--profile` presets (homelab-discover/compliance-pci/… load); -vvv→debug bridge. Fixed N8 (import post-scan), N6 (ssl-enum per-version union), smb-audit verdict. 603/603 tests. | Re-run on Kali: msf-import e2e vs live msfrpcd (hosts/services/vulns land), ssl-enum lists DHE/RSA on router, smb-audit clear verdict, findings→exit 1 on a CVE/TLS target. | pending Kali |
| 2026-10-10 | v0.83.1 Fase L re-validation | Kali 6.19 192.168.1.198, home /24 (router/server/Win11×2/cam/printer) | sslscan / nmap 7.99 / msfrpcd / msfdb | **6/6 PASS** (report `VALIDATION_0.83.md`). L1 msf-import e2e: 1 host + 2 svc land in workspace (verified via API). L2 ssl-enum: router :443 8/8 perfect match vs sslscan, :8443 13/31 (ECDHE+RSA+CBC present, exotic ARIA/CAMELLIA/CCM/SEED missing). L3 smb-audit: clear per-port firewall-reject/RST verdicts. L4 exit 1/3/0 all correct. L5 --sn --oG nmap-compatible. L6 the 3 v0.82.1 fixes still PASS. | Fase L DoD met → v0.83.0/0.83.1 features promoted to Production. **Bonus observed:** BUG 0.A (closed/filtered now shown, router 1→11 ports) — NOT in the 0.83.x changeset, provenance to confirm. Residual Fase-M candidates (all LOW/INFO): ssl-enum exotic ciphers, msf-import no ws auto-create, router fp "Synology NAS" false, 2/13 router ports missed. | msf-import/ssl-enum/smb-audit/exit-codes/--sn → Prod |
| 2026-10-11 | v0.86.0 full roadmap run (P0–P4) | Kali 6.19 192.168.1.198, home /24 | sslscan / nmap 7.99 / python3 / xmllint | **44/49 = 90% PASS**, 2 reproducible runs (report `VALIDATION_0.86.md`). ssl-enum :8443 13→**28/31 (90%)** incl ARIA/CAMELLIA/CCM/SEED; device-fp router="router" (not Synology); `--sA` IDENTICAL to nmap; `--sO` 15 proto; dns-security/dns-enum, cloud-buckets/-fingerprint, QUIC, SIEM cef/leef/ecs, PCI-DSS, --oP/--oH/--oMd, mDNS 2-3 responders — all PASS. 3 bugs found. | Fixed all 3 in **v0.86.1**: #1 footer counted open-not-probed on raw SYN (display; scan verified correct locally — footer now uses ports_done); #2 web probes + iot-discover rejected bare/CIDR target (normalize_url + clear CIDR error); #3 --update-cve-db NVD timeout 120→300s. | ssl-enum/device-fp/reports/scan-stats/-sA → Prod |

| 2026-10-12 | v0.87.0 script engine (Fase 29) | Kali 6.19 192.168.1.198, home /24 | nmap 7.99 / sslscan | **18/23 = 78% PASS** (report `VALIDATION_0.87.md`). 117→307 scripts; lifecycle (triage/sweep/force/disable) + perf + catalog + v0.86.1 regression all PASS. 5 bugs: catch-all FP on http-detect, port-only over-assertion, banner-not-product, catalog export filter, rtsp no-fire. | All 5 fixed in **v0.87.1** and **CONFIRMED 5/5 on Kali re-run** (2026-10-12): 0 FP on catch-all :8080, rtsp-options enumerates 8 RTSP methods on the camera, ssh-dropbear-detect fires on Dropbear, `--script-category ics` → 8/307, clickhouse/vmware port-only FP eliminated. | script engine (307) → Prod |
| 2026-10-15 | v0.88.1 `--fast-engine` adaptive collect window (Fase 30) | home /24 (Kali, root) | nmap + hyperfine | Report `VALIDATION_0.88.1.md`. **Chiusa la regressione v0.88.0:** SYN `-F` /24 **3.0× → 1.19× più lento**; full-65535 1.16× → 1.10×; **ACK 1-1000 da 1.16× più lento a 1.74× PIÙ VELOCE del default** (1.45× di nmap); SYN 1-1000 ~1.15× più veloce. FIN/NULL/Xmas probes/s ~2.4–2.9×. F1.8 lossy: fast **3/5** porte (superset del default 1/5; nmap 5/5). | Fast ora ≥ default su ACK/SYN-1000/stealth ma ancora **sotto** su sweep /24 (1.19×) e full-65535 (1.10×). F1.1–F1.7 (parità fast==default su host normali) **non nel run** → da confermare. Residuo lossy (fast/default < nmap) = candidato Fase 31. | **`--fast-engine` RESTA opt-in** — soglia vicina, promozione a default attende il batch `sendmmsg` + F1.1–F1.7 |
| 2026-10-15 | v0.88.2 `--fast-engine` + Linux `sendmmsg` batch (Fase 30 capstone) | home /24 (Kali, root) | nmap + hyperfine | Report `VALIDATION_0.88.2.md`. **sendmmsg attivo** (`--trace-raw` → `sendmmsg burst … 100 queued`). **F1 PASS:** SYN/ACK/Window match perfetto; FIN/NULL/Xmas/Maimon ±1-2 (varianza timing intrinseca); lossy fast 2/5 > default 1/5. **F2 PASS — fast vince OGNI scenario, batte default E nmap:** sweep /24 1.13× vs default (2.25× nmap), full-65535 1.76× (1.20×), SYN 1-1000 2.29× (3.66×), ACK 1.43× (2.07×). Lo sweep è passato da 3.0× più lento (v0.88.0) a 1.13× più veloce. | **Criteri di promozione SODDISFATTI** → `--fast-engine` pronto a diventare default raw. Modalità/versione (flag `--legacy-engine`, scope non-Linux, vs Fase 31) **proposte all'utente** prima dell'implementazione. Residui non-bloccanti: lossy retransmit (→ Fase 31), varianza FIN/NULL/Xmas (intrinseca). | **PROPOSTA:** fast-engine `[sperimentale]`→Production + default (in attesa ok utente) |
| 2026-10-15 | v0.88.3 fast→default run (→ reverted v0.88.4) | home /24 (Kali, root) | nmap + hyperfine | Report `VALIDATION_0.88.3.md`. Pre-flight/correttezza PASS (fast default + `--legacy-engine` opt-out OK; F1.2 fast 10 porte = nmap vs legacy 7). F2: il report Kali ha segnalato "regressione 2× full-port" → **CONFUTATA via `git diff v0.88.2 v0.88.3`: codice motore byte-identico** (fast E legacy), cambia solo il boolean di dispatch. Numeri = rumore ambientale (nmap di controllo, binario immutato, 42→85s con σ=76 fino a 207s nello stesso run). Segnale reale preesistente: fast instabile sul full-65535 (σ=19 vs legacy σ=0.3) = burst satura il receiver/RST-rate-limit, lacuna di congestion control. | **Decisione utente: fast torna OPT-IN in v0.88.4** (default = per-probe stabile; `--legacy-engine` rimosso; postura CLI = v0.88.2). Nessun revert di codice motore (non c'è regressione). Il full-port pacing → **Fase 31 (v0.89.0 congestion control)**, poi ri-valutare la promozione. Lezione metodo: bench fast/legacy/nmap SOLO stesso run, nmap come controllo. | fast-engine resta `[sperimentale]` opt-in (promozione annullata) |
| 2026-10-17 | v0.89.0→v0.95.0 giro unico Fasi 31-37 | Kali 6.19, 18 host live /24 (router TIM) | nmap + hyperfine | Report `VALIDATION_0.95.md`. **32→37 PASS, 31 PASS con caveat.** 32 -sV-behind-TLS estrae lighttpd/nginx attraverso TLS (+nmap-service-probes 9504 regole); 33 tech-fp+CSP+CORS-arbitrary-Origin(.1:8443)+cookie-issues, catch-all FP soppressi; 34 fallback mobile ok (niente ADB device per il positivo); 35 JA3/JA4 chrome/firefox/safari distinti, ghost+frag-random-order ok; 36 SARIF 2.1.0 valido ×18; 37 `--sL -R` /24 ~1.0s, 8/10 bench su. **5 bug → tutti chiusi/triage in v0.95.1.** | **v0.95.1:** B1/B3 `--host-timeout` cablato nel raw (deadline cooperativa) + silence-shrink fast-engine (host filtrato finisce in secondi, non ore); B2 `--legacy-engine` ri-aggiunto (opt-out); B4 bench +26.7% = rumore (benches/ non toccato da v0.89.0); B5 `--sL` double-dash = voluto. Promozione fast→default **in attesa** del re-test full-port con `--host-timeout`. | nessuna (giro di triage; promozione fast pendente re-validazione) |

| 2026-10-18 | v0.99.0 full run (script 607 + --port-script + --sn + maturità) | Kali 6.19, home /24 (router TIM, 18+ host) | nmap/NVD/hyperfine | Report `VALIDATION_0.99.md`. Script engine 607 OK (sweep -sV pulito); `--port-script` PASS; `--sn` PTR/JSONL ok ma MAC/lat vuoti; `--sV`/`--tls-grade`/`--ssh-audit` PASS; `--cve-for` 25 CVE vs NVD; `--host-timeout` esatto; SARIF/JSONL PASS. 2 FP + OS-1 trovati. | **v0.99.1:** FP-2 default-cred-likely Tomcat→marker-positivo; FP-1 Django dedup+marker specifici; SN-1 MAC via `ip neigh`/`arp -a` fallback; `--cve-for`→Production, `--smb-audit` resta Beta, **`-O` declassato a Beta** (match senza os-db inaffidabile, AP→"VirtualBox Slirp"). Perf: fast 1.39× più lento su /24 → conferma opt-in. | `--cve-for`→Prod; `-O`→Beta (demotion) |
| 2026-10-22 | v0.99.1/.2 fix re-verification | Kali 6.19, home /24 | nmap / /proc/net/arp | **4/4 bug chiusi.** FP-1 (Django on router) FIXED; FP-2 (Tomcat on lighttpd) FIXED — entrambi confermati al re-test v0.99.1. v0.99.2: **SN-1 PASS** (17/18 host col MAC via /proc/net/arp + ARP interno; self `-` corretto); **OS-1 PASS** (`-O` ora = OpenWrt Chaos Calmer 15.05 / Linux 3.18 @93%, identico con --nmap-os-db; niente più "VirtualBox Slirp"). Declassare l'euristica Slirp a hint ha rivelato il match OpenWrt corretto che prima veniva sovrascritto. | `-O` ora corretto su hw reale → **candidato ri-promozione a Production** dopo 1-2 host eterogenei in più (per non fare thrashing di tier). | nessuna modifica tier ora |

| 2026-10-23 | v0.100.0 (#8/#9 host-parallel, #3 probe-replay, #2 HTML) | Kali 6.19, home /24 (20 host up, 72 open) | nmap + hyperfine | **#8/#9: /24 raw SYN -F da ~655s (v0.99) a 7.2s — ~90× nel run** (host-parallel + RTT adattivo popolato subito dagli host responsivi → porte filtered al floor non al timeout pieno). **#3 nmap-service-probes replay FUNZIONA**: Dropbear 2017.75, dnsmasq 2.73, lighttpd 1.4.35, nginx 1.24.0, VMware Auth 1.10, SMB 3.0.2, gSOAP 2.8, AirTunes, Sharp printer, Technicolor TG787. **#2 HTML interattivo generato** (report.html 4.1 MB, 20 host/72 porte, CVE incluse). | 3/4 big-list PASS. Nota: HTML 4.1 MB per 20 host è grosso — valutare in futuro. Resta solo #4 ICMP (deferito). "faster by default" ora REALE sul /24. | nessun cambio tier |

| 2026-10-24 | v0.100.1 full run (ICMP back-off + HTML trim + maturità) | Kali 192.168.1.198, home /24 (19 host) | nmap 7.99 / sslscan / ssh-audit / crackmapexec | Report `VALIDATION_0.100.1.md`. **P0 ALL PASS**: HTML trim 4.1 MB→**1.1 MB**; ICMP back-off fail-safe confermato (router filtra in silenzio, 0 type-3 → N/A ma nessuna regressione). **`-O` 3/3** vs nmap: OpenWrt router, OpenWrt/Linux embedded (93%), **Win11 24H2** (family+version esatti). `--ssh-audit`/`--tls-grade`/`--cve-for`/`--sV` tutti riconfermati Production. **BUG-1**: `--smb-audit` connection-reset su Win11 24H2 SMB3.1.1 (nmap/cme passano). NOTE-2: diff HTML ~14K `<li>`. | **v0.100.2 (659 test):** BUG-1 fix → `smb_audit` manda **SMB2 NEGOTIATE nativa** (dialetti 2.0.2→3.1.1 + PREAUTH_INTEGRITY context) prima, fallback SMB1 solo per server SMB1-only; NOTE-2 fix → diff capato a 50 righe/host +"N more". NOTE-1 (-sV dietro TLS su :443) = gate `--version-intensity`, non regressione. | **`-O` Beta → Production** (3/3 hw eterogeneo). `--smb-audit` resta Beta (fix SMB2 da ri-testare su Win11/Samba reale). |
| 2026-10-24 | `--smb-audit` SMB2 re-test (v0.100.2 fix) | Kali 192.168.1.198, WIN 192.168.1.64 (Win11 24H2) | `nmap --script smb2-security-mode` + crackmapexec | **Three-way match su :445:** dialect **SMB 3.1.1** (nmap 3.1.1, CME implicit SMB3) + signing enabled-not-required → relay-vulnerable (nmap "enabled but not required", CME signing:False). Verdetto weakness corretto. :139 rifiutato (giusto: Win11 non parla SMB-over-NetBIOS). BUG-1 CHIUSO. | SMB2-first negotiate confermata contro host SMB3.1.1 reale, concorde con 2 reference. | **`--smb-audit` Beta → Production** |
| 2026-10-24 | v0.100.3 Part A (pentest-ground.com) | Kali 192.168.1.198 → pentest-ground.com (178.79.134.182) | nmap/sslscan + NVD | Report `VALIDATION_0.100.3.md`. A0 recon 6/6 doc + 3 bonus (80/443/**4445 OpenSSH 8.4p1**) = nmap; A1 WebLogic CVE-2023-21839 + Redis CVE-2022-0543 (KEV) trovati; A2a `--web-scan` F su 4 porte, 0 FP; A4 `-A` OS/traceroute/script 0-FP su 607 script. Gap: `--owasp-probes` NON esiste (flag reale `--owasp-scan URL` → maturity+doc rinominati v0.100.4); `--web-crawl` no cookie/CSRF (Alpha); `--ssh-audit` solo :22; `-sV` niente prefix `ssl/`. | `--web-scan` riconfermato Production; `--owasp-scan` Alpha (rinominato). |
| 2026-10-24 | v0.100.3 Part B (brute vs hydra) + v0.100.4 | Kali → Metasploitable 2 (172.17.0.2) + osixia/openldap | hydra 9.6 / crackmapexec | Report `VALIDATION_0.100.3.md`. **ftp/postgres/ldap = match hydra** (single + needle, wrong-cred rifiutato) → promossi. ssh inconcludente (both fail su OpenSSH 4.7p1 legacy KEX); smb diverge (hydra/CME via SMBv1, RM senza fallback, BRUTE-1); mysql diverge su empty-pass (BRUTE-2); vnc diverge su RFB 3.3 (BRUTE-3). | **v0.100.4:** BRUTE-2 (mysql empty-pass→auth-len 0) e BRUTE-3 (vnc RFB 3.3 handshake) FIXATI (restano Beta, re-test Kali); BRUTE-1 (smb SMBv1) + BRUTE-4 (ssh legacy) rinviati. | **ftp/postgres/ldap Beta → Production** |
| 2026-10-24 | v0.100.5 re-test fix brute (mysql+vnc) | Kali → Metasploitable 2 (172.17.0.2) | hydra 9.6 | **Fix v0.100.4 CONFERMATI:** mysql `root:` (empty) HIT = hydra; vnc RFB 3.3 `password` HIT = hydra. Entrambi ora autenticano e concordano. | 5/7 brute network ora Production (ftp/postgres/ldap/mysql/vnc); restano Beta ssh (server troppo vecchio) + smb (BRUTE-1 SMBv1). | **mysql + vnc Beta → Production** |
| 2026-10-24 | ssh positive test (linuxserver/openssh-server moderno) | Kali → Docker SSH :2222 (password-auth) | hydra 9.6 | **Success-path PROVATO:** `--brute-pair testbrute:test123` HIT=hydra; `--brute-userpass` combo HIT (3 tent.)=hydra; wrong/pubkey-only/legacy-KEX 0 clean=hydra. **MA `--brute-userlist×--brute-passlist` MISS** (RM 0, hydra HIT 16 tent.): l'attempt con la cred giusta cadeva su una connessione throttled che l'adapter marcava `Ok(false)` (= pwd sbagliata) e il framework non ritentava. | **FIX v0.100.6:** ssh connect/auth failure → `Err` (non Ok(false)); framework ritenta un pair su transport-error (×2, backoff), come hydra. 664 test. ssh RESTA Beta → re-test userlist×passlist su Kali deve dare HIT=hydra. | nessuno (ssh pendente re-test del fix) |
| 2026-10-28 | ssh promotion re-test (v0.100.8 backoff fix) | Kali → Docker SSH :2222 (linuxserver/openssh-server, password-auth) | hydra 9.6 | **PASS — RustyMap ha recuperato `testbrute:test123`** in 8 tentativi effettivi (2 err); il retry-backoff v0.100.8 ha assorbito i connection-drop del server. Hydra con 16 task paralleli ha fatto scattare il `MaxStartups` del container → miss intermittente / crash 255 nello stesso run. Validità cred = ground truth (provisioned) + confermata da hydra nel run `--brute-pair` v0.100.5. | Chiude il thread ssh (v0.100.5→.8): userlist×passlist (l'ultima modalità che mancava) ora HIT. RustyMap più affidabile del parallelismo default di hydra sotto questo throttle. | **ssh Beta → Production** (v0.100.9) |
| 2026-10-28 | smb BRUTE-1 root-cause fix (v0.100.10) | (code; needs Kali re-test on Samba 3.0.20) | hydra / crackmapexec | Root cause found by spec review: the SMBv1 NTLMSSP AUTHENTICATE sent UID 0 instead of echoing the server-assigned UID from the CHALLENGE → Samba 3.0.20 couldn't correlate the Type-3 and rejected EVERY credential. Fixed + 2 secondary bugs (ByteCount off-by-one, missing CAP_EXTENDED_SECURITY). 671 tests. | The v0.100.3 note "no SMBv1 fallback" was imprecise — the adapter does negotiate SMBv1; the defect was UID correlation. SMBv1 NTLMSSP only. | nessuna (smb pendente re-test del fix su Samba 3.0.20) |
| 2026-10-28 | smb re-test v0.100.10 → v0.100.11 fix | Kali → Metasploitable 2 Samba 3.0.20 | hydra / crackmapexec | UID fix WORKED (il server ora processa le creds) ma ha esposto un FALSO POSITIVO: Samba `map to guest` ritorna status 0 per creds errate → RM marcava `root:wrong` come HIT (CME/hydra invece trovano correttamente `msfadmin:msfadmin`, rifiutano le sbagliate). | v0.100.11: RM ora rifiuta una risposta con SMB_SETUP_GUEST (Action bit 0) settato, come CME/hydra. 673 test. | nessuna (smb pendente re-test v0.100.11: msfadmin trovata + root:wrong rifiutata) |
| 2026-10-28 | smb re-test v0.100.11 (guest-bit fix) | Kali → Metasploitable 2 Samba 3.0.20 | hydra / crackmapexec | FALSO POSITIVO PERSISTE: il check SMB_SETUP_GUEST (Action bit 0) NON scatta su Samba 3.0.20 — RM marca ancora `root:wrong` come HIT al primo tentativo; CME/hydra trovano solo `msfadmin:msfadmin`. Pare che il server conceda guest con UID valido + Action≠guest-bit (o il Type-3 è guest-mappato upstream). | v0.100.12: aggiunta diagnostica `RUSTYMAP_SMB_DEBUG` (dump hex di challenge/auth-req/auth-resp + status/action) per trovare la causa dai byte reali. smb NON affidabile, resta Beta. | nessuna (smb sotto diagnosi) |
| 2026-10-29 | smb root cause TROVATA+fixata (v0.100.13) | code review + dump RUSTYMAP_SMB_DEBUG v0.100.12 | — | Il dump ha mostrato `root:wrong` ≡ `msfadmin:msfadmin` (risposte identiche, stesso UID 0x0064) = login MAI validato dal server. Causa trovata per inspection: il campo Version del Type-3 NTLMSSP era **12 byte** ma `header_len` ne budgettava **8** → ogni BufferOffset short di 4 → NT response/username corrotti → Samba anonymous/guest-map per OGNI cred. FIX: Version a 8 byte; +test che verifica che l'offset del NT security buffer inquadri i byte reali del NT response. 675 test. | smb resta Beta → re-test su MSF2 Samba 3.0.20: msfadmin trovata + root:wrong rifiutata. | nessuna (fix pendente re-test) |
| 2026-10-29 | smb promotion re-test (v0.100.13 Version fix) | Kali → Metasploitable 2 Samba 3.0.20 | hydra / crackmapexec | **PASS 3-way:** RM trova `msfadmin:msfadmin` in **6 tentativi** = crackmapexec (6) e hydra; `root:wrong` ora RIFIUTATO (niente più guest-mapping FP). Chiude BRUTE-1 (catena di 4 bug v0.100.10→.13). | **7/7 brute network ora Production** (ftp/ssh/smb/mysql/postgres/ldap/vnc). Restano 11 Alpha. | **smb Beta → Production** (v0.100.14) |
| 2026-10-29 | Alpha sweep v0.100.17 — `--ics-scan` + `--apk-scan` | Kali → Conpot (502/102) + InsecureBankv2 APK | nmap modbus-discover/s7-info; app known-issues/mobsf | **ics:** Modbus + S7 fingerprinted with raw bytes where nmap's own scripts BOTH errored out. **apk:** 5 dangerous perms + debuggable + allowBackup + exported + AdMob/Analytics, **0 FP**, every known issue matched. | Full sweep in `KALI_ALPHA_SWEEP.md`. 9 Alpha remaining. | **ics + apk Alpha → Production** (v0.100.17) |
| 2026-10-29 | Alpha sweep v0.100.17 — rest + Phase A | Kali → DVWA, MSSQL 2022, synthetic IPA, IPv6 host, iptables-REJECT | hydra / ZAP / nmap -6 -O / tcpdump | **owasp-scan FAIL→FIXED:** crawler 24pg/35ep OK but probes 0 on DVWA-low — probe client ran unauthenticated + dropped `security=low`; fixed v0.100.17 (needs re-run). **mssql MISS** (cleartext LOGIN7 vs SQL Server 2022 TLS) confirms TDS-over-TLS gap. **ICMP back-off PASS:** 15 `[raw-icmp]` lines, cwnd 62→32→16 → NEEDS-KALI #4 closed. os-fp-v6/ipa/web-crawl/osdb-submit ran OK. | rdp/sI/misp skipped (no target). | owasp/mssql/os-fp-v6/ipa/web-crawl/osdb-submit **stay Alpha** |
| 2026-10-29 | `--brute-protocol mssql` TDS-over-TLS login (v0.100.18) | (code; needs Kali re-run vs SQL Server 2022) | hydra mssql:// | **Implemented, not yet validated.** New TLS path: PRELOGIN advertises ENCRYPTION=OFF → TLS handshake tunneled in TDS 0x12 packets → LOGIN7 sent as TLS application data (rustls low-level ClientConnection). Closes the v0.100.17 cleartext MISS cause. 679/679 tests (framing/parse unit-tested; live auth NOT testable from Windows). | `RUSTYMAP_MSSQL_DEBUG=1` traces encryption byte + login resp. Re-test: HIT=hydra → promote (8th brute). | stays Alpha → re-test |
| 2026-10-30 | mssql TDS-over-TLS re-test (v0.100.18) | Kali → SQL Server 2022 container | hydra mssql:// | **BUG:** TLS handshake completed but LOGIN7-over-TLS failed ("connection error"). Root cause (code review): `ENCRYPTION=OFF` negotiates login-only encryption → the login reply returns in cleartext and the rustls read rejected it. **Fixed v0.100.19:** advertise `ENCRYPTION=ON` (whole-session) + defensive reply read (peek first byte: TLS record → rustls, cleartext TDS → parse direct) + post-login byte trace. 681/681 tests. | Hydra not run (RM not yet working). Re-test: HIT=hydra → promote (8th brute). | stays Alpha → re-test |
| 2026-10-30 | owasp-scan 1B auth re-run + 3A | Kali → DVWA (Metasploitable 2), security=low | ZAP / sqlmap | **1B PASS:** `--web-cookie 'PHPSESSID=…; security=low'` → 24pg/35ep, cookie reaches crawler + probes. **3A (user R&D, re-implemented v0.101.0):** CMDi probe (marker+time-based, reflection-vs-exec filter) + GET form-params fix (sends every field incl. `Submit` → DVWA SQLi fires) + 9 SQL fingerprints + SSRF greedy-marker FP trim → user's run: **6 findings (4 XSS, 1 SQLi, 1 CMDi), 0 FP**. 683/683 tests. | Re-run on DVWA to confirm the 6/0 vs `zap-baseline.py`. | stays Alpha (no JS) |
| 2026-10-30 | `--sI` idle scan | Kali → predictable-IPID zombie → target | nmap -sI | **PASS 9/9:** every port state (open/closed/filtered) matched nmap; predictable-IPID zombie found + confirmed. | Meets the one-real-target-agreement bar. | **Alpha → Production** (v0.101.3, user-authorized 2026-11-04) |
| 2026-10-30 | `--brute-protocol rdp` | Kali → xrdp on Kali host | hydra rdp:// | **SKIP:** xrdp (Linux) doesn't speak Windows CredSSP/NLA — both RM and hydra fail; FreeRDP negotiates a different security layer. | Needs a real Windows RDP host. | stays Alpha |
| 2026-10-31 | mssql LOGIN7 re-test (v0.101.0) + fix | Kali → SQL Server 2022 container | hydra mssql:// | **MISS → root-caused + fixed v0.101.1.** v0.100.19 fixed the encryption/read path (trace: PRELOGIN 0x01, handshake OK, LOGIN7 sent), but the server then dropped with no reply. RCA: the LOGIN7 **fixed header was 86 bytes, not the 94 MS-TDS §2.2.6.4 requires** (missing ibChangePassword/cchChangePassword/cbSSPILong) → every string offset 8 bytes short → malformed packet. Fixed v0.101.1 (header→94 + drain-not-clear TLS read fix). hydra HIT confirms the creds are valid. 684/684 tests. | Not testable from Windows. Re-test: HIT=hydra → promote (8th brute). | stays Alpha → re-test |
| 2026-10-31 | mssql promotion re-test (v0.101.1) | Kali → SQL Server 2022 container | hydra mssql:// | **PASS:** HIT `sa:Str0ng!Pass` = hydra ("1 valid password found"); `sa:WrongPass!` rejected ("no valid pair found"). The v0.101.1 LOGIN7 94-byte header fix closed it. | 8 network brute at Production (ftp/ssh/smb/mysql/postgres/ldap/vnc/mssql); rdp the only brute left Alpha. | **mssql Alpha → Production** (v0.101.2) |
| 2026-11-10 | v0.101.3 regression (17 old bugs) + Group-1 Alpha | Kali → github / scanme / DVWA / MSF2 | nmap 7.99 + v0.68.1 baseline | **Score 8.0/10 (from 6.2).** 11/17 old bugs fixed, 2 improved, 1 partial (1.A UDP), 3 present (0.B, 4.C, 5.D). owasp **1A 7/7, 0 FP**. osdb/web-crawl PASS (stay Alpha by design). New bugs: N1 crawler-logout, N2 osdb-sparse, N3 http-methods-redirect. | **Fixed — FULL batch:** 0.B/N1/N3 (v0.101.4), N5 XML (v0.101.5), 1.A UDP payloads+listener (v0.102.0), 5.D ssl-ccs label (v0.102.1), N2 osdb real scan (v0.102.2), N6 ssh-audit non-:22 (v0.102.3). Sec. 8 confirmed brute 3-way all PASS, `-A` beats nmap. **Re-validate on Kali:** esp. 1.A `sudo rustymap --sU -p 53,123,161,500 scanme.nmap.org` vs `nmap -sU` (123/ntp → open). N4 = Docker artefact, not a bug. | regression report fully closed |

## Targets in current lab

_Fill in once you've confirmed which targets are available. This list
becomes the "happy path" matrix for ongoing regression testing._

| Target | OS / version | Services exposed | Used for validating |
|---|---|---|---|
| 10.0.0.x | _e.g. Win Server 2019_ | _RDP, SMB, MSSQL_ | _RDP/MSSQL/SMB brute_ |

## Open validation tasks

Roughly grouped by feature. Tackle the high-uncertainty items first
(MSSQL TDS / RDP CredSSP), because those are where a real lab run is
most likely to reveal bugs the synthetic tests didn't.

### Brute adapters
- [x] `--brute-protocol ssh` vs `hydra ssh://` — ✅ v0.100.8 recovered testbrute:test123 (Docker OpenSSH :2222) → Production v0.100.9
- [ ] `--brute-protocol smb` vs `crackmapexec smb` — Windows + Samba
- [ ] `--brute-protocol mysql` vs `hydra mysql://` — MySQL 5.7 + 8.x + MariaDB
- [ ] `--brute-protocol postgres` vs `hydra postgres://` — verify SCRAM path is unsupported (intentional)
- [ ] `--brute-protocol ldap` vs `ldapsearch` — OpenLDAP + AD
- [ ] `--brute-protocol vnc` vs `hydra vnc://` — TightVNC / RealVNC / TigerVNC
- [ ] `--brute-protocol mssql` vs `hydra mssql://` — SQL Server 2019/2022
- [ ] `--brute-protocol rdp` vs `hydra rdp://` — Windows Server 2019/2022; verify pubKeyAuth omission consequences

### Scan accuracy
- [ ] `-O` vs `nmap -O` on 8-10 hosts (Linux, Win, BSD, router, printer)
- [ ] `-sV` vs `nmap -sV` on a representative service mix
- [ ] `--tls-grade` vs `testssl.sh` on 5 endpoints (real-world TLS configs)

### Vuln intel
- [ ] `--cve-for` — manually verify 20 matches across CPE styles
  (`openssh 7.4p1`, `nginx:1.18.0`, `apache 2.4.59-1ubuntu1`, etc.)
  → flag false positives + false negatives
- [x] `[KEV]` badge — **validate only against a CVE that is actually in
  CISA KEV.** Anchor: `CVE-2021-44228` (Log4Shell, permanent entry).
  Do NOT use CVE-2024-6387/regreSSHion or any OpenSSH CVE — none are in
  KEV. Use `--inspect-exploit-cache <CVE>`: if the Log4Shell anchor
  shows `kev:true` and your CVE doesn't, the pipeline is healthy and
  your CVE just isn't KEV-listed.

### Specialized
- [ ] `--ics-scan` against a real PLC (vs Conpot synthetic baseline)
- [ ] `--apk-scan` / `--ipa-scan` on real apps with known secret leaks
- [ ] `--threat-intel-sync` against a public MISP feed end-to-end

## Conventions

- **Don't** promote a feature based on "all our tests pass". Tests pass
  on synthetic inputs by construction. Promotion requires *one observed
  agreement with the reference tool against a real target*.
- **Do** keep this file even if entries are empty — its existence is the
  hardening commitment.
- Demotion is allowed: if a lab run shows divergence and we can't fix
  it before the next release, move the tier back down + update the note.

---

## Refactor scripting — Fase 0 (2026-12-07)

**Branch:** `refactor/fase-0-baseline` (HEAD = `745f58b`)
**Binary:** `rustymap` v0.132.0 (release, 0 warnings)
**Pre-0.6 ref:** commit `5118ac6`

### 0.4 — Baseline `--script-stats`

**Scan:** MSF2 (172.17.0.2: 22/80/3306) + DVWA (172.17.0.3: 80)
**Durata:** 13.24s

**Top 10 script per tempo totale:**

| Script | HTTP | TCP | net_ms | tot_ms | err |
|--------|------|-----|--------|--------|-----|
| http-trace-enabled | 0 | 2 | 6120 | 6122 | 2 |
| http-mediawiki-detect | 4 | 0 | 110 | 112 | 0 |
| active-http-title | 2 | 0 | 107 | 111 | 0 |
| http-opencart-detect | 4 | 0 | 80 | 88 | 0 |
| http-taiga-detect | 4 | 0 | 70 | 74 | 0 |
| http-phpmyadmin | 6 | 0 | 57 | 62 | 0 |
| http-phpinfo | 5 | 0 | 51 | 57 | 0 |
| http-server-tech | 2 | 0 | 51 | 53 | 0 |
| http-open-dir | 2 | 0 | 42 | 44 | 0 |
| http-qbittorrent-detect | 4 | 0 | 32 | 38 | 0 |

**Totali per porta web:**

| Porta | Richieste |
|-------|-----------|
| 80 | 1125 |
| 3306 | 1 |
| **TOTALE** | **1126** (1123 HTTP + 3 TCP, 670 KB) |

~560 richieste/host-web vs stima ~380: differenza 1.5× spiegata da script con
>2 richieste (phpmyadmin=6, phpinfo=5) e nx-guard. **Stesso ordine di grandezza.**

**Finding per gravità:** 3 HIGH-CVE, 1 MEDIUM-CVE, 1 high, 3 medium, 2 low, 8 info = **18 totali.**

> **Accettazione 0.4: PASS.**

### 0.5 — Corpus anti-falso-positivo

**Negativi (non devono produrre il finding target):**

| # | Container | Atteso | Misurato | Verdict |
|---|-----------|--------|----------|---------|
| N1 | neg-article (nginx + testo Grafana/Jenkins/WP) | Nessun FP grafana/jenkins/wp | Nessun FP — solo nginx-banner/server-tech/headers | **PASS** |
| N2 | neg-redis-auth (requirepass) | Nessun redis-no-auth | active-redis-info [info] "NOAUTH". Nessun redis-no-auth. | **PASS** |
| N3 | neg-redis-prot (protected mode) | redis-no-auth = info | redis-no-auth [info] "protected mode (INFO denied)" | **PASS** |
| N4 | neg-ssh (OpenSSH 8.9p1-3ubuntu0.18) | old-openssh = medium, non critical | Script old-openssh: 0 findings. CVE-correlator: [CRITICAL] CVE-2024-6387. | **PARZIALE** |
| N5 | neg-all200 (tutto 200) | Nessun FP da detect | Nessun FP — solo nginx-banner/server-tech/headers/security-txt | **PASS** |
| N6 | neg-soft404 (soft-404) | Nessun FP da not_baseline | Nessun FP — solo nginx-banner/server-tech/headers/security-txt | **PASS** |

N4 nota: il CVE-correlator opera sulla versione upstream (8.9p1 ∈ regreSSHion
range) e ignora il suffisso backport. Lo script 0.6b non può compensare perché
il correlator emette a un livello diverso. → **issue aperto #2** (vedi Gate).

**Positivi (devono produrre il finding):**

| # | Container | Atteso | Misurato | Verdict |
|---|-----------|--------|----------|---------|
| P1 | pos-nginx (nginx:alpine :80) | http-nginx-banner | http-nginx-banner [info] ✓ | **PASS** |
| P2 | (8081 non testata) | Nessuno — limite noto | N/A | **N/A** |
| P3 | pos-grafana (Grafana :8080) | http-grafana-login | 0 findings. Script eseguito (2 HTTP, 124KB), ma 0 output. | **FAIL** |
| P4 | pos-redis-open (Redis no auth) | redis-no-auth = critical | redis-no-auth [critical] + active-redis-info [critical] "INFO leaked" | **PASS** |

P3 nota: 8080 è nell'elenco porte dello script. Verifica manuale curl: `/login`
200 con `public/build/`×10, `/api/health` 200 con `database`+`version`,
nx-page `/rustymap_nx_9z8y7x7` 302 (non 200). Tutte le condizioni per il finding
sono soddisfatte. **Probabile bug nel runtime HTTP Rhai** (body troncato, redirect
handling, o risposta diversa dalla curl). → **issue aperto #1** (vedi Gate).

**Tassi:**

| Metrica | Valore |
|---------|--------|
| FP (finding target su negativo) | 0/6 = **0%** |
| FN (finding mancante su positivo) | 1/3 = **33%** (Grafana) |

### 0.6 — Confronto prima/dopo

| Container | PRIMA (5118ac6) | DOPO (HEAD) | Delta |
|-----------|-----------------|-------------|-------|
| neg-redis-prot | Nessun redis-no-auth | redis-no-auth [info] "protected mode" | **0.6a: aggiunto correttamente** |
| neg-redis-auth | active-redis-info [info] "NOAUTH" | Invariato | 0.6a confermato |
| pos-redis-open | redis-no-auth [critical] "appears to accept" | redis-no-auth [critical] "accepts commands" + INFO leaked | **0.6a: messaggio migliorato** |
| neg-article | Nessun FP | Nessun FP | 0.6c confermato |
| neg-ssh | [CRITICAL] CVE-2024-6387 | [CRITICAL] CVE-2024-6387 | 0.6b: invariato (CVE-correlator sovrasta) |
| pos-nginx | http-nginx-banner [info] | Invariato | 0.6d confermato |
| pos-grafana | 0 findings | 0 findings | FN in entrambi |

> **Accettazione 0.6:** sui negativi i FP sono 0 (N1-N6). Sui positivi P1 e P4
> confermati, P3 (Grafana) FN sia prima che dopo — **non una regressione 0.6**,
> ma un bug preesistente nel runtime.

### Gate Fase 0

| Criterio | Risultato |
|----------|-----------|
| 0.4 richieste/porta ~ stima 380 | **PASS** (560/host, 1.5×) |
| 0.5 FP = 0 | **PASS** |
| 0.5 TP ≥ 2/3 | **PASS** (P1+P4) |
| 0.6 negativi puliti dopo | **PASS** |
| 0.6 positivi restano dopo | **PARZIALE** (P3 FN preesistente) |

**Gate: PASS con 2 issue aperti (nessuno è una regressione di Fase 0):**
1. **P3 Grafana FN** — runtime HTTP / script bug (non regressione 0.6). Candidato
   diretto per Fase 1 (client HTTP condiviso + redirect `Policy::none()`): se la
   causa è il redirect seguito di default o il body troncato, 1.3a lo chiude.
2. **N4 CVE-correlator sovrasta old-openssh backport** (by design, non 0.6). Il
   correlator e lo script emettono a livelli diversi; la riconciliazione dei
   finding duplicati è lavoro di Fase 4 (Finding v2 + de-dup/precedenza).

---

## Refactor scripting — Fase 1 (2026-12-11)

**Branch:** `refactor/fase-1-engine` (HEAD = `fd9cca2`). **PRIMA** = `main`@v0.132.0
(baseline 0.4: 1126 req, 13.24s). Lab Kali eseguito dall'utente.

### 1) Richieste/porta + tempi — PRIMA vs DOPO

| Metrica | PRIMA (Fase 0) | DOPO (Fase 1) | Delta |
|---------|----------------|---------------|-------|
| Richieste porta 80 | 1125 | **310** | **-72%** (3.6×) |
| Richieste porta 3306 | 1 | 1 | invariato |
| TOTALE req | 1126 | **311** (308 HTTP + 3 TCP) | **-72%** |
| Bytes | 670 953 | **145 677** | **-78%** |
| Tempo scan | 13.24s | **5.25s** | **2.5× speedup** |

Cache HTTP (1.3b) riduce `GET /` a 1 richiesta per URL. Nessuno script oltre 31s
(deadline 30s + 1s); il più lento `http-trace-enabled` 6094ms (timeout TCP, invariato).
> **PASS** — 72% richieste in meno, 2.5× più veloce.

### 2) JSON schema v2 + script_findings
`schema_version: 2`, `script_findings: 13 entries`, jq-parseable, Finding v2
(severity/confidence/kind/title/scripts[]). > **PASS.**

### 3) P3 Grafana (era FN in Fase 0)
`[info] 172.17.0.4:8080 (http-grafana-login) — Grafana detected`. Da **0 a 1**
finding (fix 1.3a `follow:false` sulla sonda nx). > **PASS.**

### 4) Nome servizio (1.1)
Nomi corretti a runtime Rhai (`p.service.name`: 80→http, 22→ssh, 3306→mysql,
8080→http-alt) e in console. **PARZIALE in JSON:** `json_out.rs` riempie il campo
`service` dal lookup per-porta, non da `ServiceInfo.name` → chiuso nel follow-up
1.1-JSON (serializza name/tunnel dal ServiceInfo rilevato). Obiettivo del motore
(script vedono il nome) = raggiunto.

### 5) Nuovi flag
`--script-concurrency 1` e `16` OK; **seq vs par diff IDENTICO (0 differenze)**;
`--script-timeout 5` OK; `--script-arg http.follow=false` OK. > **PASS.**

### 6) Diff risultati PRIMA/DOPO
Unica differenza console: `http-server-tech` da 18→17 finding (i due finding
`http-server-tech` su stesso host:porta — Server: e X-Powered-By: — avevano lo
stesso title → dedup D1g ne tiene uno). JSON: `script_findings` aggiunto (D1i).
**Tutte le differenze sono volute (D1a–D1m).** > **PASS.**

### Gate Fase 1 — **PASS**

| Criterio | Esito |
|----------|-------|
| Richieste/porta scese vs 0.4 | PASS (1125→310, -72%) |
| Fase script più veloce | PASS (13.24s→5.25s, 2.5×) |
| Nessuno script oltre timeout+1s | PASS (max 6.1s) |
| Diff = solo differenze volute | PASS (1 diff = D1g) |
| P3 Grafana 0→1 | PASS |
| -oJ schema_version=2 + script_findings | PASS (13 entries) |
| 8081→http / 2222→ssh / 9443→http+ssl | PASS a Rhai/console; JSON chiuso nel follow-up 1.1-JSON |
| seq==par | PASS (0 diff) |

Output grezzo (oscurato) in `docs/refactor/fase1/` sul lab.

---

## Refactor scripting — Fase 2 (2026-12-13)

**Branch:** `refactor/fase-2-signatures` (HEAD = `e7b967e`), `rustymap` v0.134.0.
Motore firme dichiarative + 173 firme generate da `sig-migrate`. Lab Kali
dell'utente.

### Test: parità firme-vs-script
Due scansioni su MSF2 (172.17.0.2) + DVWA (172.17.0.3):
- **A) Script only** (baseline): built-in `.rhai` → `scripts.json` (13 finding).
- **B) Signatures only**: `--no-builtin-scripts --signatures signatures/` →
  `sigs.json` (3 finding). Confronto su `{host,port,title,severity}`.

**Parità banner (3/3 MATCH):** `http-apache-banner` (172.17.0.2:80 e
172.17.0.3:80) + `mysql-version-bnr` (172.17.0.2:3306) — host/port/title/severity
identici (differenza cosmetica: gli script aggiungono `: ` trailing
dall'interpolazione Rhai; le firme producono il messaggio pulito).

**Solo negli script (10):** `http-missing-security-headers`, `http-phpinfo`,
`http-phpinfo-exposed`, `http-phpmyadmin`, `http-server-tech` (×2),
`default-cred-likely`, `mysql-greeting`, `http-robots` — tutti script HTTP
attivi / logica non-triviale, **NON convertiti di proposito** (restano Rhai).

**Solo nelle firme: 0** (nessun falso positivo).

### Gate Fase 2 — **PASS**
| Criterio | Esito |
|----------|-------|
| Parità banner (host/port/title/severity) | PASS (3/3) |
| Nessun FP dalle firme | PASS (0 extra) |
| Nessun FN banner | PASS (3/3) |
| `--signatures` + `--no-builtin-scripts` | PASS |

> Nota copertura: i target MSF2+DVWA espongono solo banner apache/mysql (+ gli
> HTTP attivi non convertiti), quindi **solo 3 delle 173 firme** sono state
> esercitate su target reali. Il meccanismo (estrazione banner-form uniforme) è
> validato dai 5 differenziali unit + dal test parse/compile di tutte le 173;
> le altre 170 firme non sono state esercitate su servizi reali in questo lab
> (servono target con redis/ssh/ftp/smtp/… per esercitarle).

### 2.4 — attivazione + rimozione .rhai (2026-12-13, dev-box; NEEDS-KALI)

Su ok esplicito utente ("fai entrambi i lotti") le 173 firme sono state
**embeddate in `builtin()`** (scattano di default) e i **173 `.rhai` migrati
rimossi** (atomico, commit locale, non pushato).

**Scoperta durante il gate 2.4 (offline, dev-box):** il nuovo gate esaustivo
`differential_all_http_sigs_fire_on_content` ha dimostrato che **10/14 firme
http generate da 2.2 erano conversioni ROTTE** — il convertitore trasformava le
disgiunzioni (`A || B`) del `.rhai` in `all_words=[A,B]` (AND), perdeva lo
`status`, o mappava i controlli sugli header sul body. Cancellare quei 10
`.rhai` avrebbe introdotto **falsi negativi** (la firma non scattava dove
scattava lo script). Firme interessate: `cadvisor-exposed`,
`node-exporter-exposed`, `jaeger-ui-exposed`, `victoriametrics-exposed`,
`couchbase-exposed`, `mongo-express-exposed`, `http-vite-dev`,
`minio-console-exposed`, `seaweedfs-exposed`, `redpanda-admin-exposed`.

**Correzione:** le 10 riscritte a mano fedelmente in `signatures/web-exposure.toml`
(`words`=OR, `any`, `part="header"`, status ripristinato); il migratore ora
**salta** gli http con `||`/header/multi-parola invece di convertirli male. Gate
http 14/14, gate banner sig-only 159/159, suite **805 verde**, clippy verde.

**NEEDS-KALI 2.4:** una scansione `rustymap` **senza** `--signatures` deve
ritrovare di default le stesse famiglie di finding di prima (quando giravano
come `.rhai`). Target utili: redis/ssh/ftp/smtp/postgres (banner) + almeno un
servizio web-exposure tra quelli riscritti (es. MinIO :9000, node_exporter
:9100, cAdvisor :8080) per confermare i matcher `any`/header/`words`.

### Lab Kali 2.4 (2026-12-13) — PASS con 1 bug trovato+corretto

| Test | Esito | Note |
|------|-------|------|
| MSF2+DVWA default-scan (no `--signatures`) | PASS | 10 finding script + 5 firma (banner) |
| `node-exporter-exposed` su node_exporter reale | PASS | firma `web-exposure.toml` OK |
| `redpanda-admin-exposed` | **FP → FIXED** | matchava su qualsiasi Apache: `words=["ready"]` service-bound trovava "ready" nel path `/v1/status/ready` riflesso nel corpo del 404 (MSF2:80 ecc.) |

**Fix (dev-box, stesso giorno):** aggiunto `not_baseline = true` a tutte le leaf
delle 10 firme `web-exposure.toml` — il guard soft-404 (Fase 1.4) sopprime i
match sul 404/baseline della porta, quindi la firma non scatta sul 404 di un web
server generico ma scatta sull'endpoint esposto reale (non-404). Regressione
bloccata da `web_exposure_sigs_no_fp_on_generic_404` (server che 404-a-tutto e
riflette il path → 0 FP web-exposure); positivo http 14/14 ancora verde; suite
806. **NEEDS-KALI re-check:** redpanda non scatta su Apache + scatta su un
Redpanda reale (`:9644 /v1/status/ready`).
