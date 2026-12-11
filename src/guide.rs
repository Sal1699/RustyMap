use colored::Colorize;

// ── Half-Life palette ────────────────────────────────────────────
//   HL_ORANGE: logo / barre (Freeman orange)
//   HL_AMBER : HUD text
//   HL_YELLOW: HEV suit accents / esempi
//   HL_DIM   : prompt dimmed / tag discreti
//   HL_TEXT  : testo normale, quasi bianco
const HL_ORANGE: (u8, u8, u8) = (247, 129, 0);
const HL_AMBER: (u8, u8, u8) = (255, 176, 0);
const HL_YELLOW: (u8, u8, u8) = (245, 232, 46);
const HL_DIM: (u8, u8, u8) = (140, 90, 20);
const HL_TEXT: (u8, u8, u8) = (220, 220, 210);

pub fn print_guide() {
    banner();
    toc();

    category("ESSENTIALS");
    section("TARGET");
    line("<TARGET>              IP, hostname, CIDR, range o più target separati");
    example("rustymap 192.168.1.1");
    example("rustymap example.com");
    example("rustymap 10.0.0.0/24");
    example("rustymap 10.0.0.1-50 192.168.1.1");

    section("PORTE");
    line("-p, --ports SPEC      Porte da scansionare (default: 1-1000)");
    line("--all-ports           Alias per -p-");
    line("-F, --fast            Top 100 porte (alias --top-ports 100)");
    line("-r                    Non randomizzare l'ordine porte (override)");
    line("--exclude-ports SPEC  Escludi porte (numeri/range/alias: ssh,smb,rdp,web,db…)");
    example("rustymap -p 22 10.0.0.5");
    example("rustymap -p 22,80,443 10.0.0.5");
    example("rustymap -p 1-1000 10.0.0.5");
    example("rustymap -p - 10.0.0.5              # tutte le 65535");

    category("SCAN");
    section("TIPI DI SCAN");
    line("--sT                  TCP connect (3-way handshake, no privilegi)");
    line("--sS                  TCP SYN half-open (admin + Npcap; auto-fallback driver-less)");
    line("--syn-emulated        Forza --sS senza driver (SO_LINGER=0, no admin)");
    line("--ipv4-only           Scarta gli AAAA dopo la risoluzione DNS");
    line("--ipv6-only           Scarta gli A dopo la risoluzione DNS");
    line("--traceroute          Traceroute via tracert/traceroute di sistema");
    line("--trace-hops N        Hop massimi (default 20)");
    line("--topology FILE       Scrive grafo Graphviz DOT della topologia");
    line("--tui                 Apre browser TUI dei risultati (q per uscire)");
    line("--exclude SPEC        Esclude IP/CIDR/range (ripetibile, virgole ok)");
    line("--exclude-file FILE   File con un host/CIDR per riga da escludere");
    line("-A, --aggressive      Combo: --sV -O --traceroute + scripts/ se presente");
    line("--top-ports N         Scansiona le N porte più comuni (override -p)");
    line("--reason              Mostra perché lo stato è quello (syn-ack, rst, …)");
    line("--randomize-hosts     Randomizza l'ordine degli host");
    line("--oA PREFIX           Scrive tutti i formati (txt/gnmap/json/html/md)");
    line("-R                    Forza reverse DNS su ogni IP target");
    line("--host-timeout SEC    Abbandona host dopo N secondi (--sT e scan raw --sS/…, 0=off)");
    line("--stats-every SEC     Stampa progress ogni N secondi durante lo scan");
    line("--data-string STR     Payload ASCII custom sui pacchetti raw");
    line("--data-hex/--data HEX Payload hex custom sui pacchetti raw (0x… ok; --data = nmap)");
    line("--script-arg K=V      Argomento per gli script Rhai (ripetibile)");
    line("--list-scans          Lista le scansioni nel db SQLite e esce");
    line("--open                Mostra solo le porte aperte (anche con -v)");
    line("--iL FILE             Legge target da file (uno per riga, # commenti)");
    line("--oX FILE             Output XML compatibile nmap (zenmap/msf)");
    line("--decoy-random N      Aggiunge N decoy IP casuali ai --decoys");
    line("--max-rate PPS        Cap a PPS pacchetti/sec (--fast-engine: pacer preciso; altrove via scan-delay)");
    line("--min-rate PPS        Floor della finestra di congestione del --fast-engine (Fase 31)");
    line("--sF                  TCP FIN scan");
    line("--sN                  TCP NULL scan (nessun flag)");
    line("--sX                  TCP Xmas scan (FIN+PSH+URG)");
    line("--sA                  TCP ACK scan (mapping firewall)");
    line("--sW                  TCP Window scan (RST window field → open/closed)");
    line("--sM                  TCP Maimon scan (FIN+ACK, BSD-derived stacks)");
    line("--sL                  List scan: risolve target con PTR e esce");
    line("--sU                  UDP scan");
    line("--sY                  SCTP INIT scan (raw, root/Npcap)");
    line("--sZ                  SCTP COOKIE-ECHO scan (raw, root/Npcap)");
    line("-b, --ftp-bounce R    FTP bounce scan: scansiona il target ATTRAVERSO");
    line("                      un relay FTP ([user:pass@]host[:port]). Rileva");
    line("                      relay bounce-capable (misconfig); i server moderni");
    line("                      rifiutano (bene)");
    line("--quic                Scan QUIC/HTTP-3 (UDP): Version-Negotiation trigger");
    line("                      → rileva server HTTP/3 ed enumera le versioni QUIC");
    line("--web-scan            Web attack-surface: grade security-header A-F,");
    line("                      rileva WAF/CDN, sonda path sensibili (.env/.git/");
    line("                      actuator-heapdump/swagger/graphql/backup/ssh-key),");
    line("                      metodi HTTP pericolosi (PUT/DELETE/TRACE), CORS");
    line("                      reflection, flag cookie. Soft-404 baseline per");
    line("                      sopprimere i falsi positivi sui server catch-all.");
    line("                      Fase 33: tech-fingerprint (CMS/framework/lib/versione),");
    line("                      analisi CSP/COOP/COEP, scoperta endpoint da HTML/JS,");
    line("                      secret leak nel body");
    line("--tls-scan            HTTPS/TLS: matrice versioni 1.0-1.3, ALPN (h2/");
    line("                      http1.1), HSTS, fingerprint attivo JARM, e");
    line("                      certificato (subject/issuer/SAN/scadenza + flag");
    line("                      scaduto/self-signed/chiave-debole/SHA1)");
    line("--ipv6-sweep PREFIX   Sweep /64: sonda gli IID manuali comuni (::1/::53/");
    line("                      ::80/::443/vanity) → host vivi + intel indirizzo");
    line("--PY [PORT]           SCTP INIT ping (host discovery; default port 80)");
    line("--PM                  ICMP Address Mask ping (type 17)");
    line("--PO PROTO            IP-protocol ping (1=ICMP, 17=UDP, 132=SCTP, 47=GRE)");
    line("--ttl N               IP TTL custom (alias di --ip-ttl)");
    line("fe80::1%eth0          IPv6 link-local con zone-ID — supportato come target");
    line("--os-fp-v6 HOST       IPv6 OS fingerprint (probe SYN/ACK raw → classifier");
    line("                      stack window-scale/TS/SACK + hop-limit). Ogni target");
    line("                      IPv6 mostra anche 'IPv6 address intel': EUI-64→MAC→");
    line("                      vendor, privacy RFC4941, Teredo/6to4, low-byte manuale");
    line("--os-fp-v6-port N     Probe port per --os-fp-v6 (default 80)");
    line("--checkpoint F.state  Salva progress dello scan in F.state per resume");
    line("--resume-from F.state Riprende uno scan da un checkpoint file");
    line("--stylesheet URL      Embedda XSL nell'XML output (browser-friendly)");
    line("--iR N                N target IPv4 pubblici random (richiede --internet-consent)");
    line("--internet-consent    Conferma autorizzazione per --iR");
    line("--snmp-enum HOST      SNMP v1 enum (community common + MIB-2 system)");
    line("--snmp-community CSV  Community extra per --snmp-enum");
    line("--nbt-enum HOST       NetBIOS NBSTAT (UDP/137): hostname/workgroup/MAC");
    line("--ldap-enum HOST      LDAP anonymous bind + rootDSE");
    line("--ldap-port N         Override porta LDAP (default 389)");
    line("--sR HOST             RPC portmap dump (NFS/mountd/nlockmgr/…)");
    line("--rpc-udp             Usa UDP/111 invece di TCP/111 per --sR");
    line("--smb-deep HOST       SMB pre-auth deep enum (NTLMSSP CHALLENGE)");
    line("--cms-detect URL      Identifica WordPress/Joomla/Drupal + versione");
    line("--http-methods URL    OPTIONS + probe PUT/DELETE/MOVE/TRACE/PATCH");
    line("--shellshock URL      Probe CVE-2014-6271 su path CGI comuni");
    line("--webdav-probe URL    PROPFIND + flag IIS6 CVE-2017-7269 + write-methods");
    line("--csp-cors URL        Deep audit CSP weaknesses + CORS Origin-reflection");
    line("--vuln-ms17-010 HOST  EternalBlue indicator (Trans2 SESSION_SETUP probe)");
    line("--vuln-ssl-ccs HOST   TLS ChangeCipherSpec injection (CVE-2014-0224)");
    line("--vuln-ssl-dh HOST    Logjam: DHE_EXPORT acceptance + DH prime bit-length");
    line("--vuln-ssl-port N     Override porta TLS per --vuln-ssl-* (default 443)");
    line("--vuln-known-key HOST SPKI SHA-256 vs DB chiavi compromesse (Debian PRNG ecc.)");
    line("--cve-for BANNER      Match product/version contro NVD cache (CVE + CVSS + KEV)");
    line("                      Output: [KEV] badge + EXPLOIT column (ExploitDB/MSF/Nuclei)");
    line("                      KEV hits ordinano in cima indipendentemente dal CVSS");
    line("--cve-for-limit N     Tetto risultati --cve-for (default 25)");
    line("--dhcp-discover       Broadcast DHCP DISCOVER → harvest DHCP server offers");
    line("--mdns-discover       Multicast mDNS (224.0.0.251:5353) — Bonjour/Avahi inventory");
    line("--llmnr-probe         LLMNR poisoning surface check (Responder-style)");
    line("--llmnr-probe-name X  Custom name per --llmnr-probe");
    line("--wsdd-probe          WS-Discovery (Windows + printer multicast)");
    line("--nbt-broadcast       NetBIOS broadcast sweep");
    line("--discover-wait SEC   Wait time per i probe multicast/broadcast (default 3)");
    line("--osscan-guess N      Top-N candidati OS con confidence%% (nmap-style)");
    line("--cpe-out             Emette CPE 2.3: OS guess + CPE applicativo per");
    line("                      servizio rilevato (anche in XML <cpe>/JSON)");
    line("--osdb-submit H:LABEL Genera submission pack per il community OS-DB");
    line("--osdb-submit-out F   Scrive il pack su file invece di stdout");
    line("--os-fp-v6-multi H    IPv6 OS-fp multi-port (confidence boost se ≥2 agree)");
    line("--os-fp-v6-ports CSV  Porte per --os-fp-v6-multi (default 22,80,443)");
    line("--max-hostgroup N     Cap batch size sotto --max-parallel (nmap-style)");
    line("--scan-stats N        Stats live ogni N secondi (probes/sec, RTT, peak, RSS)");
    line("--msf-url URL         msfrpcd endpoint (https://host:55553/api/1.0)");
    line("--msf-user/pass/token Credenziali msfrpcd (token o user+pass)");
    line("--msf-insecure        Accetta certificati TLS invalidi");
    line("--msf-ping            Test connessione (chiama core.version)");
    line("--msf-import WS       Importa l'ultimo scan in workspace WS");
    line("--msf-suggest-cve C   Cerca moduli MSF che matchano CVE-XXXX-NNNN");
    line("--msf-suggest         Dopo lo scan, cerca moduli MSF per OGNI CVE");
    line("                      correlato sui target + stampa righe RHOSTS pronte");
    line("                      (read-only module.search; serve --msf-url + auth)");
    line("--msf-fire MODULE     Esegui modulo MSF (richiede --msf-fire-confirm + prompt)");
    line("--msf-fire-exploits   Promuove --msf-fire ad esecuzione exploit-class");
    line("--msf-fire-allow-low  Consente moduli rank=manual/low");
    line("--msf-fire-opt K=V    Datastore option per --msf-fire (ripetibile)");
    line("--brute-protocol P    Bruteforce: ftp|http-basic|http-form|telnet|smtp|pop3|imap|snmp|ssh|smb|mysql|mssql|postgres|ldap|vnc|rdp");
    line("--brute-target H[:P]  Target per --brute-protocol (porta default per protocol)");
    line("--brute-userlist F    File con username (uno per riga)");
    line("--brute-passlist F    File con password (uno per riga)");
    line("--brute-userpass F    File con coppie user:pass (uno per riga)");
    line("--brute-pair U:P      Test pair singolo");
    line("--brute-rate N        Tentativi/sec (default 1)");
    line("--brute-max-tries N   Cap totale (default 1000)");
    line("--brute-default-creds-only  Modalità sicura ~120 vendor defaults (skip consent)");
    line("--brute-confirm-authorized  OBBLIGATORIO oltre la modalità default-creds-only");
    line("--brute-http-url URL  URL per http-basic");
    line("--brute-form-spec S   url=URL,user=FIELD,pass=FIELD,fail=MARKER per http-form");
    line("--sI ZOMBIE[:PORT]    Idle/zombie scan (spoof via host con IPID incrementale)");
    line("--sO                  IP protocol scan (TCP/UDP/ICMP/GRE/OSPF/SCTP…)");
    example("rustymap --sT 10.0.0.5");
    example("rustymap --sS -p 1-65535 10.0.0.5");
    example("rustymap --sU -p 53,123,161 10.0.0.5");
    example("rustymap --sY -p 80,443,2049 10.0.0.5     # SCTP INIT scan");
    example("rustymap --PY 80 --PM 10.0.0.0/24         # SCTP+netmask host discovery");
    example("rustymap --PO 132 10.0.0.5                # IP-proto ping (SCTP)");
    example("rustymap --sS --ttl 200 10.0.0.5          # SYN scan con TTL custom");
    example("rustymap --sT 'fe80::1%eth0' -p 22         # IPv6 link-local con zone");
    example("rustymap --os-fp-v6 2001:db8::42");
    example("rustymap 2001:db8::/120                    # IPv6 CIDR (cap a /112)");
    example("rustymap --checkpoint scan.state 10.0.0.0/24");
    example("rustymap --resume-from scan.state          # ripende dopo CTRL-C");
    example("rustymap --oX scan.xml --stylesheet rustymap.xsl 10.0.0.5");
    example("rustymap --iR 100 --internet-consent --top-ports 10");
    example("rustymap --snmp-enum 10.0.0.5                          # SNMP system MIB");
    example("rustymap --snmp-enum 10.0.0.5 --snmp-community lab,monitor");
    example("rustymap --nbt-enum 10.0.0.5                           # NetBIOS host info");
    example("rustymap --ldap-enum dc01.example.com                  # rootDSE AD");
    example("rustymap --sR 10.0.0.5                                 # RPC portmap dump");
    example("rustymap --smb-deep 10.0.0.5                           # NTLMSSP info");
    example("rustymap --cms-detect https://target.example.com");
    example("rustymap --http-methods https://target/api/");
    example("rustymap --shellshock https://target.example.com");
    example("rustymap --webdav-probe http://target/dav/");
    example("rustymap --csp-cors https://target.example.com");
    example("rustymap --vuln-ms17-010 10.0.0.5");
    example("rustymap --vuln-ssl-ccs 10.0.0.5 --vuln-ssl-port 443");
    example("rustymap --vuln-ssl-dh 10.0.0.5");
    example("rustymap --vuln-known-key 10.0.0.5");
    example("rustymap --cve-for 'openssh 7.4p1'");
    example("rustymap --cve-for nginx:1.18.0");
    example("rustymap --dhcp-discover                  # rogue-DHCP check");
    example("rustymap --mdns-discover --discover-wait 5");
    example("rustymap --llmnr-probe                    # LLMNR poison check");
    example("rustymap --wsdd-probe                     # Windows discovery");
    example("rustymap --nbt-broadcast                  # NBT sweep");
    example("rustymap -O --osscan-guess 5 10.0.0.5      # top-5 OS candidates");
    example("rustymap -O --cpe-out 10.0.0.5             # CPE 2.3 emission");
    example("rustymap --osdb-submit '10.0.0.5:Ubuntu 22.04 server'");
    example("rustymap --os-fp-v6-multi 2001:db8::42 --os-fp-v6-ports 22,80,443,3389");
    example("rustymap --max-hostgroup 64 --max-parallel 500 10.0.0.0/16");
    example("rustymap --scan-stats 5 10.0.0.0/24      # stats line ogni 5s");
    example("cargo bench                              # criterion micro-bench harness");
    example("rustymap --msf-url https://127.0.0.1:55553/api/1.0 --msf-token TOK --msf-ping");
    example("rustymap --msf-suggest-cve CVE-2021-44228 --msf-url ... --msf-token ...");
    example("rustymap --msf-import lab --msf-url ... --msf-token ... 10.0.0.5  # scan + push");
    example("rustymap --msf-fire auxiliary/scanner/smb/smb_version --msf-fire-confirm --msf-fire-opt RHOSTS=10.0.0.5 --msf-url ... --msf-token ...");
    example("rustymap --brute-protocol ftp --brute-target 10.0.0.5 --brute-default-creds-only");
    example("rustymap --brute-protocol smtp --brute-target mail.lab --brute-userlist u.txt --brute-passlist p.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol snmp --brute-target 10.0.0.5 --brute-passlist communities.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol http-basic --brute-http-url https://lab/admin --brute-default-creds-only");
    example("rustymap --brute-protocol http-form --brute-form-spec 'url=https://app/login,user=username,pass=password,fail=Invalid' --brute-default-creds-only");
    example("rustymap --brute-protocol ssh --brute-target 10.0.0.5 --brute-default-creds-only");
    example("rustymap --brute-protocol smb --brute-target 10.0.0.5 --brute-userlist u.txt --brute-passlist p.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol mysql --brute-target db.lab --brute-userpass mysql-defaults.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol postgres --brute-target pg.lab --brute-default-creds-only");
    example("rustymap --brute-protocol ldap --brute-target dc01:389 --brute-pair 'cn=admin,dc=lab:secret' --brute-confirm-authorized");
    example("rustymap --brute-protocol vnc --brute-target 10.0.0.5 --brute-passlist common.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol mssql --brute-target sql.lab --brute-userpass mssql-defaults.txt --brute-confirm-authorized");
    example("rustymap --brute-protocol rdp --brute-target 10.0.0.5 --brute-pair 'Administrator:Passw0rd!' --brute-confirm-authorized");
    example("rustymap --sI 192.168.1.100:80 10.0.0.5");

    section("HOST DISCOVERY");
    line("--Pn                  Salta discovery (tratta tutti gli host come up)");
    line("--sn                  Solo ping/discovery (no port scan): per host up mostra PTR,");
    line("                      latenza, MAC+vendor (ARP on-LAN); onora --oN/--oG/--oJ/--oJL/--oX");
    line("--PE                  ICMP echo ping (raw, admin)");
    line("--PR                  ARP discovery (LAN only; auto-detect same /24)");
    line("--PS, --PA, --PU      Variant ping types (alias)");
    line("--PP                  ICMP timestamp ping (type 13, fallback per --PE)");
    example("rustymap --sn 10.0.0.0/24           # ping sweep");
    example("rustymap --sn --oG up.gnmap 10.0.0.0/24   # sweep → lista host up grepable");
    example("rustymap --Pn --sT 10.0.0.5         # scan forzato");
    example("rustymap --PE --sn 10.0.0.0/24      # ICMP ping sweep");

    section("TIMING & PERFORMANCE");
    line("-t, --timing 0-5      Template (0=paranoid ... 3=default ... 5=insane)");
    line("--max-parallel N      Max connessioni parallele (default 500)");
    line("--host-parallel N     [opt-in] scansiona N HOST insieme su sweep connect-scan");
    line("                      (override dell'auto 1->16); budget-fd GLOBALE condiviso");
    line("                      (=--max-parallel) → niente EMFILE. 0=auto (default)");
    line("--timeout MS          Timeout per connessione, limite SUPERIORE (default 1500):");
    line("                      una volta osservati gli RTT reali, l'attesa per-porta si");
    line("                      restringe verso ~10×RTT (floor adattivo) — una porta");
    line("                      filtered su LAN non costa più l'intero timeout");
    line("--scan-delay MS       Ritardo fra probe per host");
    line("--adaptive            Rate limiting adattivo (auto-tune)");
    line("--fast-engine         [sperimentale, opt-in] motore raw burst-send + collect async");
    line("                      (Linux: batch sendmmsg) per --sS/--sA/--sW/--sF/--sN/--sX/--sM.");
    line("                      Fase 31: finestra di congestione (cwnd AIMD) limita i probe in volo");
    line("                      — niente più flood sul full-port; --max-parallel la cappa, --max-rate");
    line("                      la pace, --min-rate la floora. Da ri-validare prima di renderlo default.");
    line("--legacy-engine       forza il motore per-probe legacy (default attuale; vince su --fast-engine)");
    example("rustymap -t4 --max-parallel 1000 10.0.0.0/24");
    example("sudo rustymap --sS --fast-engine -F 10.0.0.0/24   # engine sperimentale opt-in");
    example("rustymap -t1 --scan-delay 500 10.0.0.5   # low-and-slow");
    example("rustymap --adaptive 10.0.0.0/24");

    section("SERVICE & OS DETECTION");
    line("--sV                  Probe servizi/versione (banner + probe attivi)");
    line("                      (protocolli binari: SMB 445/139 → dialetto +");
    line("                       OS build/host/dominio via NTLMSSP, MSRPC 135 →");
    line("                       bind DCE/RPC, VMware authd 902)");
    line("--version-intensity N Aggressività 0-9 (default 5; ≥7 attiva probe TLS");
    line("                       + -sV DIETRO TLS: identifica il servizio dentro HTTPS/");
    line("                       8443 ecc. — es. lighttpd-on-443, non più 'ssl/https')");
    line("--version-light       Alias di --version-intensity 2");
    line("--version-all         Alias di --version-intensity 9");
    line("--nmap-service-probes FILE  Carica nmap-service-probes: match/softmatch extra +");
    line("                      replay dei Probe del DB (payload/ports/rarity) durante -sV");
    line("--osscan-limit        -O solo su host con almeno una porta open/closed");
    line("                      (su porte TLS aggancia anche cert + protocollo;");
    line("                       con HTTP aperto estrae vendor/model/firmware");
    line("                       per Hikvision, Dahua, Axis, Reolink, Foscam,");
    line("                       HP/Brother/Canon/Epson, MikroTik, Ubiquiti,");
    line("                       TP-Link, Netgear, ASUS, Synology, QNAP,");
    line("                       Cisco, Fortinet, pfSense, OPNsense");
    line("                       + web tech Wappalyzer-style: CMS, framework,");
    line("                       JS lib, CDN, cloud, WAF — con versione)");
    line("-O, --os              Fingerprinting OS (TTL + porte/banner + stack TCP)");
    line("                      (device-class auto: router/camera/printer/NAS/IoT…;");
    line("                       match su DB firme integrato → OS+versione, ISN");
    line("                       sequence-prediction, e con raw socket la suite");
    line("                       secondaria T2-T7/ECN/ICMP-IE/UDP-U1 con blocco");
    line("                       fingerprint nmap-style S/A/O/RD/Q/CC + SEQ/GCD/");
    line("                       ISR/SP e guard anti-RST del kernel; IPv6 via -6)");
    example("rustymap --sT --sV 10.0.0.5");
    example("rustymap --sS --sV -O 10.0.0.5");

    category("EVASION & STEALTH");
    section("EVASIONE FIREWALL / IDS");
    line("--evasion PRESET          stealth | aggressive | paranoid | ghost");
    line("--stack-profile NOME      windows11 | linux6 | macos | freebsd | android14");
    line("--scanflags FLAGS         Flag TCP custom (es. SYN,ECE oppure 0x42)");
    line("--source-port PORT        Porta sorgente fissa (53, 80, 88...)");
    line("--decoys IP,IP,...        IP sorgente decoy (spoofed)");
    line("--decoy-preping           SYN benigni dai decoy prima del probe reale");
    line("--ip-ttl N                TTL IP custom");
    line("--ttl-jitter N            TTL jitter ±N per probe");
    line("--data-length N           Appende N byte di padding random");
    line("-f, --fragment            Frammenta IP in pezzi piccoli");
    line("--mtu N                   Dim. frammento (multiplo di 8)");
    line("--frag-overlap            Frammenti sovrapposti (avanzato)");
    line("--frag-random-order       Invia i frammenti in ordine casuale (Fase 35, anti-IDS)");
    line("--badsum                  Checksum TCP invalido (rileva stateful FW/IDS)");
    line("--ja3 BROWSER             Stampa JA3/JA4 di chrome|firefox|safari|all (fingerprint TLS)");
    line("--jitter MS               Jitter gaussiano fra probe");
    line("--rotate-evasion          Ruota TTL/src-port/padding per probe");
    line("--randomize-ports         Ordine porte casuale");
    example("rustymap --sS --evasion ghost 10.0.0.5");
    example("rustymap --sS --stack-profile windows11 --source-port 53 10.0.0.5");
    example("rustymap --sS --scanflags SYN,ECE -f --mtu 8 10.0.0.5");
    example("rustymap --sS --decoys 10.0.0.1,10.0.0.2 --decoy-preping 10.0.0.5");
    example("rustymap --sS --ttl-jitter 8 --rotate-evasion 10.0.0.0/24");
    example("rustymap --sS --evasion ghost --frag-random-order 10.0.0.5");
    example("rustymap --ja3 chrome   # fingerprint TLS browser di riferimento");

    category("OUTPUT & PERSISTENCE");
    section("OUTPUT");
    line("--oN FILE             Output testuale");
    line("--oG FILE             Output grepable");
    line("--oJ FILE             Output JSON (schema v1)");
    line("--oJL FILE            Output JSON-lines (1 oggetto per host, ndjson; jq/pipeline)");
    line("                      FILE = '-' → su stdout (sopprime il report console, nmap-style)");
    line("--oH FILE             Report HTML interattivo (filtro host/servizio, filtro rischio, riepilogo)");
    line("--oMd FILE            Report Markdown");
    line("--template TPL --oT FILE   Template Tera custom");
    line("-v / -vv / -vvv       Verbosita: RTT+reason+porte chiuse / colonne extra / log [net]/[probe]");
    line("--output-style S      Console: rich (pro, descrittivo — default) | terse (tabella nmap)");
    line("--no-color            Disabilita i colori");
    line("--color               Forza i colori anche in pipe (auto-off se non-TTY, NO_COLOR, CI)");
    example("rustymap --sT --oN scan.txt --oJ scan.json 10.0.0.5");
    example("rustymap --sS --output-style terse 10.0.0.5   # tabella compatta nmap-like");
    example("rustymap --sT --oH report.html 10.0.0.0/24");
    example("rustymap --sT --template my.tera --oT out.txt 10.0.0.5");

    section("EXIT CODE");
    line("0  pulito: scan completato, nessun finding");
    line("1  finding: CVE correlate, finding di script, o TLS deprecato/debole");
    line("2  errore di scan (fallimento runtime/IO)");
    line("3  errore di configurazione (flag errati, profilo illeggibile, spec non valida)");
    line("130  interrotto (Ctrl-C)");

    section("DATABASE & DIFF");
    line("--db FILE             Path SQLite (default: ./rustymap.db se esiste, altrimenti dir dati utente)");
    line("--no-db               Disabilita persistenza");
    line("--diff                Mostra diff rispetto alla scansione precedente");
    example("rustymap --sT --db lab.db 10.0.0.5");
    example("rustymap --sT --diff 10.0.0.5");

    section("TAG");
    line("--tag IP[:PORT]=NOME  Aggiunge tag a ip/porta (ripetibile)");
    line("--list-tags           Elenca i tag salvati");
    line("--tag-ip IP           Filtra --list-tags per IP");
    example("rustymap --tag 10.0.0.5=dmz");
    example("rustymap --tag 10.0.0.5:22=prod-ssh");
    example("rustymap --list-tags --tag-ip 10.0.0.5");

    category("DNS & NETWORK INSPECTION");
    section("DNS");
    line("--dns-enum DOMINIO    Brute-force sottodomini (+ NS/MX/TXT/SOA + wildcard-filter)");
    line("--dns-wordlist FILE   Wordlist custom per --dns-enum");
    line("--dns-reverse CIDR    Reverse-DNS sweep (PTR) su un range");
    line("--dns-ct APEX         Subdomain via Certificate Transparency (crt.sh, passivo)");
    line("--takeover-check D    CNAME → 17 dangling-provider fingerprints (S3/Heroku/Azure…)");
    line("--origin-discovery D  Origin-IP dietro CDN: MX + SPF ip4: + sottodomini comuni");
    line("--dns-security D      Audit DNSSEC + CAA + DANE/TLSA + SPF/DMARC qualifiers + MX");
    line("--http-enum           Path enumeration su porte HTTP open dopo lo scan");
    line("--ssl-enum            Enumera TLS 1.0/1.1/1.2/1.3 + cipher su porte TLS open");
    line("--tls-grade           Grade A+/F + DROWN/POODLE/Heartbleed PoC (read-only)");
    line("--ssh-audit           SSH KEX/cipher/host-key/MAC enum (RFC 4253 KEXINIT)");
    line("--smb-audit           SMB dialect + signing (flag SMBv1 + signing-not-required)");
    line("--rdp-audit           RDP X.224 negotiation (flag legacy RDP + missing NLA)");
    line("--smtp-audit          STARTTLS + AUTH mechanisms su 25/465/587");
    line("--auth-audit          Shortcut: ssh + smb + rdp + smtp insieme");
    line("--web-crawl URL       BFS crawler (forms + params + links, robots.txt aware)");
    line("--crawl-depth N       Profondità max del crawl (default 3)");
    line("--crawl-max-urls N    Tetto numero URL (default 200)");
    line("--web-cookie HEADER   Cookie da iniettare (es. \"session=abc; csrf=…\")");
    line("--no-robots           Ignora robots.txt durante --web-crawl");
    line("--owasp-scan URL      Crawl + probe XSS/SQLi/CMDi/LFI/open-redirect/SSRF");
    line("--owasp-checks LIST   Subset: xss,sqli,redirect,ssrf,cmdi,lfi");
    line("--cloud-buckets SEED  Enum public S3/GCS/Azure (~30 permutazioni dal seed)");
    line("--cloud-buckets-limit N  Tetto permutazioni provate (default 30)");
    line("--cloud-metadata      Probe IMDS 169.254.169.254 (AWS/GCP/Azure/OpenStack)");
    line("--cloud-metadata-via URL  Probe IMDS via SSRF prefix sul target");
    line("--cloud-fingerprint D Identifica AWS/GCP/Azure/Cloudflare/Akamai/Fastly da DNS");
    line("--apk-scan FILE       Static APK: manifest perms+components, dex secrets+pinning,");
    line("                      tracker/SDK rilevati (AdMob/Firebase/Facebook/AppsFlyer…)");
    line("--ipa-scan FILE       Static IPA: Info.plist (ATS, URL schemes), binary secrets");
    line("--compliance FW       Eval findings vs framework: pci-dss|hipaa|nist-800-53|iso-27001|cis");
    line("                      Failed controls includono remediation per-finding-kind");
    line("--compliance-report F Scrive un report Markdown del risultato compliance");
    line("--executive-summary   Stampa narrativa + top services + esposizioni sensibili");
    line("--oP FILE.pdf         Scrive report PDF (printpdf, no system deps)");
    line("--oSvg FILE.svg       Scrive topology SVG self-contained (no Graphviz)");
    line("--diff-against F.json Diff vs un --oJ precedente (no --db needed)");
    line("--wizard              Wizard interattivo che assembla un comando rustymap");
    line("--recommend HOST      Probe rapido + suggerisce i flag più utili");
    line("--save-profile F.toml Salva l'invocation corrente come profilo TOML");
    line("--history [N]         Mostra le ultime N scan (default 20)");
    line("--history-clear       Tronca lo storico delle scansioni");
    line("--siem-format FMT     Output SIEM: cef|leef|ecs|syslog");
    line("--siem-out FILE       File destinazione SIEM events (richiede --siem-format)");
    line("--sarif FILE          Report SARIF 2.1.0 per CI code-scanning (findings + porte)");
    line("--threat-intel-misp U Sync IoC MISP nel cache locale");
    line("--misp-api-key KEY    API key MISP");
    line("--misp-days N         Giorni di lookback MISP (default 30)");
    line("--threat-intel-match  Confronta target con IoC cached → flag matches");
    line("--ics-scan HOST       ICS/SCADA: Modbus 502, S7 102, DNP3 20000, EnIP 44818, BACnet 47808");
    line("--iot-discover HOST   IoT unicast: mDNS 5353, SSDP 1900, CoAP 5683");
    line("--mobile-discover HOST  Device mobile: Android ADB 5555, iOS lockdownd 62078, Apple mDNS");
    line("--container-scan HOST Docker (2375/6) + K8s API (6443/8443) + Kubelet (10250/55) + etcd + Consul");
    line("--detect-preview      Anteprima statica: cosa vedrebbe un defender della tua scan");
    line("--delay-jitter PCT    Randomizza ±N% lo --scan-delay (anti-pattern semplici)");
    line("--explain ARGS        Spiega ogni flag dell'invocation in linguaggio piano");
    line("--explain last        Spiega l'ultima scan recorded in --history");
    line("--script-list         Catalogo plugin Rhai (built-in + user) con metadati");
    line("--script-info NAME    Dettaglio metadati di un singolo plugin");
    line("--script-category CAT Filtra per categoria (web|db|ssh|tls|container|smb…)");
    line("--script-tag TAG      Filtra per tag (jwt, no-auth, owasp-aXX…)");
    line("--script-severity SEV Filtra per severity (info|low|medium|high|critical)");
    line("--script-cve CVE-ID   Trova plugin che verificano un CVE specifico");
    line("--script-catalog FILE Esporta tutto il catalogo (.json o .md)");
    line("--notify URL          Webhook su completion (ntfy://topic, slack://hook, https://)");
    line("--progress            Barra di avanzamento con % ed ETA reali (porte risolte/totali)");
    line("--dns-sniff           Sniff DNS sulla rete (admin + Npcap)");
    line("--dns-spoof D=IP      Spoof risposte DNS (ripetibile)");
    line("--iface NOME          Interfaccia per sniff/spoof");
    line("-n, --no-dns          Niente risoluzione DNS sui target");
    line("--scan-loopback       Scansiona un host che risolve a loopback (default: rifiuta — 0.B)");
    example("rustymap --dns-enum example.com");
    example("rustymap --dns-reverse 10.0.0.0/24");
    example("rustymap --dns-sniff --iface Ethernet");
    example("rustymap --dns-spoof example.com=10.0.0.5 --iface Ethernet");
    example("rustymap --takeover-check abandoned.example.com");
    example("rustymap --origin-discovery example.com");
    example("rustymap --dns-security example.com");
    example("rustymap --tls-grade --ssl-enum -p 443 example.com");
    example("rustymap --auth-audit -p 22,445,3389,587 10.0.0.5");
    example("rustymap --web-crawl https://target/ --crawl-depth 4");
    example("rustymap --owasp-scan https://target/ --owasp-checks xss,sqli");
    example("rustymap --owasp-scan https://target/ --web-cookie \"session=abc\"");
    example("rustymap --cloud-buckets acme.com");
    example("rustymap --cloud-metadata             # da dentro una VM");
    example("rustymap --cloud-metadata-via 'https://target/?u='");
    example("rustymap --cloud-fingerprint cdn.example.com");
    example("rustymap --apk-scan app-release.apk");
    example("rustymap --ipa-scan MyApp.ipa");
    example("rustymap --auth-audit --tls-grade --compliance pci-dss 10.0.0.5");
    example("rustymap --auth-audit --compliance cis --compliance-report cis.md target");
    example("rustymap --executive-summary --oP report.pdf --oSvg map.svg 10.0.0.0/24");
    example("rustymap --diff-against baseline.json --oJ now.json 10.0.0.0/24");
    example("rustymap --wizard");
    example("rustymap --recommend example.com");
    example("rustymap --sV --auth-audit --save-profile lab.toml 10.0.0.5");
    example("rustymap --history 50");
    example("rustymap --siem-format ecs --siem-out events.jsonl 10.0.0.0/24");
    example("rustymap --sS --sV --sarif scan.sarif 10.0.0.0/24   # per GitHub code-scanning");
    example("rustymap --siem-format cef --siem-out events.cef --auth-audit 10.0.0.5");
    example("rustymap --threat-intel-misp https://misp.lab.example --misp-api-key XXX");
    example("rustymap --threat-intel-match --auth-audit 10.0.0.0/24");
    example("rustymap --notify discord://discord.com/api/webhooks/...");
    example("rustymap --notify teams://outlook.office.com/webhook/...");
    example("rustymap --notify 'jira://alice:tok@jira.example.com/SEC?type=Bug'");
    example("rustymap --ics-scan 10.0.0.50          # PLC enumeration");
    example("rustymap --iot-discover 192.168.1.42   # camera / hub probe");
    example("rustymap --mobile-discover 192.168.1.50   # phone/tablet (ADB/lockdownd)");
    example("rustymap --container-scan node.k8s.lab # Docker/K8s/etcd/Consul");
    example("rustymap --detect-preview --sS -T 5 10.0.0.5  # mostra impatto IDS");
    example("rustymap --scan-delay 500 --delay-jitter 30 10.0.0.0/24");
    example("rustymap --explain '--auth-audit --tls-grade --compliance pci-dss'");
    example("rustymap --explain last        # spiega l'ultima scan dello storico");
    example("rustymap --script-list --script-severity critical");
    example("rustymap --script-cve CVE-2021-44228     # quali plugin verificano Log4Shell?");
    example("rustymap --script-info redis-no-auth");
    example("rustymap --script-catalog catalog.md");

    category("AUTOMATION & TOOLING");
    section("VAULT (credenziali cifrate)");
    line("--vault FILE          Path vault (default rustymap-vault.json)");
    line("--vault-add SPEC      Aggiungi: name=user:secret:kind[:note]");
    line("--vault-list          Elenca entry (chiede password)");
    line("--vault-remove NAME   Rimuovi entry");
    example("rustymap --vault-add ssh=root:pa55w0rd:ssh:lab");
    example("rustymap --vault-list");

    section("PROFILI & SCHEDULAZIONE");
    line("--profile NOME|FILE   Preset integrato o file TOML");
    line("   preset: pentest-internal   SYN + --sV + -O, T4 adaptive (engagement interno)");
    line("   preset: compliance-pci     tutte le porte TCP + --sV + TLS grade, T4 (PCI-DSS)");
    line("   preset: bugbounty-web      connect porte web + --web-scan + TLS grade, T3");
    line("   preset: homelab-discover   SYN top-100, T4 adaptive (sweep rapido del lab)");
    line("--every SPEC          Ripeti ogni N[s|m|h|d]");
    example("rustymap --profile homelab-discover 10.0.0.0/24");
    example("rustymap --profile compliance-pci 10.0.0.5");
    example("rustymap --profile profiles/pci-lite.toml 10.0.0.0/24   # file TOML custom");
    example("rustymap --sT --every 1h 10.0.0.5");

    section("WEB UI");
    line("--serve               Avvia dashboard web (legge da --db)");
    line("--serve-addr ADDR     Bind (default 127.0.0.1:8088)");
    example("rustymap --serve");
    example("rustymap --serve --serve-addr 0.0.0.0:9090 --db lab.db");

    category("EXTENSIONS");
    section("SCRIPTING & CVE");
    line("~600 script Rhai built-in in ~25 categorie (http/db/ics/ssh/tls/mail/vpn…)");
    line("  filtrabili con --script-category / --script-tag (NSE-style)");
    line("--script PATH         Esegui script Rhai (file o directory *.rhai)");
    line("--cve-db FILE         Correla servizi a CVE (usa con --sV)");
    line("--no-builtin-scripts  Disabilita gli script Rhai baked nel binario");
    line("--force-scripts       Forza i built-in. Di default auto-partono SOLO su");
    line("                      scan di default/`--sV`/`-A`, non sui port-scan raw");
    line("                      espliciti (--sS/--sT -F) né sugli sweep >8 host —");
    line("                      così un port-scan resta veloce come nmap");
    line("--port-script CMD     Esegue uno script/comando esterno (qualsiasi linguaggio)");
    line("                      per OGNI porta aperta: CMD <ip> <port> tcp + env RUSTYMAP_*;");
    line("                      lo stdout non vuoto diventa un finding. Opt-in, no shell.");
    line("--no-builtin-cves     Disabilita il DB CVE baked nel binario");
    line("--nmap-os-db FILE     Carica nmap-os-db (GPLv2, runtime): con -O attiva il");
    line("                      matching probabilistico completo (MatchPoints, ~6500");
    line("                      firme) sul fingerprint osservato → OS+% come nmap.");
    line("                      Con -O e SENZA questo flag, i path standard di sistema");
    line("                      (/usr/share/nmap/nmap-os-db, ~/nmap-os-db, …) vengono");
    line("                      caricati automaticamente");
    line("--nmap-service-probes FILE  Carica nmap-service-probes (match/softmatch + replay Probe).");
    line("                      Con -sV/-A e SENZA questo flag, i path standard");
    line("                      (/usr/share/nmap/nmap-service-probes, …) sono auto-caricati");
    line("--examples            Stampa 16 ricette pronte per casi comuni");
    line("--completions SHELL   Genera completion script (bash|zsh|fish|powershell)");
    line("--trace-raw           Logga ogni tx/rx pacchetto raw (debug --sS)");
    line("-d, --debug           Debug log (-d, -dd, -ddd) con tag [net]/[probe]/…");
    line("--script-trace        Trace script Rhai come JSON Lines (pipe in jq)");
    line("--script-stats        Statistiche di rete per script a fine scansione");
    line("                      (richieste/byte/tempo, totali per porta)");
    line("--script-unsafe-scope Disattiva il perimetro degli script (PERICOLOSO:");
    line("                      possono contattare qualsiasi host, non solo il target)");
    line("--script-timeout N    Timeout per-script in secondi (default 30)");
    line("--script-concurrency N Script in parallelo (0=auto min(CPU*4,32), 1=seq)");
    line("--signatures DIR      Carica firme dichiarative *.toml (ricorsivo) oltre ai built-in");
    line("  HTTP via --script-arg: http.follow=false (no redirect),");
    line("  http.max_body=256k (limite body), http.useragent=UA,");
    line("  http.soft404_threshold=0.9 (soglia similarita' soft-404)");
    line("--script-args-file F  Carica --script-arg da file (key=val per riga)");
    line("--append-output       Appendi ai file output invece di sovrascrivere");
    line("--max-retries N       Riprova porte filtered fino a N volte (connect)");
    line("-S IP                 Spoof source IP per raw scans (warn se non routable)");
    line("--ip-options SPEC     IPv4 options: record-route|timestamp|lsrr IP,IP|ssrr|hex");
    line("-e, --iface-scan IF   Bind scan a interfaccia (anche per --PR e --spoof-mac)");
    line("--spoof-mac MAC|VEND  Spoofing MAC: indirizzo o vendor (vmware|apple|cisco|random)");
    line("--proxies URLS        Tunnel TCP-connect via SOCKS5/HTTP chain (DNS via proxy)");
    line("--max-scan-delay MS   Cap massimo per --scan-delay");
    line("--ble-scan SECONDI    Scan Bluetooth LE per N secondi (phone/wearable/IoT)");
    line("--iflist [TARGET]     Lista interfacce (con hint route-to-target)");
    line("--script-help         Catalogo script Rhai (built-in + utente)");
    line("                      Script API (active probes):");
    line("                       tcp_send/udp_send(host, port, payload, timeout_ms) -> str");
    line("                       tcp_send_hex/udp_send_hex(host, port, hex, timeout_ms) -> hex");
    line("                       http_get(url, timeout_ms) -> {status, body, headers,");
    line("                         headers_map, title, location, redirects, final_url, ..}");
    line("                       http_post(url, body, content_type, timeout_ms) -> {..}");
    line("                       http_request(#{method,url,headers,body,follow,timeout_ms})");
    line("                       favicon_hash(host, port) -> i64 (Shodan mmh3)");
    line("                       web_ports(host) -> [p], base_url(p) (scheme dal servizio)");
    line("                       svc_text(p), has_service(p,name), port_is(p,\"80,443\")");
    line("                       looks_like_404(resp) -> bool (baseline soft-404 per porta)");
    line("                       moduli: import \"rm/util\"|\"rm/http\"|\"rm/banner\" as m;");
    line("                       json_parse(s) -> map/array, to_json(value) -> str");
    line("                       hex_encode/decode, base64_encode/decode, url_encode/decode");
    line("                       md5, md4, sha1, sha256, sha512, crc32(s) -> hex");
    line("                       hmac_sha256/hmac_sha1(key, msg) -> hex");
    line("                       regex_match/capture/find_all(pattern, text)");
    line("                       dns_resolve(host) -> ip, rand_hex(n), rand_int(min, max)");
    line("                       sleep_ms(n), is_private_ip(s)");
    line("--confirm-large       Permette target list > 4096 host");
    example("rustymap --sT --sV --cve-db cves.json 10.0.0.5");
    example("rustymap --sT --script rules/ 10.0.0.5");

    category("MATURITY MATRIX");
    section("FEATURE TIERS");
    line("Ogni feature ha un tier basato su quanto è stata validata.");
    line("");
    line("  production  validata nel lab contro un tool di riferimento");
    line("  beta        passa i test sintetici, non ancora lab-validata");
    line("  alpha       limitazioni note / nuova (<2 settimane);");
    line("              richiede --experimental-confirm per essere eseguita");
    line("");
    line("Lo stato corrente è in LAB_VALIDATION.md.");
    print_maturity_matrix();
    example("rustymap --brute-protocol rdp --experimental-confirm --brute-target 10.0.0.5 \\");
    example("         --brute-pair 'Administrator:secret' --brute-confirm-authorized");

    category("MAINTENANCE");
    section("AUDIT & INSTALL");
    line("--audit-log FILE      JSONL con tutte le azioni (timestamped)");
    line("--self-test           Smoke-test interno: lancia comandi no-priv su 127.0.0.1, verifica no-crash");
    line("--install-npcap       Installa runtime Npcap (Windows admin)");
    line("--check-update        Controlla se esiste una release più recente");
    line("--update              Scarica e installa l'ultima release da GitHub");
    line("--update-cve-db       Sync NVD JSON 2.0 (last 5y) → ~/.cache/rustymap/nvd.sqlite");
    line("--update-exploit-refs Sync KEV + ExploitDB + Nuclei → exploit_refs.json");
    line("--inspect-exploit-cache CVE  Diagnostica cache exploit: conteggi + voce del CVE");
    line("                      Ancora KEV: CVE-2021-44228 (Log4Shell, sempre in KEV)");
    example("rustymap --sS --audit-log audit.jsonl 10.0.0.5");
    example("rustymap --install-npcap");
    example("rustymap --check-update");
    example("rustymap --update");
    example("rustymap --update-cve-db");
    example("rustymap --update-exploit-refs");
    example("rustymap --inspect-exploit-cache CVE-2024-6387");

    section("TOOL COMPAGNI (binari separati, build insieme a rustymap)");
    line("rustyping HOST        Probe/latenza TCP-connect o --udp (nping-style)");
    line("                      -p 80,443,8000-8010 multi-porta/range, -c N (0=continuo");
    line("                      fino a Ctrl-C), --delay/--timeout MS, -4/-6 famiglia;");
    line("                      reverse-DNS (PTR) dell'IP; stats loss + rtt");
    line("                      min/avg/max/mdev; --json per pipeline");
    line("rustycap HOST PORT    Relay dati TCP/UDP connect; `-l [PORTA]` = listen;");
    line("                      -u UDP, -v verbose (con --ssl: versione/cipher/cert peer),");
    line("                      --hex dump; --ssl TLS full-duplex (connect=client no-verify");
    line("                      / listen=server self-signed effimero);");
    line("                      -w SEC idle/connect-timeout, -k keep-open (listen),");
    line("                      --crlf LF->CRLF, --recv-only/--send-only, -4/-6,");
    line("                      -z zero-I/O (check porta), -s/-g source addr/porta,");
    line("                      --ssl-cert/--ssl-key PEM (TLS listen con cert tuo) (ncat-style)");

    section("ALTRO");
    line("--help                Help breve (clap)");
    line("--guide               Questa guida estesa");
    line("--version             Versione");

    combined_examples();

    footer();
}

fn banner() {
    let bar = "═══════════════════════════════════════════════════════════════";
    let o = |s: &str| s.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2).bold();
    let a = |s: &str| s.truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2).bold();
    let d = |s: &str| s.truecolor(HL_DIM.0, HL_DIM.1, HL_DIM.2);

    println!("{}", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));
    println!();
    println!("         {}          {}", o("╱╲"), a("R U S T Y M A P"));
    println!("        {}         {}", o("╱  ╲"), d("─ ─ ─ ─ ─ ─ ─ ─"));
    println!("       {}         {}", o("╱ ╱╲ ╲"), a("Guida ai Comandi"));
    println!("      {}", o("╱ ╱  ╲ ╲"));
    println!("     {}", o("╱_╱    ╲_╲"));
    println!();
    println!("{}", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));
    println!(
        "  Uso: {} {}\n",
        "rustymap"
            .truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2)
            .bold(),
        "[OPZIONI] [TARGET...]".truecolor(HL_TEXT.0, HL_TEXT.1, HL_TEXT.2),
    );
}

fn combined_examples() {
    let bar = "───────────────────────────────────────────────────────────────";
    println!("\n{}", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));
    println!(
        "  {}  {}",
        "λ".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2).bold(),
        "ESEMPI COMBINATI"
            .truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2)
            .bold(),
    );
    println!("{}\n", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));

    // Ordinati dal semplice al complesso: più flag insieme = una fase in più
    // della pipeline (ricognizione → detection → vuln → handoff/report).

    combo_group("RICOGNIZIONE");
    combo("# Sweep rapido del lab, solo host up su file grepable",
          "rustymap --sn --oG up.gnmap 10.0.0.0/24");
    combo("# Preset homelab: SYN top-100, timing aggressivo",
          "rustymap --profile homelab-discover 10.0.0.0/24");
    combo("# Cosa lanciare dopo? il recommender guarda le porte aperte",
          "rustymap --recommend 10.0.0.5 -p 1-65535");

    combo_group("DETECTION + VULN");
    combo("# SYN + servizi + OS + correlazione CVE integrata",
          "rustymap --sS --sV -O 10.0.0.5");
    combo("# Audit completo con report HTML + audit-log + tutti i formati",
          "rustymap --sS --sV -O --oA scan --oH report.html --audit-log audit.jsonl 10.0.0.0/24");
    combo("# TLS: version matrix + cipher enum + grade + JARM",
          "rustymap --tls-scan --ssl-enum --tls-grade 10.0.0.5 -p 443,8443");

    combo_group("WEB");
    combo("# Superficie web: header-grade + WAF/CDN + path sensibili + CORS",
          "rustymap --web-scan 10.0.0.5 -p 80,443,8080");
    combo("# Web vuln check mirati (verdetti chiari)",
          "rustymap --shellshock --webdav-probe --csp-cors --vuln-ssl-ccs 10.0.0.5");

    combo_group("EXPLOIT HANDOFF (Metasploit)");
    combo("# CVE → moduli Metasploit con RHOSTS precompilati (read-only)",
          "rustymap --sS --sV --msf-suggest --msf-url http://127.0.0.1:55553/api/ --msf-token T 10.0.0.5");
    combo("# Importa lo scan nel workspace MSF (host+service+vuln)",
          "rustymap --sS --sV --msf-import lab --msf-url http://127.0.0.1:55553/api/ --msf-token T 10.0.0.5");

    combo_group("BRUTEFORCE (gated)");
    combo("# SSH brute con rate-limit + gate di autorizzazione esplicito",
          "rustymap --brute-protocol ssh --brute-target 10.0.0.5 --brute-passlist rockyou.txt --brute-rate 4 --brute-confirm-authorized");

    combo_group("STEALTH / ANTI-DETECTION");
    combo("# Scan discreto Windows-style su subnet",
          "rustymap --sS --stack-profile windows11 --jitter 300 --randomize-ports -t2 10.0.0.0/24");
    combo("# Massima evasione anti-DPI (frag overlap, decoy, TTL jitter, UA browser)",
          "rustymap --sS --evasion ghost --web-scan 10.0.0.5");
    combo("# Idle scan attraverso uno zombie (nessun pacchetto dal tuo IP)",
          "rustymap --sI 192.168.1.250:80 -p 1-1000 10.0.0.5");

    combo_group("WORKFLOW / MONITORAGGIO");
    combo("# Compliance PCI con report dei controlli",
          "rustymap --sS --sV --compliance pci-dss --compliance-report pci.md 10.0.0.0/24");
    combo("# Scan pianificato con persistenza e diff sul baseline",
          "rustymap --sT --sV --db lab.db --diff --every 6h 10.0.0.0/24");
    combo("# Enumerazione sottodomini con wordlist",
          "rustymap --dns-enum example.com --dns-wordlist big.txt");
}

fn footer() {
    let bar = "═══════════════════════════════════════════════════════════════";
    println!("{}", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));
    println!(
        "  {}  {}",
        "λ".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2).bold(),
        "Rise and shine, Mr. Freeman..."
            .truecolor(HL_DIM.0, HL_DIM.1, HL_DIM.2)
            .italic(),
    );
    println!("{}", bar.truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2));
}

fn toc() {
    println!();
    println!(
        "  {}",
        "INDICE".truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2).bold()
    );
    let entries: &[(&str, &[&str])] = &[
        ("ESSENTIALS", &["TARGET", "PORTE"]),
        ("SCAN", &["TIPI DI SCAN", "HOST DISCOVERY", "TIMING & PERFORMANCE", "SERVICE & OS DETECTION"]),
        ("EVASION & STEALTH", &["EVASIONE FIREWALL / IDS"]),
        ("OUTPUT & PERSISTENCE", &["OUTPUT", "DATABASE & DIFF", "TAG"]),
        ("DNS & NETWORK INSPECTION", &["DNS"]),
        ("AUTOMATION & TOOLING", &["VAULT", "PROFILI & SCHEDULAZIONE", "WEB UI"]),
        ("EXTENSIONS", &["SCRIPTING & CVE"]),
        ("MAINTENANCE", &["AUDIT & INSTALL", "ALTRO"]),
    ];
    for (cat, sects) in entries {
        println!(
            "    {} {}  {}",
            "■".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2),
            cat.truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2).bold(),
            sects.join(" · ").truecolor(HL_DIM.0, HL_DIM.1, HL_DIM.2),
        );
    }
    println!(
        "\n  {}",
        "Tip: rustymap --examples per ricette pronte all'uso"
            .truecolor(HL_DIM.0, HL_DIM.1, HL_DIM.2),
    );
}

fn category(name: &str) {
    println!();
    println!();
    println!(
        "  {}",
        format!("══ {} ══", name)
            .truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2)
            .bold(),
    );
}

fn section(name: &str) {
    println!(
        "\n {} {}",
        "▸".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2).bold(),
        name.truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2).bold(),
    );
}

fn line(s: &str) {
    println!("   {}", s.truecolor(HL_TEXT.0, HL_TEXT.1, HL_TEXT.2));
}

fn example(cmd: &str) {
    println!(
        "     {} {}",
        "λ".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2),
        cmd.truecolor(HL_YELLOW.0, HL_YELLOW.1, HL_YELLOW.2),
    );
}

fn combo(comment: &str, cmd: &str) {
    println!("  {}", comment.truecolor(HL_DIM.0, HL_DIM.1, HL_DIM.2));
    println!(
        "    {} {}\n",
        "λ".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2).bold(),
        cmd.truecolor(HL_YELLOW.0, HL_YELLOW.1, HL_YELLOW.2),
    );
}

/// A sub-heading inside the combined-examples block (groups recipes by phase).
fn combo_group(name: &str) {
    println!(
        "  {} {}",
        "▪".truecolor(HL_ORANGE.0, HL_ORANGE.1, HL_ORANGE.2),
        name.truecolor(HL_AMBER.0, HL_AMBER.1, HL_AMBER.2).bold(),
    );
}

fn print_maturity_matrix() {
    use crate::maturity::{registry, Tier};
    let mut by_tier: [Vec<&crate::maturity::Feature>; 3] = [vec![], vec![], vec![]];
    for f in registry() {
        let idx = match f.tier {
            Tier::Production => 0,
            Tier::Beta => 1,
            Tier::Alpha => 2,
        };
        by_tier[idx].push(f);
    }
    let labels = ["production", "beta", "alpha"];
    let colors = [HL_TEXT, HL_AMBER, HL_ORANGE];
    for (i, group) in by_tier.iter().enumerate() {
        if group.is_empty() { continue; }
        println!(
            "\n   {} {}",
            "›".truecolor(colors[i].0, colors[i].1, colors[i].2).bold(),
            labels[i].truecolor(colors[i].0, colors[i].1, colors[i].2).bold(),
        );
        for f in group {
            println!(
                "     {:<28} {}",
                f.key.truecolor(HL_YELLOW.0, HL_YELLOW.1, HL_YELLOW.2),
                f.note.truecolor(HL_TEXT.0, HL_TEXT.1, HL_TEXT.2),
            );
        }
    }
}
