# Changelog

All notable changes to RustyMap are recorded here.
Versioning policy: `0.MINOR.PATCH` until the 1.0 stable cut. MINOR adds
functionality, PATCH fixes bugs or cleans up internals.

## [0.134.0] - 2026-12-13

**Scripting-engine refactor — Fasi 0, 1 e 2 (motore + firme dichiarative).**
Branch `refactor/fase-2-signatures` (su `refactor/fase-1-engine`). Lab Kali:
Fase 0 e Fase 1 gate CHIUSI (PASS).

Fase 0 — reti di sicurezza: test di compilazione di tutti i 607 script +
meta-lint a cricchetto; `--script-stats`; workspace + `cargo xtask script-audit`
(metriche, 5 schemi in `SCHEMI.md`, baseline); fix anti-FP (redis/old-openssh/
grafana/banner).

Fase 1 — fondamenta del motore (lab: richieste -72%, 2.5× più veloce):
- Un solo client HTTP condiviso con `redirect::Policy::none()` + redirect
  manuali solo dentro il perimetro; `scope_check` su HTTP/TCP/UDP + risolutore
  DNS legato al perimetro; `--script-unsafe-scope`.
- Cache HTTP per-scansione con single-flight; soft-404 (`looks_like_404`) in un
  solo punto; `favicon_hash` (mmh3 Shodan).
- `ServiceInfo.name`/`tunnel`; helper nativi (`web_ports`/`base_url`/`svc_text`/
  `has_service`/`port_is`) + moduli Rhai `rm/*`; `http_request(#{follow})`.
- Finding v2 (enum severity/confidence/kind, `redact()`, dedup per host/port/
  title); JSON `schema_version:2` + `script_findings`; campo `service` dal
  servizio rilevato + `tunnel`.
- Runner unico parallelo (`--script-concurrency`), timeout reale per-script
  (`--script-timeout` + clamp di rete), isolamento (catch_unwind).

Fase 2 — da codice a firme dichiarative:
- Motore di firme TOML `signatures/` (`--signatures <dir>` + built-in), stessi
  matcher/Finding v2 degli script, valutato sopra il livello HTTP/cache.
- `cargo xtask sig-migrate`: firme generate dagli skeleton rigidi banner +
  http single-check (`docs/refactor/migrazione.md`); gli script complessi/fuori
  schema restano Rhai. Test differenziale di parità (script ↔ firma).
- **2.4 — attivazione + migrazione completata:** le **173 firme sono embeddate
  in `builtin()`** (scattano di default come prima gli script) e i **173
  `.rhai` migrati sono rimossi** (atomico). Un gate http esaustivo
  (`differential_all_http_sigs_fire_on_content`) ha scoperto che 10/14 firme
  http del convertitore erano conversioni che restringevano un OR in AND
  (potenziali falsi negativi): sono state **riscritte a mano fedelmente** in
  `signatures/web-exposure.toml` (matcher `words`/`any`/`part`), e il migratore
  ora salta i pattern che non può rappresentare (disgiunzione / header /
  multi-parola) invece di convertirli male. Gate banner sig-only 159/159, http
  14/14.
- **2.4 fix (lab Kali 2026-12-13):** le firme web-exposure sono service-bound e
  sondano i loro path su ogni porta http; un `words` corto poteva matchare il
  path riflesso nel 404 di un web server generico (`redpanda-admin-exposed` →
  `words=["ready"]` scattava su `/v1/status/ready` nel 404 di Apache). Aggiunto
  `not_baseline = true` a tutte le leaf web-exposure (sopprime i match sul
  404/baseline della porta) + test di regressione `web_exposure_sigs_no_fp_on_generic_404`.

Flag nuovi: `--script-unsafe-scope`, `--script-timeout`, `--script-concurrency`,
`--signatures`; `--script-arg http.follow/http.max_body/http.useragent/
http.soft404_threshold`. Dipendenza nuova: `murmur3`.

## [0.132.0] - 2026-12-06

**[opt-in] `--host-parallel N` — parallel-host connect sweep with a GLOBAL fd
budget.** The connect-scan sweep already scans several hosts at once (auto
1→16), but each host drew from its own per-host probe pool, so raising host
concurrency risked `host_concurrency × --max-parallel` open sockets → EMFILE on
large sweeps (lab bug-09 landmine). `--host-parallel N` (opt-in; `0` = automatic,
the unchanged default) overrides the host concurrency **and** installs a single
GLOBAL semaphore (sized to `--max-parallel`) that every default-path connect
probe across all hosts draws from — so total in-flight connects stay bounded no
matter how many hosts run concurrently. When the flag is unset the connect path
is byte-identical to before; `--adaptive` sweeps were already globally bounded
by their shared limiter.

This is the deferred roadmap perf lever, now safe to attempt because the global
budget removes the EMFILE risk that kept it unshipped. **NEEDS-KALI**: the real
sweep speedup and EMFILE-safety can only be measured on a multi-host lab target
(the Windows dev box has one host); the logic is unit-covered and the default
path is provably untouched. Implemented as a module-global budget (same pattern
as the existing proxy-chain / max-retries globals), set only when opted in.

Debug pass: `clippy -D warnings` clean on all three bins; scanner budget test +
full suite green. guide.rs updated.

## [0.131.0] - 2026-12-06

**Clippy-1.99 modernization + companion-tool features + detection coverage.**
A batch of verified improvements (debug pass: `clippy -D warnings` clean on all
three bins; full suite 815 tests, 0 failures):

- **Clippy-1.99 modernization.** Fixed the ~23 style lints that surfaced on the
  main binary under the newer clippy — 5 descending `sort_by` → `sort_by_key(Reverse)`,
  `max().min()` → `clamp()`, a `match` → `unwrap_or_default()`, a range-index
  loop → `enumerate()`, a `default()`-then-reassign → struct literal, and the
  async_trait `double_must_use` suppressed; the two cosmetic doc lints
  (`doc_lazy_continuation`, `doc_overindented_list_items`) are crate-allowed.
  `clippy -D warnings` passes on all three binaries again.
- **rustycap `--ssl-cert` / `--ssl-key`.** TLS listen (`--ssl -l`) can now serve
  a user-supplied PEM certificate chain + key (PKCS#8/PKCS#1/SEC1 via
  `rustls-pemfile`) instead of the ephemeral self-signed one. The flags require
  each other and apply only to TLS listen.
- **rustyping reverse-DNS.** The resolved IP's PTR is shown in the header
  (`ip [host]`) and as a `"ptr"` field in `--json` — best-effort (blocking
  getnameinfo), dropped when it's just the numeric IP back.
- **Injection — broader SQLi error fingerprints.** +18 driver/engine signatures
  (MariaDB, SQLite, Firebird, Sybase, Informix, JDBC/.NET/ODBC/PDO exception
  strings), all specific/low-FP, for `--owasp-scan` SQLi.
- **Web-scan / exposure detection (toward Nessus).** +13 sensitive paths for
  `--web-scan`: Terraform state/vars, kubeconfig, Rails `database.yml`, Django
  `db.sqlite3`, AWS config, more Spring Actuator endpoints, GitLab CI /
  Jenkinsfile, JetBrains data sources, Laravel logs — each with a low-FP marker.
- **`--guide`** refreshed for the new companion flags.

New deps: `rustls-pemfile`, `dns-lookup`. No change to the default scan path.

Deferred to focused follow-ups (not safely crammable here): the parallel-host-
sweep performance redesign (ships opt-in next as v0.132.0 — it touches the
scanner core and needs Kali validation of EMFILE-safety + the real speedup,
which the Windows dev box can't measure); a broad Rhai-script audit; console-
output polish.

## [0.130.1] - 2026-12-06

**Build hygiene — npcap dead-code on the Linux build.** v0.127.1 silenced the 13
`dead_code` warnings on the Windows dev build; the Kali v0.130.0 validation
flagged the mirror case — 4 warnings on the Linux build from the Windows-only
`npcap` module (the DLL-path lookup and the installer-path constants, all
unreachable past its `cfg!(windows)` short-circuits). Silenced module-wide with
`#![allow(dead_code)]` (inert on Windows, where they're live), matching how the
Linux-only `kernel_guard` module is handled. `cargo build` is now warning-free
on both platforms. No functional change.

## [0.130.0] - 2026-12-06

**rustyping — `--json` output.** Adds a machine-readable mode for pipelines:
with `--json`, rustyping suppresses the human-readable header/per-probe lines/
summary and instead prints a single JSON object at the end (on Ctrl-C in `-c 0`
continuous mode) — `{proto, host, ip, ports[], sent, received, loss_pct,
rtt_ms:{min,avg,max,mdev}|null, probes:[{proto,ip,port,seq,state,rtt_ms|null}]}`.
Built with `serde_json` (already a crate dependency), so string escaping and
null handling are correct. Default (non-JSON) output is unchanged.

Deferred (dep-adding nicety, offered): reverse-DNS display of the resolved IP —
the sync, self-contained probe tool has no resolver and PTR lookups would pull
in an async/heavy resolver, disproportionate for a display nicety.

Tests: +1 (`--json` flag parse). rustyping now 20 unit tests; `clippy -D
warnings` clean. Smoke: `--json` output parses as well-formed JSON with the
expected fields and `null` RTTs for unanswered probes.

## [0.129.0] - 2026-12-06

**rustycap — `-z` zero-I/O and `-s`/`-g` source address/port.** Companion-tool
ergonomics (ncat parity), no new dependency (reuses `socket2`, already a crate
dep):

- **`-z` / `--zero-io`** — connect only to test reachability, relay nothing, and
  exit 0 if the port is open else non-zero (classic `nc -z`). With `--ssl` it
  also completes the TLS handshake, so it doubles as a TLS liveness probe (and
  prints the `-v` cert summary). TCP connect-only: rejected with `--udp` (use
  rustyping for UDP reachability) and with `-l`.
- **`-s` / `--source <IP>`** and **`-g` / `--source-port <PORT>`** — bind the
  outbound connection to a chosen source address/port (useful for egress/
  firewall-rule testing). Applies to both TCP (via `socket2`) and UDP connect.

Deferred (dep-adding niceties, offered): `--ssl-cert`/`--ssl-key` for a
user-supplied listen certificate (the ephemeral self-signed cert already covers
recon; needs a PEM parser).

Tests: +3 (`-z`/`-s`/`-g` parse; `source_bind_addr` defaults + explicit +
bad-IP; a `connect_tcp` loopback test exercising the socket2 source-bind path).
rustycap now 28 unit/integration tests; `clippy -D warnings` clean. Loopback
smoke: `-z` exits 0 on an open port and non-zero on a closed one; `-g` connects
through a source-bound socket.

## [0.128.0] - 2026-12-06

**MySQL brute — `caching_sha2_password` support (MySQL 8 default).** The mysql
adapter spoke only `mysql_native_password` and treated the auth-switch packet
(`0xfe`) as failure — so against a default MySQL 8.0 server (which uses
`caching_sha2_password`) it produced silent false negatives even with correct
credentials (lab passed only because Metasploitable ships MySQL 5.x / native).

Now detects the server's advertised auth plugin and drives the full
`caching_sha2_password` state machine:
- Sends the fast-auth token `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) || nonce)`.
- Handles `AuthSwitchRequest` (`0xfe`) by recomputing for the requested plugin +
  fresh nonce (native ⇄ caching_sha2).
- On a cache miss (`AuthMoreData 0x04` = perform-full-authentication) over a
  plaintext socket, requests the server's RSA public key (`0x02`) and sends
  `RSA-OAEP(SHA-1)` of `(pw||0x00) XOR repeat(nonce)` — the same exchange
  libmysql does. Fast-auth success (`0x03`) and OK/ERR are handled too.

New dependency: `rsa` 0.9 (pure-Rust, no C deps) for the full-auth path.

Tests: +5 (caching_sha2 token shape/determinism/per-pw+nonce sensitivity;
auth-plugin extraction from the handshake; caching_sha2 handshake framing; a
full RSA-OAEP round-trip that generates a keypair, encrypts with the adapter's
own function and confirms the server side recovers `(pw||0) XOR nonce`; bad-PEM
/ empty-nonce rejection). brute_mysql now 14 unit tests; the native path is
unchanged. The live full-auth flow against a real MySQL 8 server is NEEDS-KALI
(the RSA crypto is unit-validated here; the packet/padding handshake is
lab-confirmed there).

## [0.127.1] - 2026-12-05

**Build hygiene — dead-code warnings silenced.** `cargo build` is now
warning-free. The 13 `dead_code` warnings on the Windows dev build were all
either platform-conditional or intentionally-retained, so each was annotated
with a targeted `#[allow(dead_code)]` (not removed — removal would have broken
the Linux/Kali release build):

- **`kernel_guard`** (the Linux-only iptables/nft RST suppressor) — live on
  Kali, dead on the Windows build; silenced module-level.
- Structured fields read via their human-readable `notes`/debug paths or in
  tests (`V6Intel.scope/embedded_mac/embedded_v4`, `V6Fingerprint.options`,
  `ServiceProbeDef.name`), the `PairSource::len` helper, the `CompiledRe::
  is_match` matcher, and the `Tier::Beta` registry variant — annotated in place.

Also silenced clippy's newly-tightened `doc_lazy_continuation` (internal doc
comments) crate-wide and took one idiomatic rewrite (`% 2 != 0` →
`is_multiple_of`). No functional change; 756 tests green.

Deferred: `clippy -D warnings` on the main binary still surfaces ~23 further
clippy-1.99 style lints (`manual_clamp`, `field_reassign_with_default`,
`needless_range_loop`, `unnecessary_sort_by`, …) — a separate, larger
modernization, left for a dedicated pass.

## [0.127.0] - 2026-12-05

**PostgreSQL brute — SCRAM-SHA-256 support.** The `postgres` brute adapter
handled only cleartext and MD5 auth; on `AuthenticationSASL` (`R 10`) it gave
up and returned "wrong password". But **SCRAM-SHA-256 is the default since
PostgreSQL 10 (2017)** and the only mechanism on a modern
`password_encryption = scram-sha-256` server — so `--brute-protocol postgres`
silently produced false negatives against any current PostgreSQL (it passed lab
only because Metasploitable ships PG 8.3 / MD5).

Now implements the full SCRAM-SHA-256 client exchange per RFC 5802 / RFC 7677:
client-first → server-first → client-final with a correct ClientProof
(`Hi`/PBKDF2-HMAC-SHA256 → ClientKey → StoredKey → ClientSignature → XOR). The
server nonce is checked to extend ours, and a hostile iteration count is capped
(PG uses 4096) so a malicious server can't stall us in PBKDF2. No new
dependencies — reuses `hmac` + `sha2` + `base64` + `rand`, already in the tree.
SCRAM-SHA-256-PLUS (channel binding) is intentionally not offered.

Tests: +5 (RFC 7677 known-answer ClientProof vector; `Hi` determinism +
salt-sensitivity; server-first parsing incl. bad-input/iteration-cap/bad-salt
rejection; fresh comma-free nonce). brute_postgres now 10 unit tests; the
RFC-vector test validates the whole crypto chain. cleartext/MD5 paths
unchanged.

## [0.126.0] - 2026-12-04

**rustyping — RTT std-dev (mdev) and `-4`/`-6` address-family selection.**
Companion-tool recon polish (second of two; rustycap was v0.125.0):

- **RTT standard deviation in the summary.** The statistics line now reads
  `rtt min/avg/max/mdev = …` — the added `mdev` is the population standard
  deviation of the recorded round-trip times, matching `ping`'s summary and
  making jitter visible at a glance. Computed only from probes that answered.
- **`-4` / `-6` address-family selection.** When the host resolves to both A
  and AAAA records, pick the chosen family instead of whichever address the
  resolver returned first; mutually exclusive. The single DNS lookup done for a
  multi-port run is filtered accordingly.

Tests: +4 (mdev empty → None, single sample → 0, a known population-stddev
value; family-flag parsing + `-4`/`-6` conflict). rustyping now 19 unit tests;
`clippy -D warnings` clean; all bins compile. Smoke: the summary shows the
`mdev` field for answered probes; `-6` on an IPv4-only literal errors cleanly.

## [0.125.0] - 2026-12-04

**rustycap — TLS/cert recon under `-v`, `--recv-only`/`--send-only`, and
`-4`/`-6`.** Companion-tool recon polish (first of two; rustyping next):

- **`--ssl -v` prints a TLS/certificate summary** to stderr: the negotiated
  protocol version and cipher suite, and — on connect — the peer (server)
  certificate's subject, issuer, self-signed flag, validity window, SANs, and
  SHA-256 fingerprint. Turns `rustycap --ssl -v host 443` into a quick cert
  inspector alongside the banner grab. Best-effort: anything that fails to
  parse is skipped, never erroring the session. Reuses `x509-parser` + `sha2`
  (already in the tree).
- **`--recv-only` / `--send-only`** (ncat parity). `--recv-only` never reads
  stdin — ideal for a `-k` logging listener, and it also removes the lingering
  per-connection stdin thread that plain keep-open could accumulate.
  `--send-only` relays stdin to the peer and ignores what comes back, quitting
  on stdin EOF. Both apply to TCP, UDP, and TLS. The two are mutually exclusive.
- **`-4` / `-6` address-family selection** (both connect and listen). When a
  host resolves to both A and AAAA records, pick the chosen family (previously
  whichever address resolved first); `-6` also flips the default listen bind
  from `0.0.0.0` to `::`. The two are mutually exclusive. As a bonus this fixed
  UDP-over-IPv6 connect (the socket is now bound to the target's family).

Tests: +4 (SHA-256 known-answer vector; `resolve_addr` family filtering incl.
no-match errors; recv/send-only + family flag parsing; conflicting-pair
rejection). rustycap now 25 unit/integration tests; `clippy -D warnings` clean;
all bins compile. Loopback smoke: `--ssl -v` prints version/cipher/cert of the
self-signed server; `--recv-only` logs a client with no stdin pump;
`--send-only` relays then quits on EOF; `-6` on a v4-only literal errors
cleanly.

## [0.124.0] - 2026-12-04

**rustycap `--ssl` — full-duplex TLS, now on connect AND listen.** Closes the
two TLS follow-ups that were deferred from v0.121.0:

- **Full-duplex interactive TLS (connect).** `--ssl` to a server is no longer
  request/response — it is now a concurrent bidirectional relay, like plain
  `rustycap` but over TLS. stdin→peer runs in one thread, peer→stdout in
  another, over a shared rustls `Connection` (low-level `read_tls`/`write_tls`
  with the state machine behind a mutex; every blocking read happens off-lock,
  so the two directions can't deadlock). Interactive protocols (manual
  SMTP/IMAP over TLS, line-at-a-time sessions) now work; the old "pipe a
  request, read the response" usage still works unchanged.
- **`--ssl` in listen mode (TLS server).** `rustycap --ssl -l PORT` now serves
  TLS using an **ephemeral self-signed certificate generated per run** (like
  `ncat --ssl -l`) — zero-config, no cert files. Works with `-k` (one cert
  reused across successive clients), `--hex`, `--crlf`, and `-w`. A verifying
  client will reject the cert (expected); the rustycap `--ssl` client, which
  doesn't verify, accepts it.

`--ssl` with `--udp` is still rejected (no DTLS). New dependency: `rcgen`
(self-signed cert generation), pinned to the `ring` backend already pulled in
by rustls — no aws-lc/cmake, only `rcgen` + `yasna` added to the tree.
`--exec`/`--sh-exec` remains deliberately NOT implemented (backdoor primitive).

Tests: +2 (self-signed `ServerConfig` builds; an in-memory handshake proving
the auto self-signed server and the no-verify client complete TLS and exchange
application data both ways). rustycap now 21 unit/integration tests; `clippy -D
warnings` clean; all bins compile. Loopback smoke: rustycap TLS server ↔
rustycap TLS client exchange data both directions; `--ssl -k` serves two
successive clients. guide.rs synced.

## [0.123.0] - 2026-12-04

**rustyping — multi-port probing and continuous mode (`-c 0`).** The second
companion-tool follow-up release. Brings rustyping in line with `nping`'s
everyday target/loop switches:

- **Multi-port `-p`** now accepts a single port, a comma list, or `A-B` ranges
  — e.g. `-p 22,80,443`, `-p 8000-8010`, or a mix. Ports are de-duplicated and
  probed in the order given; each round hits every port once, and the summary
  aggregates loss/RTT across them. Reversed ranges (`25-22`) are tolerated;
  ranges are capped at 1024 ports so a typo like `1-65535` can't explode the
  plan. The host is resolved once and the IP reused for every port.
- **`-c 0` = continuous** — probe until Ctrl-C instead of a fixed count. A
  Ctrl-C handler (via the `ctrlc` crate, already a dependency) stops the loop
  cleanly and still prints the statistics summary. A long `--delay` is slept in
  small steps so the interrupt feels immediate.

Tests: +10 (parse_ports: single/list/range/reversed/dedupe-across-tokens/
empty-token skip/garbage+empty reject/1024 cap; `-c 0` and multi-port spec
parse). rustyping now 15 unit tests; `clippy -D warnings` clean; all bins green.
Loopback smoke: a 3-port round aggregates correctly, and `-c 0` loops across
rounds (seq increments). guide.rs synced.

## [0.122.0] - 2026-12-03

**rustycap ergonomics — `-w` idle/connect timeout, `-k` keep-open, `--crlf`.**
The first of two companion-tool follow-up releases (rustyping is next). Brings
rustycap closer to `ncat`'s everyday switches, all self-contained (no new deps):

- **`-w, --wait <SECS>`** — a read timeout so a silent connection closes instead
  of hanging forever, and doubles as a connect timeout (a filtered port fails
  fast on the SYN instead of waiting out the OS default). Applies to plain TCP,
  UDP, and `--ssl`.
- **`-k, --keep-open`** — in listen mode, keep accepting successive peers
  instead of exiting after the first (handy for logging inbound connections to
  stdout). Each peer is served to completion before the next is accepted; stdin
  is attached to the connection currently being served.
- **`--crlf`** — translate outbound bare LF to CRLF (leaving existing CRLF
  intact) for hand-typed SMTP/HTTP sessions.

`--exec`/`--sh-exec` (command relay) is deliberately NOT added — a backdoor
primitive, out of scope for this recon tool.

Tests: +6 (crlf correctness incl. a seeded fuzz pass, `-w`/`-k`/`--crlf` parse,
and a deterministic read-timeout integration test proving the idle timeout
fires on a silent-but-open peer). rustycap now 19 unit/integration tests; all
bins green; `clippy -D warnings` clean (also fixed a pre-existing
`io::Error::new(Other, _)` the 1.99 lint now flags). Loopback smoke confirmed:
`--crlf` emits `0d 0a`, `-k` accepts a 2nd connection, `-w` connect timeout
fires at 2s. guide.rs synced.

## [0.121.0] - 2026-12-03

**`rustycap --ssl` — client TLS wrap.** The flagged v0.118.0 follow-up. Wraps
the TCP connection in TLS (rustls, reusing the same `ring` provider + an
accept-any-cert verifier the main scanner uses — certificate verification is
off, like `ncat --ssl`, because this is a recon tool). Lets you banner-grab or
relay to HTTPS / IMAPS / SMTPS / any TLS service:
```
printf 'GET / HTTP/1.0\r\nHost: h\r\n\r\n' | rustycap --ssl h 443
rustycap --ssl h 993 </dev/null      # read the IMAPS greeting
```
Scope: **connect-only, request/response** — stdin is sent, then the response
is relayed to stdout (empty stdin just reads the server's TLS greeting).
`--ssl` with `--udp` (no DTLS) or `--listen` (needs a server cert) is rejected
with a clear message. Full-duplex interactive TLS and TLS-listen remain
documented follow-ups.

Tests: +3 (precheck rejects udp/listen, flag parse, ServerName for host/IP/
empty). rustycap now 13 unit tests; all bins + integration green; release LTO
build clean.

## [0.120.6] - 2026-12-03

**Hardening — follow-up audit (`.expect`/`.unwrap` + untrusted-file parsers).**
A sweep of `.expect()` on runtime data and of the APK/IPA file parsers found
two more real issues.

### Fixed — two more scan-killer `.expect`s
The idle (`--sI`) and UDP (`--sU`) dispatchers still did
`spawn_blocking(scan).await.expect("scan thread panicked")` — the same bug
class the Phase-4 fix only addressed in the raw path. A panic scanning one
host re-panicked via `.expect`, aborting the whole run. Both now degrade to a
reported-down host. (Audited all `.expect` sites; the rest are on static
config / fixed-size keys / child stdout / tests — not runtime-fallible.)

### Fixed — out-of-bounds read in the IPA Mach-O parser
`ipa_scan::parse_macho` read `bytes[16..20]` for a 32-bit fat header
(`0xCAFEBABE`) after only a `len < 8` guard, so a truncated `.ipa` slice
(8–19 bytes) panicked. Added the missing `len < 20` check (the 64-bit branch
already had its `< 24`). `.ipa` files are attacker-supplied.

### Hardening — `apk_scan` reviewed and found safe
Bounds-checked, uses `checked_mul` for the UTF-16 length and `as_chunks::<2>()`
(safe fixed-size chunks). Added a Mach-O parser fuzz test (random/truncated,
incl. all fat/thin magics + the exact 32-bit-fat trigger).

751 rustymap unit (+1) + companion bins + 4 integration green.

## [0.120.5] - 2026-12-02

**Hardening pass — fuzz corpus extended to the remaining response parsers.**
Followed the pass through to the parsers not yet covered. All were found
already defensive (bounds checks, runt guards); the deliverable is the proving
fuzz tests, which would also catch any future regression. **No bug found.**

New fuzz/property tests (each: random + truncated + adversarial bytes, never
panics or hangs):
- `broadcast_mdns` / `broadcast_llmnr` DNS name decompression — stressed with
  injected compression pointers (0xc0) and a self-referential pointer, proving
  the jump cap + backward-only-pointer rule prevents loops/OOB.
- `rpc_scan::parse_dump_reply` (portmapper XDR), `netbios_ns::parse_nbstat_*`
  (NetBIOS name service), `vuln_smb_ms17_010` SMB header field parsers,
  `tcp_probe_suite::parse_tsval` (TCP timestamp option), `sctp_scan::
  first_chunk_type` (SCTP reply).

(`ip_proto_scan`'s ICMP-payload slice is already length-guarded and has no
discrete parse fn to unit-test.) 750 rustymap unit (+7) + companion bins +
4 integration green.

## [0.120.4] - 2026-12-02

**Hardening pass — Phases 3 + 4/4 (companion tools + task isolation).**
Completes the robustness roadmap.

### Phase 3 — companion tools
`rustyping`/`rustycap` have no structured hostile-input parser (they relay /
measure bytes). The one formatter, `rustycap::hexdump`, now has a fuzz test
(arbitrary bytes, never panics). No bug found.

### Phase 4 — per-host panic isolation (a real resilience fix)
A panic while scanning one host could abort the whole sweep. Fixed:
- The raw-scan dispatcher did `spawn_blocking(…).await.expect("scan thread
  panicked")` — `spawn_blocking` already isolates a panic into a `JoinError`,
  but `.expect` **re-panicked on it**, killing the entire multi-host scan.
  Now it degrades to a reported-down host and keeps scanning.
- The connect- and SYN-emulated dispatchers run their per-host future inline;
  each is now wrapped in a new `isolate_host()` helper
  (`AssertUnwindSafe(fut).catch_unwind()`) so a panic in one host degrades to
  a reported-down host instead of unwinding the sweep. The scan's shared state
  is atomics / non-poisoning mutexes, so a caught unwind leaves nothing
  inconsistent. Test: a panicking host future is caught and reported down,
  while a normal result passes through untouched.

The fuzz/property tests added across Phases 1–3 (`*_never_panics*`,
`fancy_regex_backtracking_stays_bounded`) are the committed regression corpus.

Tests: +2 (isolate_host, rustycap hexdump fuzz). 743 rustymap + 5 rustyping +
10 rustycap + 4 integration green; release LTO build of all 3 bins clean.

## [0.120.3] - 2026-12-02

**Hardening pass — Phase 2/4: wire/packet & protocol-response parsers.** This
phase found a **real bug**.

### Fixed — out-of-bounds read in the JARM TLS ServerHello parser
`jarm::parse_reply` evaluated `… + (buf[i + 6] as usize) <= buf.len()` to
bounds-check an ALPN extension, but reading `buf[i + 6]` is itself unchecked —
the loop guard only ensures `i + 4 <= end`. A crafted/truncated ServerHello
with an ALPN ext header (`etype 0x0010`, `elen >= 3`) at the very end of the
buffer panics. It's **attacker-triggerable**: a malicious TLS server returns
the bytes during `--tls-scan`/JARM. Now bounds-checks `i + 7 <= buf.len()`
before the read. Regression test with the exact 54-byte trigger + a 5000-case
ServerHello fuzz.

### Hardening — the other packet parsers were reviewed and found already safe
`tcp_fp::encode_options` (TCP option walker — guards against advance-by-0 loops
and over-reads), `snmp_enum`'s BER cursor/`parse_integer`/`parse_get_response`
(empty-checks, bounds checks, length ≤ 4 bytes), and the TLS/DNS response
paths. Added fuzz regression tests for the TCP-option walker and the SNMP/BER
parser to lock the robustness in.

Tests: +4 (jarm ×2, tcp_fp ×1, snmp_enum ×1). 742 rustymap unit + bins +
4 integration green; release LTO build of all 3 bins clean.

## [0.120.2] - 2026-12-02

**Hardening pass — Phase 1/4: `-sV` matcher + nmap-DB loaders.** Reviewed the
most-exposed hostile-input surface (service banners, and the large external
nmap-service-probes/os-db files). **No bug found — the surface was already
robust:** `CompiledRe` returns `Err`/`None` safely (fancy-regex catastrophic
backtracking is bounded by its backtrack cap → treated as no-match, never a
hang), `substitute` indexes capture groups with `.get()` (out-of-range `$9` is
a no-op), and the built-in matcher uses the linear-time `regex` crate. The
existing fuzz test only covered rule *parsing*; this adds the missing coverage
of the banner-*matching* side and locks the robustness in:
- `nmap_db::banner_match_path_never_panics` — fuzzes `CompiledRe` (fast +
  fancy), `capture_groups`, `$N` substitution (incl. out-of-range) and
  `match_loaded_probes` with random/huge/binary banners.
- `nmap_db::fancy_regex_backtracking_stays_bounded` — proves a catastrophic
  backref pattern on a backtracking-bait banner returns (bounded), never hangs.
- `service_probe::match_signatures_never_panics_on_hostile_banner` — fuzzes the
  built-in match path with random + adversarial-shape banners.

Tests only; no behaviour change. 738 rustymap unit (+3) + companion bins + 4
integration green.

## [0.120.1] - 2026-12-02

**Debug pass — fixes from a self-review of the v0.118–v0.120 code.** Full
clippy (exit 0; remaining warnings are the known-accepted set) + manual review
of the two new binaries. Two real fixes, two lint cleanups:

- **`rustyping` UDP probe** now `connect()`s the socket before send/recv, so
  the kernel delivers an ICMP port-unreachable for a closed port (on an
  *unconnected* socket those errors are dropped, making closed look like
  filtered). Classifies `ConnectionRefused` (Linux) and `ConnectionReset`
  (Windows) as `refused`.
- **`rustycap`** — removed a dead empty `if cli.udp && cli.hex {}` block.
- **`output.rs`** — `group_thousands` uses `.is_multiple_of(3)`; `-oN` VERSION
  header inlines its literal (clears two clippy style lints introduced in
  v0.115/v0.117).

No behaviour change to `rustymap` scanning. 735 rustymap + 5 rustyping +
9 rustycap + 4 integration green.

## [0.120.0] - 2026-12-01

**Roadmap #8 + #6 — nmap DB auto-parity.** The real lever for `-sV` and OS
breadth isn't hand-growing the built-in tables toward nmap's thousands of
entries — it's auto-loading nmap's own databases when they're present (they
are, on Kali).

### Added — `nmap-service-probes` auto-load (#8)
`--nmap-os-db` already auto-detected a system DB; `--nmap-service-probes` did
not. Now, when `-sV`/`-A` is active and no `--nmap-service-probes` is given,
RustyMap auto-loads the system `nmap-service-probes`
(`/usr/share/nmap/…`, `~/`, Homebrew, Program Files) → **full nmap `-sV`
parity out of the box** whenever nmap is installed. An explicit flag still
wins. Factored the shared search into a `find_nmap_data_file()` helper reused
by both the os-db and service-probes auto-load.

### Added — recent OS signatures (#6)
The built-in OS DB already spans 2012→today (Win 10/11/2016/2019/2022,
FreeBSD 2–13, macOS 10.12–14, iOS 4–18, Linux 1–6), and the full ~6100-sig
`nmap-os-db` auto-loads when present. Filled the two confident recent gaps:
**Windows Server 2025** and **FreeBSD 14.X**. (Deliberately did not fabricate
sigs for families this coarse single-SYN/ACK table can't distinguish —
Android/OpenBSD/Solaris are served accurately by the auto-loaded full DB.)

## [0.119.0] - 2026-12-01

**Roadmap #4 — nmap-compatible `--data`.** RustyMap already injected a raw hex
payload via `--data-hex`; nmap spells it `--data`. Added `--data` as a visible
alias and made the parser tolerate a `0x`/`0X` prefix (so `--data 0xdeadbeef`
works like nmap). Extracted the parse into a tested `parse_data_hex` helper.
No behaviour change to existing flags. 735 rustymap unit (+3) + the companion
bins + 4 integration.

## [0.118.0] - 2026-12-01

**Companion tools: `rustyping` + `rustycap`.** Native, self-contained
equivalents of nping and ncat, built as two extra binaries in the crate
(`cargo build --release` now produces `rustymap`, `rustyping`, `rustycap`).
Both are portable and unprivileged (no raw sockets), so they behave the same
on Windows and Linux without root. 746 unit across the 3 bins (732 rustymap +
5 rustyping + 9 rustycap) + 4 integration tests.

### Added — `rustyping` (nping-style probe / latency)
- TCP connect-probe (default) and UDP probe (`--udp`), with `-p` port, `-c`
  count, `--delay`, `--timeout`, UDP `--data`.
- Per-probe state (open/reply · refused · no-response) + RTT, and a
  `ping`-style summary (sent/received/loss, rtt min/avg/max). Exit 0 if the
  host answered at least once, else 1.

### Added — `rustycap` (ncat-style data relay)
- TCP and UDP (`-u`), connect or listen (`-l`), with ncat-shaped arguments
  (`rustycap host port`, `rustycap -l port`, `rustycap -l host port`,
  `-l -p port`). `-v` prints connection notices; `--hex` dumps received data
  (offset / hex / ASCII).
- Bidirectional stdin↔socket piping for banner-grabbing, quick listeners and
  byte transfer.

### Roadmap (tools, not shipped yet — noted, not faked)
- `rustycap --ssl` (rustls TLS wrap) and `--exec`/`--sh-exec` (command relay;
  a backdoor primitive — ships only on explicit request).
- `rustyping` raw crafting (custom TCP flags, ICMP, ARP) — needs root + per-OS
  raw sockets; belongs with the main engine, validated on Kali.

## [0.117.1] - 2026-12-01

**Fix: label the UDP services that had a probe payload but no name.** The Kali
v0.117.0 validation (T4) flagged echo/chargen/route scanning fine but printing
`unknown` in the SERVICE column. Six ports that `udp_scan.rs` sends a tailored
payload to never got a `ports::service_name` label — the payload and the label
must pair. Added: 7 echo, 19 chargen, 520 route (RIP), 3478 stun, 5351 nat-pmp,
5683 coap. Pure label data; no scan/detection change. 732 unit (+1) + 4
integration tests.

(The same report's note that `--cpe-out` "requires --experimental-confirm" is a
misread of the maturity matrix: the flag is ungated/production — no change.)

## [0.117.0] - 2026-11-28

**Output fidelity.** The machine/file outputs silently dropped most of what a
scan computes — `--oJ` emitted a service name per port but not the `-sV`
product/version/banner, nor the host OS/MAC/hop-distance; `--oN`/`--oG` showed
no version at all. This surfaces that data in all four writers. Purely
additive (JSON fields are optional, so old consumers are unaffected); no scan,
classification, or detection change. 731 unit (+1) + 4 integration tests.

### Added — JSON (`--oJ`/jsonl), optional fields (absent when unknown)
- Per port: `product`, `version`, `extra`, `banner` (first line), `tls`
  (one-line summary), `rtt_ms`.
- Per host: `os`, `os_confidence`, `os_ttl`, `os_cpe` (`cpe:2.3:o:…`),
  `distance_hops`, `mac`, `mac_vendor`.
- All `skip_serializing_if None`, so the schema stays backward compatible
  (unchanged `schema` version).

### Added — plain text (`--oN`) and grepable (`--oG`)
- `--oN`: new VERSION column (was PORT/STATE/SERVICE only), plus OS-guess and
  MAC lines.
- `--oG`: the port tuple now fills nmap's trailing version field
  (`port/state/tcp//service//version`), and the host line gets an `OS:` field
  under `-O` — matching nmap's grepable layout.

### Added — XML (`--oX`)
- `<osmatch>` now contains an `<osclass>` with the OS `<cpe>` (`cpe:/o:…`) that
  `msf db_import` / zenmap read for OS-level CVE correlation, and a
  `<distance value>` element from the TTL hop estimate.

### Changed
- `output::network_distance` / `fmt_mac` are now crate-visible (shared by the
  JSON and XML writers instead of being re-derived).

## [0.116.0] - 2026-11-28

**Service-naming & risk coverage.** ~69 verified additions across three
port-metadata tables, each confirmed a real gap before touching it. The
organising insight: `portdesc::describe()` already described several ports
(512/513/515/543/749/990/1701/7000/8500/9418/10255/62078…) that
`ports::service_name()` returned `None` for — so they printed a risk NOTE next
to a bare `unknown` in the SERVICE column. This closes that divergence and adds
the common/pentest ports missing from both. Pure lookup-table data — no scan,
classification, `-sV`, or output-format change. 730 unit (+4) + 4 integration
tests, incl. a consistency test that every described port now has a label.

### Added — `ports::service_name` (~42 ports)
Previously `unknown`, now labelled (no `-sV` needed): 20 ftp-data, 43 whois,
79 finger, 113 ident, 119 nntp, 177 xdmcp, 427 svrloc, 464 kpasswd, 512 exec,
513 login, 515 printer, 543 klogin, 544 kshell, 749 kerberos-adm, 990 ftps,
992 telnets, 1080 socks, 1099 rmiregistry, 1701 l2tp, 1812/1813 radius,
3128 squid-http, 3260 iscsi, 4369 epmd, 4500 ipsec-nat-t, 5000 upnp,
5222/5269 xmpp, 5601 kibana, 5666 nrpe, 6667 irc, 7000 cassandra, 7687 bolt,
8009 ajp13, 8081 http-alt, 8140 puppet, 8500 consul, 9418 git, 10000 webmin,
10255 kubelet-ro, 61616 activemq, 62078 iphone-sync.

### Added — `portdesc::describe` risk NOTEs (~21 ports)
High: 1099 Java RMI (deserialization RCE), 3260 iSCSI, 5601 Kibana, 5666 NRPE,
7687 Neo4j Bolt, 8009 Tomcat AJP (Ghostcat CVE-2020-1938), 10000 Webmin
(CVE-2019-15107), 61616 ActiveMQ (CVE-2023-46604). Warn: 79 finger, 177 XDMCP,
427 SLP, 543/544 Kerberos r-cmds, 992 telnets, 1080 SOCKS proxy, 3128 Squid
proxy, 4369 Erlang EPMD, 8140 Puppet. Info: 113 ident, 990 FTPS, 5222/5269
XMPP, 6667 IRC. (These flow into the scan-wide "sensitive exposure" footer
automatically, via the v0.112 `exec_summary`→`portdesc` fallback.)

### Added — `cpe::from_service` mappings (6 products)
Products `service_probe` detects but v0.114 hadn't mapped to a CPE vendor:
Apache Superset (apache:superset), Apache Airflow (apache:airflow), Metabase,
Portainer, Nextcloud, ClickHouse.

## [0.115.0] - 2026-11-27

**Output polish + stdout streaming.** Console beautification plus the
`-oX -`→stdout gap found while shipping 0.114.0. Machine formats
(`--oN/--oG/--oJ/--oX`) are unchanged in content; the console-only changes
route through the existing `colored` gate (`--no-color`/`--color`/CI
respected). 726 unit (+3) + 4 integration tests.

### Added — `-` means stdout for every text format (`file_out.rs`)
`--oN -`, `--oG -`, `--oJ -`, `--oJL -`, `--oX -` now stream that format to
standard output (the nmap convention) instead of creating a file literally
named `-`. New `file_out::open_writer()` returns stdout for `-`, else the file
(honouring `--append-output`); `write_normal`/`write_grepable`/`write_json`/
XML/HTML/Markdown all go through it. When any sink is `-`, the human console
output — banner, host tables, summary, rich footer, and the CVE-correlation /
auto-run-script / traceroute analysis lines — is suppressed so it can't corrupt
the stream; `rustymap --oX - host | xmllint -` (also with `--sV`/`--traceroute`)
just works. The correlation/exit-code/file-output computations still run; only
their stdout printing is skipped. (Rarer analysis flags that print their own
report — `--tls-scan`, `--msf-suggest`, `--diff-against`, SARIF/SIEM/compliance
writers — still emit to stdout; pair those with a file sink, not `-`.)

### Changed — console beautification (rich style, colour-safe)
- Port table: the SERVICE cell is truncated to its column width with `…`
  (`truncate_cell`) so a long name can never misalign the table, and is tinted
  cyan.
- Status cues: `Host is up (…)` latency in green, `Host seems down` in red;
  the `Not shown:` roll-up dimmed.
- Exposure headline: each preview keeps its risk-tier glyph colour
  (‼ red / ⚠ yellow) instead of the whole preview being dimmed flat.
- Labels bolded for scannability: `OS guess:`, `MAC Address:`, `Service Info:`.
- A thin dimmed rule separates successive host reports (never above the first).
- Banner: tool name/version emphasised.
- Summary: probe counts get thousands separators (`65,535`, via
  `group_thousands`); hosts-up and open counts in green.

### Changed
- `guide.rs`: documents the `-`→stdout convention on the output-format flags.

## [0.114.0] - 2026-11-27

**Application-CPE emission.** RustyMap already generated an OS CPE
(`cpe:2.3:o:…`) and `cpe_match.rs` already matched application CPEs
(`cpe:2.3:a:…`) against NVD data — but nothing *produced* a service CPE from a
detected product, so application-level CVE correlation had no input. This adds
the missing generator and wires it into the three outputs. No scan-path,
classification, or `-sV` detection change; output is additive. 723 unit (+4)
+ 4 integration tests.

### Added — `cpe::from_service(product, version)` (`cpe.rs`)
Service-level counterpart to `from_family`: maps a detected product string to
its canonical NVD/nmap `vendor:product` and emits `cpe:2.3:a:…`. A curated,
order-sensitive table covers ~35 common products (Apache httpd/Tomcat/
CouchDB/Cassandra/Kafka/ZooKeeper, nginx, OpenResty, IIS, lighttpd, Caddy,
Traefik, MySQL→oracle, MariaDB, PostgreSQL, MS SQL Server, Redis, MongoDB,
memcached, Elasticsearch/Kibana→elastic, Jetty→eclipse, Jenkins, GitLab,
Gitea, Grafana + Loki/Tempo/Mimir, Prometheus, InfluxDB→influxdata, HashiCorp
Vault/Consul/Nomad, Neo4j, Jellyfin, Kubernetes, Docker, OpenSSH→openbsd).
Specific names win over generic substrings they contain (Redpanda before
`kafka`, Grafana Loki/Tempo/Mimir before `grafana`, OpenResty before `nginx`).
Unrecognised products get `a:*:<product>:*` (vendor = any) — still a valid,
matchable CPE, never a dropped result.
- New `Cpe::uri_binding()` → the nmap `cpe:/<part>:<vendor>:<product>[:ver]`
  URI form used inside XML `<cpe>` elements (version omitted when unknown).

### Added — CPE in output (opt-in / nmap-compatible)
- **`--cpe-out` console**: after the OS CPE, prints one application CPE per
  open port that carried a detected product (`CPE (tcp/<port>): …`).
- **XML (`--oX`)**: emits `<cpe>cpe:/a:…</cpe>` as a child of `<service>` when
  a product was detected (what nmap writes; read by zenmap / `db_import`).
  Ports with no detected product keep the previous self-closed `<service/>`.
- **JSON (`--oJ`/`-oJ`)**: new optional `cpe` field on a port object (the 2.3
  string), present only when a product was detected — backward compatible.

### Changed
- `guide.rs`: `--cpe-out` description now notes the per-service CPE (console +
  XML + JSON).

## [0.113.0] - 2026-11-27

**Rhai scripting SDK, round 2.** Ten new script primitives + a doc-sync fix,
found by auditing the registered helper set against what the 607-script
ecosystem actually needs. Pure additive engine-side surface — no scan path,
classification or `-sV` behaviour changes. 720 unit (+1) + 4 integration tests.

### Added — script helpers (`scripting.rs`, `build_engine`)
- **`json_parse(s)` → map/array/scalar** and **`to_json(value)` → string**:
  scripts could fetch a JSON body via `http_get`/`http_post` but had no way to
  parse it — they regex-scraped the raw text. Now they walk the response as
  native `#{...}` maps/arrays and build JSON request bodies from maps. Malformed
  input yields unit (`()`), serialising failures yield `""`.
- **`tcp_send_hex` / `udp_send_hex`(host, port, hex, timeout_ms) → hex reply**:
  the UTF-8 `tcp_send`/`udp_send` corrupt binary protocols (lossy decode on the
  reply, text-only payload). The hex-in/hex-out variants are the only faithful
  way to script a binary probe. Bad hex or a dead peer returns `""`.
- **`sha512`, `md4`, `crc32`(s) → hex** and **`hmac_sha1`(key, msg) → hex**:
  round out the existing md5/sha1/sha256/hmac_sha256 set (md4 for NTLM-era
  checks, hmac_sha1 for AWS SigV2 / TOTP / legacy webhooks, crc32 for
  protocol/firmware checksums; IEEE 802.3, table-free, no new dependency).
- **`dns_resolve(host)` → first IP string** (`""` on failure): `tcp_send`
  already accepts hostnames, but CDN-origin / SPF-MX / rDNS-correlation scripts
  need the resolved address itself.
- **`rand_int(min, max)` → inclusive i64** (args auto-ordered): companion to
  `rand_hex` for jitter and random selection inside probes.

### Fixed — scripting API doc drift (`guide.rs`)
The `--guide` "Script API" block had gone stale: it never listed the v0.111.0
additions (`http_post`, `url_encode`/`url_decode`, `rand_hex`). Rebuilt the
block to cover every registered helper, including this release's ten.

## [0.112.0] - 2026-11-27

**Detection & output coverage pass.** Ten+ gaps found by auditing the probe
and port-metadata tables after the clean v0.111.4 validation, each verified as
a real gap (not already covered) before touching it. 722 unit (+4) + 4
integration tests. No CLI flags changed (guide.rs untouched).

### Added — UDP probe coverage (`udp_scan.rs`)
Six well-known services that only answer a well-formed datagram were stuck at
`open|filtered`; they now get a nmap-correct payload so a reply proves them
`open`:
- **177 XDMCP** (Query), **520 RIP** (v1 full-table request), **7 echo**,
  **19 chargen**, **2049 NFS** (RPC NULL to program 100003 v3), **47808
  BACnet/IP** (ReadProperty of the device object). A wrong payload can only
  fail to elicit a reply — it can never produce a false `open` — so these are
  strictly additive.

### Added — SERVICE-column names (`ports.rs::service_name`)
~25 common ports that printed `unknown` now carry their label without needing
`-sV`: **902/912** vmware-auth (the exact gap the v0.111.x smoke tests showed),
**88** kerberos, **500** isakmp, **502** modbus, **548** afp, **554** rtsp,
**623** asf-rmcp, **873** rsync, **1194** openvpn, **1434** ms-sql-m, **1883**
mqtt, **1900** upnp, **2181** zookeeper, **2379/2380** etcd, **2404** iec-104,
**3268/3269** globalcat, **4786** cisco-smi, **5353** mdns, **5355** llmnr,
**5555** adb, **5672** amqp, **5984** couchdb, **6000-6009** x11, **8086**
influxdb, **8291** winbox, **8883** secure-mqtt, **9042** cassandra, **9092**
kafka, **9100** jetdirect, **10250** kubelet, **15672** rabbitmq-mgmt, **20000**
dnp3, **44818** ethernet-ip, **47808** bacnet.

### Added — exposure NOTEs (`portdesc.rs`)
- **Fixed a `category()`/`describe()` inconsistency**: 44818 (EtherNet/IP),
  2404 (IEC-104), 5555 (ADB) and 62078 (iOS lockdownd) were bucketed by
  `category()` but had no risk NOTE — they now describe.
- Added high-value pentest/IoT ports: **4786** Cisco Smart Install, **8291**
  MikroTik Winbox (both `High`), **8086** InfluxDB, **1434** MSSQL-UDP, **1900**
  SSDP/UPnP, **5353** mDNS. A consistency test guards the category↔describe gap.

### Fixed — executive-summary exposure under-reporting (`exec_summary.rs`)
- The scan-wide "sensitive exposure(s)" footer was driven by its own 26-entry
  `SENSITIVE_PORTS` table, **divergent from `portdesc`'s ~30 Warn/High
  services** — so a scan finding FTP(21), SNMP(161), TFTP(69), IPMI(623), an
  ICS port, X11 or Kubelet showed the per-row `‼`/`⚠` NOTE but the exposure
  **never reached the summary footer**. The footer now falls back to
  `portdesc`'s rating when a port isn't in the curated table, keeping the two
  **automatically in sync** (no parallel list to drift). Curated labels still
  win for the ports that have them; benign services (HTTP/HTTPS/SSH) stay out.

### Note
- All changes are additive coverage or a footer-completeness fix; port
  classification (open/closed/filtered) and `-sV` identification are unchanged.
  The UDP additions want a Kali run against real responders to confirm the live
  replies, but cannot regress existing results. `--fast-engine` untouched.

## [0.111.5] - 2026-11-27

**Speed — widen the connect pool for large *explicit* port ranges.** Closes
most of the ~1.6× nmap wall-clock gap the v0.111.4 Kali validation measured on
a firewalled full-range connect scan. 714 unit (+1) + 4 integration tests.

### Changed
- **A large explicit `-p` range now gets the same 2× connect pool that `-p-`
  already used.** `parallel()` only widened the pool to `max_parallel × 2` for
  `--all-ports` / `-p-`; a large *explicit* range such as `-p 1-1000` stayed at
  the 500-wide default and paid an extra serial batch (998 filtered ports = two
  500-wide batches, each bounded by the per-port retry budget — the measured
  7.8 s vs nmap's 4.8 s). The bump now fires for **any explicitly-requested
  range wider than the base pool**, halving the batch count on that workload.
  (`cli.rs`.)

### Note
- This reuses the exact mechanism `-p-` has shipped with for many releases:
  `max_parallel × 2`, then `fd_safe_cap()` clamps it under the live `ulimit`
  (raising the soft limit toward the hard limit first), so **bug-09 (EMFILE →
  every port mis-classified filtered) cannot return** — the ceiling is unchanged
  (~960 on a default Kali `ulimit`), only the *trigger* is broadened. The
  **implicit default top-1000 scan is deliberately untouched** (the bump needs
  an explicit `-p` / `--all-ports`), so default scan aggressiveness is unchanged.
  Classification is unaffected — this only changes how many ports are probed
  concurrently, not how any port is classified. The wall-clock win wants Kali
  confirmation (re-run the firewalled `-p 1-1000` / `-p-` case from the v0.111.4
  report) — expectation is ~2× faster on that workload, landing around nmap
  parity. `--fast-engine` untouched / opt-in.

## [0.111.4] - 2026-11-26

**Speed — seed the connect scan's adaptive timeout from the discovery RTT.**
Lever 2 of the "faster without `--fast-engine`" pass; completes v0.111.2.
713 unit + 4 integration tests.

### Changed
- **The default `-sT` adaptive timeout (v0.111.2) now starts warm.** v0.111.2
  shrank the first connect attempt toward the observed RTT, but its EWMA only
  began to fill from the scan's own open/refused ports — and because
  `buffer_unordered` polls the whole first batch (up to `parallel`, i.e. 500–
  1000 ports) before any of them complete, that entire first batch still ran at
  the cold full `--timeout`. The host-discovery (ping) phase already measures a
  real RTT a moment earlier, so it now records it (`rate::record_discovery_rtt`,
  set by `discovery::tcp_ping` from the fastest port that proved the host up)
  and the connect scan seeds its EWMA from it (`rate::discovery_rtt`). The first
  batch now shrinks immediately instead of warming up cold.

### Note
- Same safety envelope as v0.111.2: the seed only feeds the **first** attempt,
  is floored by `rate::timeout_floor` (≥150 ms) and clamped by
  `adaptive_timeout`, and retries stay at the full `--timeout` — so it can only
  shorten a wait within the exact bounds an in-scan sample already could, never
  into a new false-`filtered`. A LAN discovery RTT (µs–few ms) floors to 150 ms;
  a slow-WAN RTT yields a correspondingly larger (safer) seed. No discovery
  phase (`-Pn`) or a loopback target → no seed recorded → cold warm-up exactly
  as before. Implemented as a process-global seed (one CLI run = one scan),
  idiomatic here alongside `scanner::MAX_RETRIES` / `PROXY_CHAIN`; **zero
  function-signature changes**. The real-host gain wants Kali validation (a
  full-port `-sT` of an up-but-firewalled host, *without* `-Pn`), where it saves
  the first batch's cold-start.

## [0.111.3] - 2026-11-25

**Speed — parallelize `-sV` service detection across hosts.** Lever 3 of the
"faster without `--fast-engine`" pass. 712 unit + 4 integration tests.

### Changed
- **`-sV` now probes all up hosts concurrently instead of strictly one at a
  time.** `probe_services` used a `for h in hosts` loop, so a multi-host sweep
  with service detection serialized each host's banner-grabbing even though the
  work is independent and I/O-bound — 50 hosts × ~1 s each was ~50 s of
  wall-clock. Every `(host, open-port)` probe is now flattened into a single
  stream with one **global** `buffer_unordered(64)` cap, keyed by
  `(host_idx, port_idx)` and written back by key so the reported order is
  unchanged. (`main.rs`.)

### Note
- The global fd cap is deliberate: an unbounded per-host × per-port fan-out is
  exactly the `connect()`-storm that caused lab bug-09 (EMFILE → every port
  mis-classified filtered). 64 is modest and well under default ulimits; this
  phase runs *after* the port scan, so it never competes with the scan's own
  pool. Single-host behaviour is unchanged-to-slightly-better (one host's open
  ports cap at 64 vs the old 32). Correctness is unchanged — same probes, same
  results, only concurrency differs; the multi-host wall-clock win wants a Kali
  sweep (`-sV` over a subnet) to quantify.

### Ranking note (speed pass)
- Investigating the three candidate levers flipped their order. **Lever 1
  (raise default parallelism) was dropped** — `parallel()` is already pinned to
  the fd ceiling (500 default, 1000 for `-p-`, then `fd_safe_cap`) precisely
  because bug-09 showed a higher default hits the 1024 ulimit and mis-scans.
  **Lever 2 (seed the connect EWMA from the discovery RTT)** is low-ROI: the
  EWMA already seeds within the first batch from in-scan open/refused ports, and
  the firewall case that would benefit is usually run with `-Pn` (no discovery
  phase to seed from). Lever 3 (this change) was the real safe win.

## [0.111.2] - 2026-11-25

**Speed — adaptive per-probe timeout on the default connect scan.** The one
scan path that still waited the full `--timeout` on every unanswered port.
712 unit + 4 integration tests; classification (open/closed/filtered) is
byte-unchanged — this only shortens *how long* a genuinely-filtered port waits.

### Changed
- **`-sT` without `--adaptive` now shrinks the first connect attempt toward the
  observed RTT**, the same floor-bounded `rate::adaptive_timeout` the
  `--adaptive` limiter path and the raw SYN engine already used. Previously the
  default connect path dialed every port with the full `--timeout` (1500 ms), so
  a full-port `-sT` behind a firewall was bounded by `timeout × #filtered` — a
  filtered port cost the whole window even on a host answering other ports in
  microseconds. A shared EWMA of the real connect latency (fed by every open or
  refused port, gated at ≥2 samples) now drives a per-probe timeout floored by
  `rate::timeout_floor` (≥150 ms for the default base), so a filtered port on a
  responsive host rejects fast instead of burning 1500 ms. (`scanner.rs`.)
- **Retries are deliberately left at the full `--timeout`.** Only the *first*
  attempt is shrunk; the `--max-retries` re-probes keep the whole window so a
  slow-but-real service (a warmed-up VirtualBox-Slirp forward — lab bug B12)
  still gets its full second chance, and that same retry is the safety net if the
  shrunk first attempt ever clips a genuinely slow reply. No RTT yet, or a wholly
  silent host → full timeout exactly as before.

### Note
- Floor-bounded + retry-backed, so it cannot introduce new false-filtered on a
  host that answered any port in under the floor. Worst case (all-filtered,
  retry-dominated Windows loopback) measured ~13% faster; the win is larger on
  large port ranges and real remote hosts, where refused ports seed the EWMA
  immediately and nearly every probe benefits. **Timing gains want Kali
  validation on a real firewalled target** to quantify; correctness is covered by
  the existing `rate::` and integration tests. `--fast-engine` is untouched and
  stays opt-in.

## [0.111.1] - 2026-11-25

**Improvements batch — Phase D (internal cleanup, no behaviour change).** 712
unit + 4 integration tests.

### Internal
- **`audit.rs` moved to `parking_lot::Mutex`** — consistent with the scan
  hot-path migration (review #10), so a panicked thread elsewhere can't block the
  audit log.
- **Two timeout loops rewritten as `while let`** (`broadcast_dhcp`,
  `vuln_ssl_ccs`) — the `loop { let x = match …{Some→x, None→break} }` shape is
  now `while let Some(x) = …`, same behaviour, less noise.

### Note
- Phase D is deliberately modest: the high-value internal work — the five
  architecture refactors (run()→subcommands, Cli split, ScanContext, workspace,
  cargo features) — stays **deferred** (zero user-facing change, real regression
  risk on the nmap-compat CLI, not unit-testable). The remaining clippy items are
  cosmetic (doc-comment indentation), cfg-gated `kernel_guard` helpers (unused
  only on the non-Linux build), the `Tier::Beta` ladder slot, and `sort_by_key`
  suggestions that would clone `String` keys — none are bugs, all left as-is.

## [0.111.0] - 2026-11-25

**Improvements batch — Phase C (scripting SDK).** 712 unit + 4 integration tests.

### Added
- **New Rhai script helpers (improvement C).** The SDK was already rich
  (`tcp_send`/`udp_send`, hex/base64, md5/sha1/sha256/hmac_sha256, the `regex_*`
  family, `http_get`, `is_private_ip`), but a few common building blocks were
  missing:
  - **`http_post(url, body, content_type, timeout_ms)`** → `{status, body,
    headers}` — scripts could only GET before, so form-auth / JSON-API / SOAP
    checks weren't expressible.
  - **`url_encode(s)` / `url_decode(s)`** — percent-encoding for request params
    (decode also maps `+` → space).
  - **`rand_hex(n)`** — n random bytes as lowercase hex, for nonces / tokens /
    cache-busters in probes.
  (`scripting.rs`.)

### Note
- Parallelising built-in script execution across hosts (to lift the ≤8-host
  auto-run cap) was considered but deferred: it's a concurrency/timing change to
  the scan engine that needs lab validation (the cap exists precisely because
  auto-running scripts on a large sweep was slow/aggressive), so it belongs with
  the perf items that validate on Kali rather than shipped blind.

## [0.110.0] - 2026-11-25

**Improvements batch — Phase B (detection depth).** 712 unit + 4 integration tests.

### Added
- **Six more UDP service payloads (improvement B4).** On top of the existing
  53/69/111/123/137/161/500/1434/1900/5060/5353, `udp_scan` now sends
  well-formed probes to high-value services that only answer a proper request,
  so they report `open` (not `open|filtered`): **IPMI/BMC 623** (ASF RMCP
  presence ping), **Memcached 11211**, **CoAP 5683** (`GET /.well-known/core`),
  **STUN 3478**, **NAT-PMP 5351**, **LLMNR 5355**. (`udp_scan.rs`.)

### Changed
- **`--ipa-scan` reports every arch of a FAT/universal binary (improvement B8).**
  It followed only the first slice, so a universal binary showed e.g. `armv7`;
  it now lists all slices — `armv7+arm64` — while the per-slice hardening flags
  (PIE / encryption / code-signature) still come from the first slice.
  (`ipa_scan.rs`.)

### Note
- **B9** (MISP cross-sync de-dup) was reviewed and left as-is: the cache already
  de-dups within a sync (`HashSet`), and replacing it on each sync is the right
  behaviour for threat intel (a re-sync should reflect MISP's *current* state;
  accumulating would keep de-listed IoCs and cause false positives). **B7**
  (osdb pack reusing a prior `--db` scan instead of re-scanning) is a reasonable
  follow-up but lower value, deferred.

## [0.109.0] - 2026-11-25

**Improvements batch — Phase A (service detection over TLS).** 711 unit + 4
integration tests.

### Changed
- **Plain `-sV` now names the web server + version on HTTPS ports.** The
  behind-TLS application probe (handshake → app-layer payload over the decrypted
  stream → Server-header / signature match, added in Fase 32) ran only at
  `--version-intensity >= 7`, so a default `-sV` on 443/8443 reported a bare
  `ssl/https`. It now also runs at the default intensity (>=5) for the canonical
  HTTPS ports **443 and 8443**, so e.g. `lighttpd/1.4.59` is named without
  needing `--version-all` — matching nmap's default. The full TLS port set
  (465/636/993/995/…) still gates at >=7 to keep a default scan light.
  (`service_probe.rs`.)

### Note (deferred to the IPv6-lab cycle)
- The other Phase-A items — **raw-socket scanning over IPv6** (`-sS/-sF/…`, today
  IPv4-only) and the **full nmap S1–S12 IPv6 OS-probe suite** (`--os-fp-v6`) —
  are large network features validatable only against the IPv6 hosts being set
  up for the `rdp` / `os-fp-v6` promotions. They'll be implemented in that cycle
  so they ship validated rather than blind.

## [0.108.6] - 2026-11-19

**Two Alpha features promoted after lab validation, plus a brute-force
host-down fix the same report surfaced.** 711 unit + 4 integration tests.

### Changed
- **`--ipa-scan` promoted to Production.** Lab-validated v0.108.5 against two
  real signed IPAs (DVIA-v2, iGoat-Swift): 27/28 fields matched a manual
  plist + Mach-O parse (Info.plist, ATS, URL schemes, secrets, Mach-O header,
  CMS/DER entitlements). No longer needs `--experimental-confirm`. Cosmetic
  limit documented: a FAT (multi-arch) binary reports the first slice's arch
  only. (`maturity.rs`.)
- **`--threat-intel-misp` promoted to Production.** Lab-validated v0.108.5
  end-to-end against a real MISP v2.5.51 (IP + domain IoCs: true-positive on
  seeded hosts, true-negative elsewhere, scan output unaffected). No longer
  needs `--experimental-confirm`. (`maturity.rs`.)

### Fixed
- **Brute-force no longer appears to hang against a dead/filtered host.** A
  transport error is retried per-pair with backoff (hydra-style, for throttling
  servers), but on a host that never once accepts a connection that meant
  grinding the whole wordlist × retries — e.g. an RDP brute against a filtered
  `:3389` looked like an indefinite hang. The run now aborts after 2 consecutive
  pairs fail at the transport layer with no successful connection ("target
  unreachable …"); a single completed connection (even an auth *failure*) proves
  the service is up and disables the guard. Affects all brute protocols.
  (`brute.rs`.)

### Alpha remaining (2)
- `--brute-protocol rdp` (needs a Windows+NLA host) and `--os-fp-v6` (needs real
  Windows/macOS/BSD IPv6 targets on a non-NAT link) — both blocked on lab
  infrastructure, not bugs. os-fp-v6's Linux classification is lab-confirmed; its
  Windows/macOS branches await a bridged non-Linux v6 host.

## [0.108.5] - 2026-11-17

**`--osdb-submit` promoted to Production** after the v0.108.4 Kali validation
(6 PASS / 0 FAIL / 0 regressions; all 14 tracker bugs closed). 710 unit + 4
integration tests.

### Changed
- **`--osdb-submit` is now Production — no longer needs `--experimental-confirm`.**
  The one thing keeping it Alpha was the sparse pack (bug N2), fixed in v0.108.3
  and lab-validated in v0.108.4 (the pack now carries the full fingerprint, open
  ports, service banners and a closed-port baseline). It still **never**
  auto-submits anything, and it now prints a one-line privacy reminder after
  writing the pack — it describes your host/network, so review it before sharing.
  (`maturity.rs`, `main.rs`.)
- Remaining Alpha features (4): `--brute-protocol rdp`, `--ipa-scan`,
  `--os-fp-v6`, `--threat-intel-misp` — all blocked on lab infrastructure, not
  bugs.

## [0.108.4] - 2026-11-16

**Whole-crate code-quality scan (clippy + manual review).** The scan found the
codebase clean — no behaviour bugs — and surfaced two code smells plus a
false-positive lint, all fixed below. 710 unit + 4 integration tests.

### Changed (cleanup, no behaviour change)
- **`iot_discover::extract_dns_label_runs` — garbled DNS-label condition
  simplified.** The accept-check had a no-op term (`b == b'A'.saturating_sub(0)`,
  i.e. just `== 'A'`) and an `else if` whose block was identical to the `if`.
  Collapsed to `b.is_ascii_alphanumeric() || b == b'_' | b'-' | b'.'` — same
  character set, much clearer.
- **`brute_mssql` — removed a redundant `drop(cur)`.** `cur` (a `Cursor`) isn't
  `Drop`; the call only ended its borrow of `pending`, which non-lexical
  lifetimes already do at its last use, so the following `pending.drain(..)`
  compiles without it.
- **`run_raw_tcp` tagged `#[allow(clippy::too_many_arguments)]`** — it's the
  per-host dispatch wrapper and legitimately threads 10 scan parameters, like
  the other raw-engine entry points.

### Note
- The remaining clippy items were reviewed and deliberately left: cosmetic
  doc-comment indentation; cfg-gated helpers that are "unused" only on the
  non-Linux build (the `kernel_guard` iptables/nft RST-drop guard); the
  `Tier::Beta` maturity-ladder slot; the dormant `adaptive_timing` module; and
  `sort_by`→`sort_by_key` suggestions that would force a `String` clone per
  comparison (a pessimisation). None are bugs.

## [0.108.3] - 2026-11-16

**Closes the last open BASSA bug (N2).** 710 unit + 4 integration tests.

### Fixed
- **N2 (BASSA) — `--osdb-submit` builds a richer, fuller pack.** With no explicit
  `-p` it used to scan only 15 ports (and dropped closed ports), so the
  submission pack carried a thin inventory. It now scans the **top-100** ports by
  default and keeps closed ports, and the pack includes a **closed-port sample**
  — the baseline an OS-fingerprint submission actually needs (several nmap-os-db
  tests derive from the response to a closed port). An explicit `-p` (incl.
  `-p-`) still wins for a maximal submission. (`main.rs`, `osdb_submit.rs`.)

## [0.108.2] - 2026-11-16

**Closing minor open bugs from the lab inventory.** 709 unit + 4 integration tests.

### Fixed
- **N6 (INFO) — `--ssh-audit` (and `--smb/-rdp/-smtp-audit`) now audit a
  non-standard port when you name it.** The audit only ran on a protocol's
  standard port (or a port `-sV` had identified), so `--ssh-audit -p 2222` was
  skipped. A **dedicated** audit flag together with an explicit `-p` now probes
  exactly the port(s) you named — each protocol's handshake self-validates and
  errors out cleanly on a mismatched service. The `--auth-audit` shortcut stays
  conservative (standard ports only) so a broad multi-protocol sweep doesn't
  hammer every open port. (`main.rs`.)
- **N8 (BASSA) — the web crawler never follows a redirect off the seed host.**
  Links were already scoped to the seed host and the cookie jar is origin-scoped,
  but reqwest's default redirect policy would still *fetch* an off-host 3xx
  target — a request leaving scope. A custom redirect policy now stops at any
  host change (same-host redirects, incl. http→https, still follow), so no
  request or session cookie can leave the host you pointed at. (`web_crawl.rs`.)

### Note
- **5.D** — on review this is already handled: `vuln-ssl-ccs` distinguishes a
  TLS port that merely rejects the legacy TLS 1.0 handshake (`n/a — modern TLS`)
  from a genuinely non-TLS port (`n/a — port not TLS`); `is_tls` is latched on
  the first reply and never reset. It just hasn't been lab-confirmed (needs a
  TLS target). **N2** (osdb pack doesn't merge an external `-O/-sV` inventory)
  remains the one open BASSA item; the 5 Alpha features stay infra-gated.

## [0.108.1] - 2026-11-14

**From the v0.108.0 Kali validation (milestone run: zero HIGH bugs open; owasp
9/11 DVWA parity with wapiti).** Closes the two remaining actionable items the
report pinned down. 709 unit + 4 integration tests.

### Fixed
- **N12 (INFO) — IPv6 link-local targets no longer vanish before the scan.** The
  address *expanded* correctly (unit-proven), but host discovery `tcp_ping`
  couldn't reach a `fe80::…%iface` host (link-local needs the scope), so it was
  dropped as "down" and the scan reported 0 results — which looked like a parse
  failure. `discover_hosts` now keeps IPv6 link-local (fe80::/10) hosts
  regardless: they're on-link by definition and were named explicitly.
  (`discovery.rs`.)

### Changed
- **1.A (now MEDIA) — UDP open-detection gained TFTP / mDNS / SIP payloads.** The
  v0.108.0 lab run confirmed RustyMap already matches nmap on closed vs
  open|filtered (the batch discrepancies were target ICMP rate-limiting, same as
  nmap), and that the only real gap was missing protocol payloads for services
  that answer only a well-formed request. Added `69/TFTP` (the one confirmed
  miss — RRQ), `5353/mDNS` (PTR for `_services._dns-sd._udp.local`) and
  `5060/SIP` (OPTIONS) to `udp_payload`, on top of the existing
  53/111/123/137/161/500/1434/1900. A reply now marks those ports `open` instead
  of `open|filtered`. (`udp_scan.rs`.)

### Note
- Residual items are all BASSA/INFO or infra-gated: N6 (ssh-audit non-standard
  ports — feature request), N2 (osdb pack scope), N8/5.D (untestable in the lab),
  and the 5 Alpha features that need a Windows host / real `.ipa` / mixed v6
  hosts / a MISP instance. No HIGH bugs open.

## [0.108.0] - 2026-11-14

**From the v0.107.2 Kali validation (another clean run: 4 bugs resolved, 3
improved, 0 regressions; `--owasp-scan` and `--web-crawl` PASSed on DVWA).**
Two Alpha features promoted, the blind-SQLi payload bug fixed, and the 0.B
loopback-safety hardened. 709 unit + 4 integration tests.

### Added
- **`--owasp-scan` and `--web-crawl` promoted to Production.** Lab-validated
  v0.107.2 on DVWA: owasp found 8 vulns with zero false positives at parity with
  wapiti (and caught an LFI wapiti missed); the crawler covered 32 pages / 49
  endpoints holding the session and no longer follows `/logout.php` (bug N1).
  They no longer need `--experimental-confirm`. Honest scope limits are in the
  maturity notes (no DOM/JS XSS, no multipart-upload vectors). (`maturity.rs`.)
- **`--scan-loopback`** — opt-in to scan a named host that resolves to loopback
  (see the behaviour change below). (`cli.rs`, `target.rs`, `guide.rs`.)

### Fixed
- **N11 (MEDIA) — blind/time-based SQLi now actually fires.** The v0.107.2
  fragment fix let the payload reach the server, but `' AND SLEEP(5)` was
  short-circuited: `WHERE col='' AND SLEEP(5)` is FALSE-first, so MySQL never ran
  the sleep. The time payloads now use a truthy prefix (`1' AND SLEEP(5)`) in
  both string and numeric contexts so the sleep executes. (`owasp_probes.rs`.)

### Changed
- **0.B (HIGH) hardened — a named host resolving to loopback is now REFUSED by
  default, not just warned.** A DNS catch-all or a typo must not silently point
  a scan at localhost. An explicit `127.0.0.1` / `localhost` / `*.localhost`
  target is still scanned; to scan some other name that genuinely resolves to
  loopback, pass `--scan-loopback`. This is a behaviour change: a scan that
  previously proceeded with a warning now stops for that target with a clear
  message. (`target.rs`.)

### Note
- **N12 (INFO)** — IPv6 link-local `%iface` → 0 targets is still open. The
  zone-split expansion code and its test are correct, so the likely cause is the
  default raw SYN scan hitting the IPv4-only raw-TCP guard (#13) and reporting
  the host down — not a parse failure. Diagnostic for the next pass: re-run with
  `--sT` (connect scan supports IPv6); if that expands and scans the host, N12
  was the raw-v6 guard masking it, not an expansion bug.

## [0.107.2] - 2026-11-13

**Lab-report fixes (v0.107.1 Kali validation: 16/17 PASS, 0 regressions).** The
v0.106.2 reply-correlation rewrite validated clean on Linux. This closes the two
actionable bugs the run surfaced.

### Fixed
- **N11 (MEDIA) — blind-SQLi/timing probes missed every form with
  `action="#"`.** The crawler resolved such an action to the page URL *with an
  empty fragment* (`…/sqli/#`); the query the probes then append landed in the
  fragment, which is never sent to the server, so the payload never ran. The
  fragment is now stripped from a resolved form action, so the endpoint targets
  the server (submitting back to the page, like a browser). (`web_crawl.rs`.)
- **N10 (BASSA) — `-sS` now reports closed ports in the nmap-style "Not shown:
  N closed" summary.** The raw SYN path dropped closed ports before the output
  layer (which already summarises them for the connect path) ever saw them. The
  raw engines now keep closed ports for display (honouring `--only-open`), with
  host-up decided from the full result set so the change can't alter host-up.
  (`raw_scan.rs`, `main.rs`.)

### Note
- **N12 (INFO)** — IPv6 link-local with a scope ID (`fe80::…%eth0`) reportedly
  expands to 0 targets. The zone-split code and its unit test are present and
  pass (`::1` and globals work), so the symptom is a link-local scope-binding /
  environment case that needs a Linux repro with a real link-local iface; not
  reproducible from the parser logic. Left open pending that repro.
- **0.B (HIGH, carried-over)** — a named host resolving to loopback already
  emits a loud warning on both resolve paths (`warn_if_loopback_resolution`), so
  the "silent" part is handled; hardening it to *refuse* the scan by default is
  a behaviour change held for an explicit decision.

## [0.107.1] - 2026-11-12

**Test hardening (review #26)** — update 3 of 3 ("falli tutti dal engine
hot-path ai minori ai refactor"). 708 unit tests + 4 new CLI integration tests.

### Added
- **End-to-end CLI integration tests (`tests/cli.rs`).** They spawn the built
  binary and check unprivileged, offline paths (`--version`, `--help`, an
  `--sL -n` list scan of TEST-NET-1, and that an unknown flag exits non-zero) —
  the first black-box coverage of the actual binary, runnable anywhere.
- **Parser panic-safety ("fuzz") test for the nmap-db parsers.** Throws 5000
  rounds of random (incl. multi-byte) and structured-but-malformed input at
  `decode_probe_payload`, `parse_match_line`, `parse_q_string`,
  `parse_port_list`, `parse_service_probes` and `parse_probe_defs`, asserting
  none panics.

### Fixed
- **`parse_q_string` no longer panics on a multi-byte delimiter** (found by the
  new fuzz test). It sliced `&s[2..]` by raw byte, which splits a UTF-8 char
  when a malformed `Probe` line puts a multi-byte char in the delimiter slot; it
  now walks by `char_indices`. (`nmap_db.rs`.)

### Note
- This closes the actionable items of the 26-point code review. The five
  remaining items are large architecture refactors — `run()` → subcommands
  (#17), `Cli` `#[command(flatten)]` split (#18, ~557 field-access sites),
  a threaded `ScanContext` to replace the global statics (#19), a
  `core`/`cli` workspace split (#20), and Cargo feature gating (#21). They are
  internal-only (no user-facing behaviour change), carry real regression risk on
  the nmap-compat CLI and the scan engine, and can't be validated by unit tests
  alone, so they are intentionally deferred to dedicated, individually-validated
  changes rather than batched here. #11 (fast-engine-as-default) stays rejected
  per standing decision; #14 (nmap-os-db matcher) and #23 (CI, billing-blocked)
  were already addressed/out of scope.

## [0.107.0] - 2026-11-12

**Minor-improvements batch from the code review** (items 8 / 9 / 10 / 15 / 16 /
24 / 25) — update 2 of 3 ("falli tutti dal engine hot-path ai minori ai
refactor"). Two items are net-new functionality (KEV-annotated CVE output, MAC
auto-restore), hence the MINOR bump.

### Added
- **CVE findings are tagged with Known-Exploited / public-exploit availability
  (review #16).** Scan-time CVE correlation now cross-references the local
  exploit-refs catalog (CISA KEV + ExploitDB + Metasploit + Nuclei) that
  `--update-cve-db` syncs, marking hits `⚠ KNOWN-EXPLOITED` and listing where a
  public exploit exists. No-op until the catalog is synced; the wider
  NVD/CPE/KEV machinery (`nvd.rs`, `exploit_refs.rs`, `version_cve_match.rs`)
  already existed — this wires it into the default scan output. (`cve.rs`,
  `main.rs`.)
- **`--spoof-mac` restores the original NIC MAC on exit (review #9).** It used to
  leave the spoofed address in place; a Drop guard now snapshots the original
  (Linux `/sys/class/net/<if>/address`, macOS `ifconfig`) and puts it back on a
  clean finish or an error-unwind. Best-effort (a SIGKILL still skips it), same
  caveat nmap documents. (`spoof_mac.rs`, `main.rs`.)

### Changed
- **nmap service-probe regexes with backreferences/lookaround now match (review
  #15).** The `regex` crate rejects those patterns (it guarantees linear time),
  so those probe lines were silently dropped, losing service detections. They
  now fall back to a `fancy-regex` backtracking engine; the fast linear engine
  stays the common path. (`nmap_db.rs`, new `fancy-regex` dep.)
- **Default scan-history DB moved to a per-user data dir (review #8).** The six
  copies of the `rustymap.db`-in-cwd fallback are unified into one helper: an
  explicit `--db` wins, else an existing `./rustymap.db` is kept (backward
  compat), else a per-user data dir (`~/.local/share/rustymap`, `%APPDATA%`).
  (`main.rs`, new `directories` dep.)
- **Shared mutexes are non-poisoning (review #10).** The 24 `.lock().unwrap()`
  sites on the scan hot path (`raw_scan`, `udp_scan`, `idle_scan`,
  `ip_proto_scan`, `dns_cache`, `rate`) moved to `parking_lot::Mutex`, so one
  panicked scan thread can no longer cascade-panic every other thread's lock.

### Internal
- Removed dead `form_spec` / `base_delay_ms` fields (review #25), and applied
  clippy's machine-applicable cleanups across ~15 files (review #24).

## [0.106.2] - 2026-11-12

**Engine hot-path hardening from the code review** (items 1 / 2 / 3 / 12 / 13) —
update 1 of the "falli tutti dal engine hot-path ai minori ai refactor" batch.
706/706 tests (+3). All five touch the raw scan path, so they need a Kali
re-validation against real targets; the logic is unit-tested where it can be.

### Changed
- **SYN/stealth reply correlation now verifies the local port and the ack
  (review #1).** The raw receiver matched a reply to a probe by source
  `(ip, port)` only, so a packet that happened to share that tuple but was
  addressed to a different local port — cross-talk from another socket, or an
  injected/stray packet — could be mis-reported as `open`/`closed`. The receiver
  now drops any reply whose TCP **destination** ≠ the port we sent from, and a
  SYN-ACK whose ack ≠ our ISN+1 (layer-4 SYN probes, where the ISN is known) —
  the same correlation the OS-fingerprint probe suite (`tcp_probe_suite` /
  `tcp_fp`) already applied. (`raw_scan.rs`.)
- **`--max-rate` is now a true global cap (review #2).** It was applied as a
  per-host pacer, so N hosts in flight sent up to `N × --max-rate` aggregate. A
  single `GlobalRateLimiter` on the shared scanner now paces every concurrent
  host against one ceiling. (`rate.rs`, `raw_scan.rs`, `main.rs`.)
- **Raw scans report a real per-port RTT (review #3).** `PortResult.rtt` was
  hardcoded to 0 on the raw path (the latency column / host-latency readout
  showed nothing); both the per-probe and fast engines now carry the measured
  round-trip. (`raw_scan.rs`.)
- **Adaptive per-probe timeout gained the Jacobson/Karels variance term (review
  #12).** It now waits `max(10×srtt, srtt + 4·rttvar)`, clamped to
  `[floor, --timeout]`. Taking the max means the variance term only ever *adds*
  headroom over the old flat-10× behaviour — on a jittery link a late-but-real
  reply is less likely to be dropped as `filtered`, and it can never tighten the
  window into a new false negative. (`rate.rs`, `raw_scan.rs`, `scanner.rs`.)
- **Raw IPv6 targets now say so instead of silently reporting "down" (review
  #13).** The pnet raw TCP channel is IPv4-only here; a one-line warning up front
  points the user at `--sT` (connect scan) for IPv6. (`main.rs`.)

## [0.106.1] - 2026-11-12

**Security hardening from the code review** (items 4 / 5 / 6 / 7): Rhai execution
limits, HTML-report XSS escaping, fail-closed self-update, and a Web-UI
DNS-rebinding guard. 703/703 tests.

### Security
- **`--script` Rhai engine now has resource limits (review #4).** A buggy or
  hostile script could spin forever or exhaust memory. The engine now caps
  operations (5M, reset per eval — so a runaway loop aborts), string size (1 MiB)
  and array size (100k). (`scripting.rs`.)
- **Custom HTML report escapes interpolated values (review #5).** Tera only
  autoescapes templates whose name ends in `.html`; the custom template was
  registered as `custom`, so attacker-controlled host banners landed in the report
  unescaped (stored XSS). It is now registered as `custom.html`. (`report.rs`.)
- **Self-update is fail-closed on a missing checksum (review #6).** If
  `SHA256SUMS.txt` was absent the updater installed anyway; it now aborts unless
  the download's SHA-256 is listed and matches. (`updater.rs`.)
- **Web UI rejects cross-origin Host headers (review #7).** For a loopback bind
  (the default) the server now 403s any request whose `Host` isn't `127.0.0.1` /
  `localhost` / `[::1]` on the bind port, closing a DNS-rebinding path to the scan
  history. (`webui.rs`.)

### Note
- The rest of the 26-item review is triaged but intentionally NOT in this release:
  large refactors (run()/Cli split, workspace, feature gating, subcommands),
  engine changes that need Kali validation (SYN probe correlation, global rate
  limit, adaptive RTT/timeouts, IPv6 raw), and items that conflict with a standing
  decision (#11 fast-engine-as-default) or are already done (#14 nmap-os-db matcher).

## [0.106.0] - 2026-11-12

**`--brute-protocol rdp` now computes the CredSSP pubKeyAuth channel binding** —
the fourth and last "falli tutti" item (v0.101.3 §16). 702/702 tests. **Best-effort
and UNVALIDATED against real Windows** — stays Alpha pending a Windows RDP host.

### Added
- **CredSSP v5+ pubKeyAuth (channel binding) for the RDP brute.** The adapter
  already did X.224 PROTOCOL_HYBRID, the TLS handshake, and NTLM
  NEGOTIATE/CHALLENGE/AUTHENTICATE over CredSSP TSRequests; the one gap was
  pubKeyAuth. It now extracts the server's SubjectPublicKeyInfo from the TLS peer
  cert, derives the NTLM session key (HMAC-MD5 over the NTProofStr) and the client
  sign/seal keys, SHA-256-hashes `magic || clientNonce || SPKI`, seals it under the
  session key (hand-rolled RC4 — no new dependency) and sends it as pubKeyAuth [3]
  + clientNonce [5]. A server pubKeyAuth in the reply (no errorCode) now makes a
  positive **authoritative**, not just suggestive. `RUSTYMAP_RDP_DEBUG=1` traces
  the SPKI, session key and reply. The crypto primitives (RC4 vs RFC 6229, session
  key, binding hash, seal) are unit-tested. (`brute_rdp.rs`.)

### Note
- **The end-to-end CredSSP binding is UNVALIDATED against a real Windows RDP
  host** — the lab has none (xrdp doesn't speak CredSSP; B6 was inconclusive). The
  version / flag / SPKI-form / seal-ordering choices follow MS-CSSP but need a
  Windows target to confirm; expect a debug-trace iteration like the SMB/mssql
  sagas. `rdp` **stays Alpha** until a Windows host validates it. Negatives
  (NTSTATUS error codes) remain reliable.

## [0.105.0] - 2026-11-12

**`--os-fp-v6` classifier expanded to more OS families and eras** — the third
"falli tutti" item (v0.101.3 §16). 697/697 tests. Stays Alpha pending
real-v6-host validation.

### Changed
- **Richer IPv6 SYN-ACK classification (`classify_v6`).** Beyond the previous
  Linux / Windows / macOS-FreeBSD / generic buckets, the classifier now separates:
  Linux kernel eras (2.6 / 3.x–4.x / 5.x–6.x, incl. Android) by window size;
  modern vs legacy Windows (WS 8 + SACK vs WS 2); macOS/FreeBSD/DragonFly (WS 6 +
  TS) vs **OpenBSD** (WS 6, no TS — it disables timestamps); NetBSD; and
  Solaris/illumos/AIX (low WS + TS); plus a network-device/embedded bucket.
  Confidence tops ~82% for the strong window-scale signatures. (`os_fp_v6.rs`.)

### Note
- `--os-fp-v6` **stays Alpha**: this sharpens the classifier on the SYN-ACK
  signals already collected, but the full nmap **S1–S12 raw IPv6 probe suite** is
  still future work (large, and needs real v6 hosts to develop + validate).
  Re-test `--os-fp-v6-multi <host> --os-fp-v6-ports 22,80,443` vs `nmap -6 -O` on
  a few real hosts; agreement on ≥3 families → promote.

## [0.104.0] - 2026-11-12

**`--ipa-scan` now parses the Mach-O binary and the provisioning-profile
entitlements** — the second "falli tutti" item, from the v0.101.3 §16 Gruppo-3
plan. 696/696 tests. Stays Alpha pending a Kali re-test on a real IPA.

### Added
- **Mach-O header analysis of the main executable.** A hand-rolled parser (no new
  dependency) reads the magic (thin/fat, 32/64-bit), architecture, and the
  security flags: **PIE** (ASLR), FairPlay **encryption** (`LC_ENCRYPTION_INFO`
  cryptid), **code-signature** presence (`LC_CODE_SIGNATURE`) and an `__RESTRICT`
  anti-debug segment. Fat/universal binaries are followed to their first slice.
- **Entitlements from `embedded.mobileprovision`.** The cleartext plist is sliced
  out of the signed CMS blob and the security-relevant keys are flagged:
  `get-task-allow` (debuggable), `aps-environment`, and notable capabilities
  (keychain-access-groups, app-groups, associated-domains, VPN/Hotspot, data
  protection). (`ipa_scan.rs`.)

### Note
- `--ipa-scan` **stays Alpha** until validated on a real IPA (the lab's earlier
  test used a synthetic plist-only IPA with no Mach-O). Run `--ipa-scan app.ipa
  --experimental-confirm` on an app with known issues vs MobSF; if the Mach-O flags
  + entitlements match, it promotes.

## [0.103.0] - 2026-11-12

**`--owasp-scan` gains an LFI/path-traversal probe and a time-based blind-SQLi
fallback** — closing the two gaps the v0.101.3 §9 wapiti comparison flagged.
691/691 tests. Stays Alpha (no JS rendering).

### Added
- **A03 LFI / path-traversal probe (`--owasp-checks lfi`, on by default).** Per
  param it sends `../…/etc/passwd` and Windows `win.ini` traversal variants
  (plain, `....//`, URL-encoded, back-slash) and matches only unmistakable file
  signatures (`root:x:0:0:`, win.ini `[extensions]` / `; for 16-bit app support`),
  so it is low-FP. Covers DVWA's File-Inclusion page, which the old probe set
  missed vs wapiti. (`owasp_probes.rs`, `main.rs`, `cli.rs`, `guide.rs`.)
- **Blind, time-based SQLi fallback in the `sqli` check.** When no error-based
  fingerprint surfaces, the probe tries DB-`sleep` payloads (MySQL `SLEEP`,
  PostgreSQL `pg_sleep`, MSSQL `WAITFOR DELAY`) and flags the param when the
  response is delayed well past a per-param baseline — catching DVWA's blind-SQLi
  page. Reuses the CMDi time-probe's baseline logic. (`owasp_probes.rs`.)

### Note
- `--owasp-scan` **stays Alpha** (no JavaScript rendering). These additions bring
  it level with wapiti's coverage on DVWA; next (still open from §9): the crawler
  seed/scope refinements N7/N8 and file-upload XSS probing.

## [0.102.3] - 2026-11-11

**`--ssh-audit` now covers SSH on a non-standard port, not just :22** (bug N6 —
the last item from the v0.101.3 report). 690/690 tests.

### Fixed
- **`--ssh-audit` only probed port 22 (bug N6).** SSH on a non-standard port
  (e.g. 2222) found open by the scan was never audited. The audit now runs when the
  port is 22 **or** `-sV` identified the service as SSH (OpenSSH, Dropbear, … by
  product or banner), so a moved SSH daemon is covered. Without `-sV` it falls back
  to the standard port, as before. (`main.rs`.)

### Note
- This closes every actionable item from the v0.101.3 regression report
  (0.B / N1 / N3 / N5 / 1.A / 5.D / N2 / N6). N4 was a Docker artefact, not a bug.

## [0.102.2] - 2026-11-11

**`--osdb-submit` now runs a real scan so the pack carries the OS guess and
service versions** (bug N2). 690/690 tests.

### Fixed
- **`--osdb-submit` pack was sparse — only a TTL-based guess (bug N2).** The
  handler built the pack from an empty-ports host, so `os_fp` could only TTL-guess
  (the "Linux | X | 55%" pack) and no service banners were collected, even when the
  user passed `-O -sV -p`. It now runs a connect scan on the requested ports
  (falling back to a common set when `-p` is absent), service-detects the open
  ports, and OS-fingerprints with real port states before building the pack — so it
  reflects the true OS family / confidence and the service versions. (`main.rs`.)

### Note
- Last report item left: **N6** `--ssh-audit` probes only `:22` (INFO).

## [0.102.1] - 2026-11-11

**`--vuln-ssl-ccs` no longer mislabels a modern TLS port as "port not TLS"** (bug
5.D). 690/690 tests.

### Fixed
- **CCS-injection check reported "port not TLS" on a TLS port (bug 5.D).** The
  probe sends a legacy TLS 1.0 ClientHello (old RSA ciphers, no SNI) to inject the
  early ChangeCipherSpec; a modern server (e.g. GitHub) that refuses TLS 1.0 / RSA
  key exchange answers with a TLS alert and never completes the handshake, which
  the code read as "not TLS". It now inspects the reply — a TLS record/alert means
  the port IS TLS but rejected the obsolete handshake, reported as **"n/a (modern
  TLS — legacy CCS check doesn't apply)"**, distinct from a genuinely non-TLS port.
  (`vuln_ssl_ccs.rs`.)

## [0.102.0] - 2026-11-11

**UDP scan now proves `open` with protocol payloads + a UDP-response listener**
(bug 1.A — the last HIGH-severity gap from the v0.101.3 regression report).
690/690 tests.

### Added
- **`--sU` distinguishes `open` from `open|filtered` by eliciting a real reply.**
  The scanner used to send an empty datagram and listen only for ICMP, so a live
  service that needs a well-formed request (NTP, DNS, SNMP, …) never answered and
  read `open|filtered` where nmap reports `open`. It now:
  - sends a **protocol-specific payload** for common UDP services (DNS 53, NTP 123,
    SNMP 161, NetBIOS 137, IKE 500, RPC 111, SSDP 1900, MS-SQL browser 1434),
    mirroring `nmap-payloads`;
  - runs a **UDP-response listener** (a second raw receiver, twin of the ICMP one):
    a reply from the probed port is positive proof it is **open**.
  Classification is now: UDP reply → `open`, ICMP port-unreachable → `closed`,
  other ICMP unreachable → `filtered`, silence → `open|filtered`. Unknown ports
  keep the empty-datagram behaviour. (`udp_scan.rs`.)

### Note
- **Validate on Kali:** `sudo rustymap --sU -p 53,123,161,500 scanme.nmap.org` vs
  `nmap -sU` — 123/ntp should now read `open` (was `open|filtered`), 53/500 closed.
- Still open from the report (smaller, next in sequence): **5.D** vuln-ssl-ccs
  label on a TLS port, **N2** `--osdb-submit` pack, **N6** `--ssh-audit` only :22.

## [0.101.5] - 2026-11-10

**Fixes invalid `--oX` XML when a service banner carries raw control bytes** (bug
N5 — the only output-format FAIL in the v0.101.3 report). 689/689 tests.

### Fixed
- **`--oX` produced unparseable XML for binary service banners (bug N5).** A MySQL
  (or other binary-protocol) banner can carry raw C0 control bytes (NUL, etc.). The
  escaper handled the markup specials (`< > & " '`) but passed control bytes
  through, and those are illegal in XML 1.0 even as numeric references, so the
  document failed to parse. `escape()` now drops C0 control characters (except
  tab/newline/CR) before escaping. (`xml_out.rs`.)

### Note
- Still open from the report: **1.A** UDP `open` vs `open|filtered` (ALTA — needs
  protocol-specific payloads + a UDP-response listener; coming next as a MINOR
  release), **5.D** vuln-ssl-ccs label on a TLS port, **N2** `--osdb-submit` pack,
  and **N6** `--ssh-audit` probing only `:22` (INFO). 0.B / N1 / N3 were already
  fixed in v0.101.4 — re-test to confirm.

## [0.101.4] - 2026-11-10

**Three bug fixes from the v0.101.3 Kali regression report:** 0.B (NXDOMAIN →
loopback scanned silently), N1 (crawler follows logout), N3/4.C (http-methods
flags a redirect as accepted). 688/688 tests.

### Fixed
- **A named host that resolved to loopback was scanned silently (bug 0.B, HIGH).**
  A nonexistent domain served by a catch-all resolver (e.g. dnsmasq
  `address=/#/127.0.0.1`) comes back as 127.0.0.1, and RustyMap scanned localhost
  with no notice. It now prints a prominent warning whenever a hostname resolves to
  a loopback address, exempting explicit `localhost`-family targets. (A genuine
  NXDOMAIN already errors out; this covers catch-all / typo resolutions that return
  an address.) (`target.rs`.)
- **The web crawler followed `/logout` links and killed its own session (bug N1).**
  During the BFS it visited logout/signout/disconnect URLs, so every endpoint found
  afterwards — and every `--owasp-scan` probe — ran logged-out (0 findings unless
  you narrowed the seed + depth by hand). The crawler now skips session-destroying
  links. Improves both `--web-crawl` and `--owasp-scan`. (`web_crawl.rs`.)
- **`--http-methods` flagged a 3xx redirect as "ACCEPTED" (bug N3/4.C).** A PUT or
  DELETE that answered 301 was reported ACCEPTED/critical. Probe responses are now
  classified by status class: 2xx = Accepted, **3xx = Redirect** (not acceptance),
  4xx/5xx = Refused; a method advertised in the `Allow` header still shows Listed.
  A redirect no longer carries the method's severity. Also stopped sending each
  probe twice. (`http_methods.rs`.)

### Note
- Still open from the report (next batch): **1.A** UDP `open` vs `open|filtered`
  (needs protocol-specific payloads), **5.D** vuln-ssl-ccs "port not TLS" label on a
  TLS port, **N2** `--osdb-submit` pack not integrating `-O` / `-sV` results.

## [0.101.3] - 2026-11-04

**`--sI` idle/zombie scan promoted Alpha → Production.** Kali lab: all 9 probed
port states matched `nmap -sI` on a real predictable-IPID zombie. 684/684 tests.

### Changed
- **`--sI` (idle scan) promoted to Production.** Validated vs `nmap -sI` on a
  predictable-IPID zombie: open/closed/filtered states agreed 9/9. It still needs
  such a zombie (modern OSes randomize IPID), but that is an inherent prerequisite
  of idle scanning — `nmap -sI` requires the same — not a defect. No longer needs
  `--experimental-confirm`. (`maturity.rs`.)

### Note
- Non-Production now: **0 Beta, 7 Alpha** (brute `rdp`, `--ipa-scan`,
  `--owasp-scan`, `--web-crawl`, `--os-fp-v6`, `--threat-intel-misp`,
  `--osdb-submit`).

## [0.101.2] - 2026-10-31

**`--brute-protocol mssql` promoted Alpha → Production — the 8th network brute.**
Kali re-test on SQL Server 2022: HIT on `sa:Str0ng!Pass` = hydra, wrong password
rejected. 684/684 tests.

### Changed
- **mssql brute promoted to Production.** Validated vs `hydra mssql://` on a SQL
  Server 2022 container (v0.101.1 binary): the correct credential HIT matched
  hydra and the wrong credential was rejected (no more "connection error"). The
  path took three releases — the TDS-over-TLS login (v0.100.18), whole-session
  `ENCRYPTION=ON` + a defensive reply read (v0.100.19), and the LOGIN7 94-byte
  header fix (v0.101.1). SQL Server Authentication only; it no longer needs
  `--experimental-confirm`. (`maturity.rs`.)

### Note
- **8 network brute protocols now at Production:** ftp / ssh / smb / mysql /
  postgres / ldap / vnc / mssql. `rdp` is the only brute still Alpha (CredSSP
  pubKeyAuth unimplemented — needs a real Windows host). **0 Beta, 8 Alpha.**

## [0.101.1] - 2026-10-31

**Fixes the mssql LOGIN7 packet so the brute can finally authenticate against SQL
Server.** A Kali re-test (hydra HIT, RustyMap MISS, `connection error`) traced it
to a malformed LOGIN7 header. 684/684 tests. (Stays Alpha pending the Kali HIT it
unblocks.)

### Fixed
- **MSSQL brute: the LOGIN7 fixed header was 86 bytes, not the 94 required by
  [MS-TDS] §2.2.6.4.** It omitted the trailing `ibChangePassword` /
  `cchChangePassword` / `cbSSPILong` fields (8 bytes), so every variable-string
  offset (hostname, username, password, …) was 8 bytes short — SQL Server 2022
  parsed a malformed LOGIN7 and silently dropped the connection after our packet.
  The v0.101.0 debug trace showed exactly this: PRELOGIN `0x01`, TLS handshake
  complete, LOGIN7 sent, then no reply. This pre-dated the TLS work (the header
  was wrong since the original v0.65 adapter); v0.100.19's `ENCRYPT_ON` +
  defensive-read fixes were necessary but not sufficient. The fixed header is now
  94 bytes with the trailing fields zeroed. New test `login7_fixed_header_is_94_bytes`
  asserts `ibHostName == 94`. (`brute_mssql.rs`.)
- **`read_login_response` could drop a TLS record split across TCP segments.**
  After feeding socket bytes to rustls it called `pending.clear()`, discarding any
  bytes `read_tls` had not consumed (a partial record). It now drains only the
  consumed prefix and keeps the tail for the next read. Latent — login replies are
  usually a single segment — but a real correctness bug.

### Note
- mssql **stays Alpha** until the Kali re-test confirms a HIT vs `hydra mssql://`
  on a real SQL Server 2022. Not testable from the Windows dev box (no SQL
  Server). HIT = hydra → promote (8th brute at Production). Credit: the detailed
  Kali RCA that pinned the exact byte offset.

## [0.101.0] - 2026-10-30

**`--owasp-scan` gains a command-injection probe and now actually reports findings
on authenticated apps** (DVWA low: XSS + SQLi + CMDi, 0 false positives in the
v0.101.0 Kali R&D run). 683/683 tests. **Stays Alpha** — no JS rendering; ZAP /
sqlmap still outperform on real engagements.

### Added
- **A03 command-injection probe (`--owasp-checks cmdi`, on by default).** Per param
  it injects a shell separator + `echo <token>` (`;`, `|`, backtick) and, as a
  blind fallback, a `sleep` time-probe measured against a per-param baseline. A
  marker hit requires the token to appear **alone** (the command ran), never the
  literal `echo <token>` (mere reflection) — so XSS-reflective pages don't
  false-positive. (`owasp_probes.rs`, `main.rs`, `cli.rs`, `guide.rs`.)

### Fixed
- **GET probes omitted sibling form fields, so nothing fired on gated apps.** A
  form-discovered GET endpoint was probed with only the target param, but DVWA (and
  many apps) gate the query on `isset($_REQUEST['Submit'])` — so the vulnerable path
  never ran and the scan reported 0 findings even when authenticated. GET requests
  now carry **every** endpoint param (target = payload, siblings = their existing
  value or `1`). (`owasp_probes.rs`.)
- **SSRF false positive from a too-greedy marker.** The `127.0.0.1:1` marker matched
  our own reflected payload; removed, leaving only backend connection-failure
  strings that prove the server actually dialed out.

### Changed
- **9 more SQL error fingerprints** (broader MySQL / PostgreSQL / MSSQL / Oracle /
  DB2 coverage) for the error-based SQLi probe.

### Note
- `--owasp-scan` **stays Alpha**: these changes make it find real bugs on DVWA, but
  it still has no JavaScript rendering and is noisier than ZAP / sqlmap. Re-validate
  on DVWA and report the finding + FP counts vs `zap-baseline.py`.

## [0.100.19] - 2026-10-30

**Fixes the v0.100.18 mssql TDS-over-TLS login: the handshake completed but the
LOGIN7 reply failed with "connection error".** 681/681 tests. (Stays Alpha pending
the Kali re-test it unblocks.)

### Fixed
- **MSSQL brute: TLS handshake succeeded but the login reply could not be read.**
  The adapter advertised `ENCRYPTION = OFF`, which makes SQL Server negotiate
  *login-only* encryption: the handshake and LOGIN7 are encrypted, but the server's
  reply comes back as a **cleartext** TDS packet. The old read path fed those
  cleartext bytes to rustls, which rejected them as a malformed TLS record — the
  v0.100.18 Kali re-test saw exactly this ("handshake completa, LOGIN7-over-TLS
  fallisce"). Two changes fix it (`brute_mssql.rs`):
  - PRELOGIN now advertises `ENCRYPTION = ON`, so the server encrypts the **whole
    session** — the login reply stays inside TLS, with no mid-stream switch back to
    cleartext.
  - The reply read is now defensive: it peeks the first byte off the socket and
    decrypts through rustls if it is a TLS record (`0x14`–`0x17` / `0x03xx`) or
    parses it as a raw TDS packet if the server answered in cleartext — correct
    under either negotiation.

### Added
- `RUSTYMAP_MSSQL_DEBUG=1` now also traces the first post-login bytes on the wire
  and whether they are a TLS record or a cleartext TDS packet — so if the re-test
  still misses, the trace pinpoints it in one run.

### Note
- mssql **stays Alpha** until the Kali re-test confirms a HIT vs `hydra mssql://` on
  a real SQL Server 2022. Can't be validated from the Windows dev box (no SQL
  Server). HIT = hydra → promote (8th brute at Production).

## [0.100.18] - 2026-10-29

**`--brute-protocol mssql` now does TDS-over-TLS login — works against modern
SQL Server 2016+/2022.** 679/679 tests. (Stays Alpha pending a Kali re-test.)

### Fixed
- **MSSQL brute could not authenticate against SQL Server 2016+/2022.** The
  adapter advertised `ENCRYPTION = NOT_SUP` in PRELOGIN and sent a cleartext
  LOGIN7, but modern SQL Server *always* encrypts the login exchange and rejected
  it — the v0.100.17 Kali sweep MISSED even the correct credential. The adapter now:
  - advertises `ENCRYPTION = OFF` (encryption supported) in PRELOGIN;
  - performs a TLS handshake whose records are each wrapped in a TDS `0x12`
    (PRELOGIN) packet — the framing quirk unique to TDS;
  - after the handshake sends the LOGIN7 packet as TLS application data (raw TLS
    records on the wire) and reads the login reply the same way.
  Driven over rustls' low-level `ClientConnection` (any server cert accepted — SQL
  Server self-signs by default). Legacy `NOT_SUP` servers keep the cleartext path.
  (`brute_mssql.rs`.)

### Added
- `RUSTYMAP_MSSQL_DEBUG=1` prints a stderr trace of the negotiated encryption byte,
  handshake completion, and the login-response head — so the first Kali run is
  diagnosable (lesson from the SMB brute saga).

### Note
- mssql **stays Alpha** until a Kali re-test confirms it: run
  `--brute-protocol mssql --brute-pair 'sa:<pw>'` against a real SQL Server 2022 and
  compare to `hydra mssql://`. HIT = hydra → promote (8th brute at Production). Can't
  be validated from the Windows dev box (no SQL Server).

## [0.100.17] - 2026-10-29

**v0.100.17 Kali sweep outcomes: promoted `--ics-scan` and `--apk-scan` to
Production; fixed `--owasp-scan` probing targets unauthenticated.** 676/676 tests.

### Changed
- **`--ics-scan` promoted Alpha → Production.** Lab-validated on a fresh Conpot
  honeypot: RustyMap fingerprinted Modbus (:502) and S7comm (:102) with raw-byte
  evidence where nmap's own `modbus-discover` and `s7-info` scripts both errored
  out. Validated against Conpot only — real PLCs may behave differently; keep it
  read-only against production. (`maturity.rs`.)
- **`--apk-scan` promoted Alpha → Production.** Lab-validated on InsecureBankv2:
  flagged 5 dangerous permissions, `debuggable`, `allowBackup`, exported
  components and AdMob/Analytics trackers — matching every documented issue with
  zero false positives. Secret-string patterns may still FP on obfuscated APKs.
  (`maturity.rs`.)

### Fixed
- **`--owasp-scan` probed the target unauthenticated and found nothing.** The
  crawler authenticated through a cookie jar, but the probe layer built its own
  `reqwest::Client` with no cookie, so every XSS/SQLi/redirect/SSRF request on an
  auth-gated app (e.g. DVWA) hit the login redirect — 0 findings on a target where
  the bugs are trivially exploitable. `ProbeConfig` now carries the session cookie
  (`--web-cookie`) and the probe client seeds a jar at each site root.
  (`owasp_probes.rs`, `main.rs`.)
- **A `--web-cookie "a=1; b=2"` string kept only the first cookie.** Both the
  crawler and the probes seeded the jar with `add_cookie_str(whole_string, …)`,
  which reads everything after the first `;` as *attributes* of the first cookie
  and discards the rest — dropping DVWA's `security=low` next to its `PHPSESSID`,
  so the vuln never fired even once authenticated. A shared `seed_cookie_jar`
  helper now splits on `;` and adds each pair independently. (`web_crawl.rs`.)

### Note
- These close the actionable items from the v0.100.17 Kali Alpha sweep (Phase B).
  The fast-engine ICMP rate-limit back-off (Phase A) was also confirmed on Kali
  (NEEDS-KALI #4 closed): 15 `[raw-icmp]` back-off lines against an iptables-REJECT
  target, cwnd halving 62 → 32 → 16. The `--owasp-scan` fix needs a Kali re-run of
  DVWA to confirm it now reports the XSS/SQLi; it stays Alpha regardless (no CMDi
  probe, no JS rendering). mssql stays Alpha — the cleartext-LOGIN7 MISS on SQL
  Server 2022 confirms it needs a TDS-over-TLS login path.

## [0.100.16] - 2026-10-29

**Fixed two Alpha-gate wiring bugs; added the Alpha validation sweep plan.** 675/675 tests.

### Fixed
- **`--sI` (idle scan) Alpha gate never fired.** `main.rs` gated `ScanType::Idle`
  with the key `"-sI"`, but the registry key (and the CLI flag) is `"--sI"`, so the
  lookup missed and the idle scan ran WITHOUT requiring `--experimental-confirm`.
  Now gated with `"--sI"`. (Same class as the v0.100.4 `--owasp-probes` slip.)
- **`--threat-intel-misp` was advertised in the maturity matrix as a non-existent
  `--threat-intel-sync` flag.** The gate fired (both sides used the same string),
  but the matrix named a flag you can't type. Registry key + gate renamed to the
  real flag `--threat-intel-misp`; the note now also mentions `--threat-intel-match`.
- **`--osdb-submit` note corrected** — it builds a submission pack to stdout /
  `--osdb-submit-out`; it does not auto-submit to any endpoint.

### Added
- **`KALI_ALPHA_SWEEP.md`** — a verified, per-feature validation checklist for all
  11 Alpha features (target to set up, exact command, reference tool, and whether
  each is a realistic Production candidate or Alpha-by-design), to work through the
  whole set on Kali.

## [0.100.15] - 2026-10-29

**`--fast-engine` ICMP back-off is now observable under `--trace-raw`.** 675/675 tests.

### Changed
- **The fast-engine congestion window now logs when an ICMP destination-unreachable
  (type 3) forces a back-off.** The back-off (admin-prohibited / port-unreach /
  frag-needed → halve the cwnd) shipped in v0.100.1 but printed nothing, so it
  couldn't be confirmed in the lab — the home /24 only drops silently, never
  REJECTs. With `--trace-raw` it now prints
  `[raw-icmp] N ICMP dest-unreachable (type 3) during wave → cwnd back-off to W`.
  No behaviour change otherwise. (`raw_scan.rs`.)

### Why
To make the Fase 31 ICMP rate-limit signal (#4) validatable: it needs a target
that REJECTs (sends ICMP type 3) rather than silently dropping — e.g. an iptables
`-j REJECT --reject-with icmp-port-unreachable` rule. Until now the only lab
evidence was the fail-safe (0 type-3 → no-op); this makes the active path visible.

## [0.100.14] - 2026-10-29

**`--brute-protocol smb` promoted Beta → Production — all 7 network brute adapters
are now Production.** 675/675 tests.

### Changed
- **`--brute-protocol smb` is now Production.** The v0.100.13 Type-3 fix was
  validated on Kali: against Metasploitable 2 Samba 3.0.20, RustyMap finds
  `msfadmin:msfadmin` in 6 attempts — the same hit and attempt count as
  crackmapexec, and matching hydra — with no guest-mapping false positive
  (`root:wrong` now rejected). This completes the set:
  **ftp / ssh / smb / mysql / postgres / ldap / vnc are all Production (7/7).**
  (`maturity.rs`.) The gate test is now a registry-wide policy check
  (`gate_policy_matches_all_tiers`), since no Beta-tier features remain.

### Why
Closes BRUTE-1, open since v0.100.3. Getting SMB right took a four-bug chain, all
found and fixed over v0.100.10→.13: UID correlation, session-setup `ByteCount`,
the missing `CAP_EXTENDED_SECURITY`, and finally the Type-3 Version-field length
that had been silently guest-mapping every credential. The remaining
non-Production features are 11 Alpha (brute rdp/mssql, apk/ipa-scan,
threat-intel-sync, osdb-submit, sI, os-fp-v6, owasp-scan, ics-scan, web-crawl),
each needing a dedicated target.

## [0.100.13] - 2026-10-29

**SMB brute: fixed the 4-byte Type-3 misalignment that made Samba guest-map every
credential.** 675/675 tests.

### Fixed
- **`--brute-protocol smb` NTLMSSP AUTHENTICATE had a 12-byte Version field where
  the layout budgeted 8.** `header_len` (the fixed part before the payload)
  counted the Version as 8 bytes, but the code wrote 12, so every security-buffer
  `BufferOffset` (LM / NT response / domain / username / workstation) pointed 4
  bytes short. The server read a shifted, corrupt NT response and username and
  fell back to an anonymous/guest session — which on Metasploitable 2's Samba
  3.0.20 (`map to guest`) returned `STATUS_SUCCESS` identically for every
  credential, so `root:wrong` and `msfadmin:msfadmin` were byte-for-byte the same
  reply (the lab false positive, same UID and all). The Version field is now
  exactly 8 bytes, so the offsets line up and the server actually validates the
  credential. Added a regression test asserting the NT-response security buffer
  frames the real NT bytes. (`brute_smb.rs`.)

### Why
Found by code inspection after the v0.100.12 `RUSTYMAP_SMB_DEBUG` dump showed valid
and invalid credentials producing identical guest responses — the signature of a
login the server never actually evaluated (not merely an indistinguishable one).
`smb` stays **Beta** until the Kali re-test confirms `msfadmin:msfadmin` is found
and `root:wrong` rejected, matching crackmapexec/hydra.

## [0.100.12] - 2026-10-28

**SMB brute diagnostics — the guest-mapping false positive persists.** 674/674 tests.

### Added
- **`RUSTYMAP_SMB_DEBUG=1` dumps the SMB brute exchange.** For each attempt it
  prints (to stderr) the parsed status / Action / guest flag plus the hex of the
  challenge reply, the AUTHENTICATE request we sent, and the server's reply — to
  pin down the Metasploitable 2 Samba 3.0.20 false positive from exact bytes
  rather than another blind guess. (`brute_smb.rs`.)

### Known issue
- **`--brute-protocol smb` still false-positives on Metasploitable 2 Samba
  3.0.20.** The v0.100.11 `SMB_SETUP_GUEST` (Action bit 0) check did not catch it
  in the lab re-test — `root:wrong` is still read as a hit while crackmapexec and
  hydra correctly reject it and find only `msfadmin:msfadmin`. Either Samba
  signals the guest mapping somewhere other than the Action bit, or the Type-3 we
  send is being guest-mapped upstream (malformed NTLMv2 / username). Under
  investigation with the new diagnostics. **`smb` stays Beta — do not rely on its
  results yet.**

## [0.100.11] - 2026-10-28

**SMB brute no longer reports a Samba guest mapping as a hit.** 673/673 tests.

### Fixed
- **`--brute-protocol smb` now rejects a guest-mapped session.** After the
  v0.100.10 UID fix the Type-3 AUTHENTICATE reached Samba, but the adapter read
  any `NT_STATUS 0` as success. Metasploitable 2's Samba runs `map to guest`, so
  an unknown user / bad password is granted a GUEST session with status 0 — the
  adapter marked the first wrong pair (`root:wrong`) as a hit (lab false
  positive, confirmed against crackmapexec + hydra). It now also checks the
  SessionSetupAndX response `Action` field: `SMB_SETUP_GUEST` (bit 0) set →
  guest mapping, not authentication of the submitted credential → treated as a
  failure, matching crackmapexec/hydra. (`brute_smb.rs`.)

### Why
Chained straight off the v0.100.10 lab re-test: the UID fix worked (the server
now processes the credential), which exposed a second defect — status-only
success detection. `smb` stays **Beta** until a clean re-test shows
`msfadmin:msfadmin` found and `root:wrong` rejected, matching the reference
tools.

## [0.100.10] - 2026-10-28

**SMB brute now echoes the server UID — the BRUTE-1 root cause.** 671/671 tests.

### Fixed
- **`--brute-protocol smb` AUTHENTICATE now echoes the server-assigned UID.**
  The hand-rolled SMBv1 NTLMSSP flow sent its Type-3 AUTHENTICATE with UID 0
  instead of the UID the server assigned in its CHALLENGE reply, so the server
  could not correlate the Type-3 with the challenge it issued and rejected
  **every** credential — the adapter authenticated nothing on Metasploitable 2
  Samba 3.0.20 while hydra/crackmapexec succeeded (lab BRUTE-1). It now captures
  the UID from the challenge response and echoes it. Two secondary bugs fixed in
  the same path: the Session Setup ANDX `ByteCount` was one short (excluded the
  trailing pad byte), and `Capabilities` omitted `CAP_EXTENDED_SECURITY`
  (0x80000000) so the server wasn't told the blob was NTLMSSP. The two
  session-setup builders now share one `wrap_session_setup` helper so their
  parameter blocks can't drift. (`brute_smb.rs`.)

### Why
`smb` is the last network brute adapter still Beta. The v0.100.3 lab note ("no
SMBv1 fallback") was imprecise — the adapter does negotiate SMBv1; the real
defect was UID correlation, which makes a server reject otherwise-valid
credentials. `smb` stays **Beta** until this is validated against Samba 3.0.20
with hydra/crackmapexec as the reference (the single-connection path can't be
self-tested on Windows). SMBv1 NTLMSSP only — fine for old Samba; modern
SMB2/3-only servers would need a separate negotiate path.

## [0.100.9] - 2026-10-28

**`--brute-protocol ssh` promoted Beta → Production.** 666/666 tests.

### Changed
- **`--brute-protocol ssh` is now Production.** The v0.100.8 retry-backoff fix
  was validated on Kali against hydra: RustyMap recovered the known-valid
  credential (`testbrute:test123`) on a modern OpenSSH server in 8 effective
  attempts, riding out the server's connection drops with the new backoff. In
  the same run hydra's 16 parallel tasks tripped the container's `MaxStartups`
  and missed intermittently — so RustyMap's sequential + backoff approach was the
  more reliable of the two here. (`maturity.rs`.) The `beta_gate_passes_silently`
  test now exercises `--brute-protocol smb` (the remaining Beta brute adapter).

### Why
Closes the ssh thread opened at v0.100.5: `--brute-pair` / `--brute-userpass`
already agreed with hydra, and the larger `--brute-userlist × --brute-passlist`
mode — the one that was missing the credential under the server's burst throttle
— now finds it. ssh is the 6th of 7 network brute adapters at Production
(ftp / postgres / ldap / mysql / vnc / **ssh**); only `smb` remains Beta, pending
the SMBv1 NTLM fallback for old Samba (BRUTE-1).

## [0.100.8] - 2026-10-28

**Brute retry now outlasts a server burst-throttle, so a throttled valid
credential is no longer lost.** 666/666 tests.

### Fixed
- **Transport-error retry uses seconds-scale exponential backoff with jitter,
  and retries 4 times (was 2 at 120/240 ms).** When a target throttles a burst
  of rapid connects (e.g. OpenSSH `MaxStartups`), the attempt carrying the valid
  credential gets dropped on the wire; the old sub-second retry landed inside the
  same throttle window and also failed, so the credential was recorded as an
  error and skipped. Retries are now spaced 400ms / 800ms / 1.6s / 3s (+ up to
  250ms jitter) — long enough for the server's startup queue to drain — giving
  the valid pair several real chances to land. Retries still don't count against
  `--brute-max-tries`. (`brute.rs`.) Benefits every brute adapter, not just ssh.

### Why
Lab v0.100.7 ssh re-test on a confirmed-reachable modern server: at
`--brute-rate 1`, 11 of 16 connects errored (not auth-failed — v0.100.7's report
made that distinction clear) and the valid `testbrute:test123` was among the
dropped ones, so RustyMap missed a credential hydra found. Both tools degraded
after ~4–5 rapid connects, the signature of a server-side burst throttle; hydra
happened to test the valid pair before the throttle bit. This is not a KEX bug —
a single connection (sshpass, `--brute-pair`) always works — it was retry
recovery that gave up too fast. `ssh` stays **Beta** until the
`--brute-userlist × --brute-passlist` mode is re-confirmed against hydra on Kali.

## [0.100.7] - 2026-10-28

**Brute report distinguishes a dead target from "no valid credentials."**
665/665 tests.

### Changed
- **`brute::print_report` now surfaces connection errors.** A run where every
  attempt failed to connect (refused/reset/timeout — e.g. the service is down,
  filtered, or still booting) printed "no valid pair found", which reads like
  "the passwords are wrong" when in fact no credential was ever tested. The
  headline now appends "N connection error(s)", and an all-errored run prints a
  bold **INCONCLUSIVE** line telling the operator to verify reachability and
  re-run. Added `brute::error_count`. (`brute.rs`.)

### Why
Lab re-test of the ssh fix was invalid in a way the old output hid: hydra said
"connection refused" to the SSH container while RustyMap reported "16/16
attempts, 0 valid" — both had simply failed to reach the target (the container
wasn't listening yet), but only hydra's message made that obvious. This makes
RustyMap's verdict just as unambiguous.

## [0.100.6] - 2026-10-24

**Brute transport-error handling — a cred-missing bug found in the ssh positive
test.** 664/664 tests.

### Fixed
- **SSH adapter no longer brands a transport failure as "wrong password."**
  `brute_ssh` returned `Ok(false)` on a connect/auth failure or timeout, which
  the framework recorded as a clean auth-failure. So when the server throttled
  the one rapid attempt carrying the right credential, it was silently skipped.
  It now returns `Err` for connect/auth transport errors (a rejected password
  still returns `Ok(false)`). (`brute_ssh.rs`.)
- **The brute framework retries a pair on a transport error.** A `try_one`
  returning `Err` (refused/reset/timeout — often server throttling) is retried
  up to twice with backoff before being recorded as an error, mirroring hydra's
  reconnect-and-retry. Retries don't count against `--brute-max-tries`.
  (`brute.rs`.) Benefits every adapter, not just ssh.

### Why
Lab v0.100.5 ssh positive test: `--brute-pair` and `--brute-userpass` both HIT
and agreed with hydra (success path proven), but `--brute-userlist ×
--brute-passlist` (16 rapid attempts) MISSED the cred hydra found — the matching
attempt hit a throttled connection that was mis-recorded as an auth failure and
never retried. `ssh` stays Beta until the userlist×passlist mode is re-confirmed
against hydra on Kali.

## [0.100.5] - 2026-10-24

**`--brute-protocol mysql` and `vnc` promoted Beta → Production.** 662/662 tests.

### Changed
- **`--brute-protocol mysql` Beta → Production.** The v0.100.4 empty-password
  fix was re-validated on Kali: RustyMap now authenticates Metasploitable 2
  MySQL 5.0.51a (`root` with a blank password) and agrees with hydra.
- **`--brute-protocol vnc` Beta → Production.** The v0.100.4 RFB 3.3 handshake
  fix was re-validated: RustyMap now cracks Metasploitable 2 VNC (RFB 3.3,
  `password`) and agrees with hydra.

### Notes
- Brute adapters still Beta: `ssh` (inconclusive against the archaic OpenSSH
  4.7p1 — re-test vs a modern server) and `smb` (needs an SMBv1 NTLM fallback
  for old Samba, BRUTE-1). Five of seven network brute adapters are now
  Production (ftp, postgres, ldap, mysql, vnc).

## [0.100.4] - 2026-10-24

**Brute-adapter validation (`VALIDATION_0.100.3.md`): 3 promotions, 2 fixes, 1
naming fix.** 662/662 tests.

### Changed
- **`--brute-protocol ftp`, `postgres`, `ldap` promoted Beta → Production.**
  Each agreed with hydra on a real target (Metasploitable 2 vsftpd 2.3.4 /
  PostgreSQL 8.3 MD5 / osixia openldap simple-bind) on both the single-cred and
  needle-in-haystack tests, with wrong creds correctly rejected.
- **`--owasp-probes` renamed to `--owasp-scan` in the maturity registry and the
  Alpha gate.** The CLI flag has always been `--owasp-scan URL`; the maturity
  matrix (and the plan docs) named a flag that doesn't exist, so a tester typing
  `--owasp-probes` hit "unknown flag" and the Alpha gate keyed off a registry
  entry that no invocation matched. Now consistent.

### Fixed
- **BRUTE-2 — MySQL empty-password auth.** For a blank password the adapter sent
  a 20-byte zero scramble with auth-data-length 20, which the server reads as a
  wrong non-empty password (lab: MySQL 5.0.51a `root` with no password, which
  hydra authenticates). It now sends a zero-length auth response (length 0) for
  an empty password. (`brute_mysql.rs`.)
- **BRUTE-3 — VNC RFB 3.3 handshake.** The adapter only handled the RFB 3.7+
  security negotiation (1-byte count + type list). RFB 3.3 servers (e.g.
  Metasploitable 2) instead dictate the security type as a single 4-byte
  big-endian value with no client selection byte; the adapter now parses the
  server version (`rfb_minor`) and takes the 3.3 path when minor < 7.
  (`brute_vnc.rs`.)

### Notes
- `mysql` and `vnc` **stay Beta** — the fixes are offset/protocol-correct and
  unit-tested but untested against a live server from the dev box; re-run vs
  hydra on Kali to promote. Deferred: BRUTE-1 (smb needs an SMBv1 NTLM
  fallback for old Samba), BRUTE-4 (ssh legacy-KEX — low priority, test vs a
  modern OpenSSH), the `--ssh-audit` non-standard-port gap, and the cosmetic
  `ssl/` service-name prefix.

## [0.100.3] - 2026-10-24

**`--smb-audit` promoted Beta → Production.** 659/659 tests.

### Changed
- **`--smb-audit` Beta → Production.** The v0.100.2 SMB2-first fix was
  re-validated on Kali against Windows 11 24H2 (:445) and matched two reference
  tools three ways: dialect **SMB 3.1.1** and the signing verdict (*enabled but
  not required → relay-vulnerable*) agree with `nmap --script smb2-security-mode`
  and crackmapexec. Port 139 (SMB-over-NetBIOS) is correctly refused by modern
  Windows. This clears the BUG-1 disclaimer; the Beta spot-check warning no
  longer prints for `--smb-audit`. (`src/maturity.rs`.)

## [0.100.2] - 2026-10-24

**Fixes from the v0.100.1 Kali lab run (`VALIDATION_0.100.1.md`, 19-host /24).**
659/659 tests.

### Fixed
- **BUG-1 — `--smb-audit` now negotiates SMB2 first.** Against Windows 11 24H2
  (SMB3.1.1) the audit got a connection reset on both :139 and :445 while
  nmap/crackmapexec succeeded. Cause: it opened with a legacy `\xffSMB`
  multi-dialect negotiate, which modern Windows (SMB1 removed) RSTs outright.
  `smb_audit::audit` now sends a native **SMB2 NEGOTIATE** (dialects 2.0.2→3.1.1
  with the mandatory `PREAUTH_INTEGRITY_CAPABILITIES` context, as nmap/smbclient
  do) and falls back to the SMB1 negotiate only for genuinely SMB1-only servers.
  The packet is offset-checked by a new unit test. *(Beta → stays Beta until the
  SMB2-first path is confirmed against a live Win10/11 + Samba host — the fix is
  untested from the Windows dev box.)*

### Changed
- **`-O` promoted Beta → Production.** The v0.100.1 lab matched `nmap -O` on
  3/3 heterogeneous hosts — OpenWrt router, OpenWrt/Linux embedded (93%), and
  Windows 11 24H2 (exact family+version). (`src/maturity.rs`.)
- **NOTE-2 — HTML/Markdown report diff is capped.** A full-port diff against a
  rate-limiting host churned thousands of filtered↔closed flips, writing ~14K
  `<li>` into the HTML. The per-host `state_changes` list now renders at most 50
  rows with a "`+N more port-state change(s) not listed`" summary; the
  open-port movement (newly-open / no-longer-open) is still shown in full.

### Notes
- NOTE-1 (`-sV` not naming the product behind TLS on :443) is the known
  version-intensity gate, not a regression — raise `--version-intensity` for the
  TLS app-layer probe. NOTE-3 (ICMP back-off untestable against a silently
  filtering router) still needs a host that actually sends ICMP type-3.

## [0.100.1] - 2026-10-23

**The last big-list item (#4 ICMP rate-limit) plus HTML report trim.** 658/658
tests. This closes the "falli tutti insieme" set — every item the user listed
is now implemented.

### Added
- **#4 — ICMP destination-unreachable now drives congestion back-off.** The raw
  engine opens one shared, best-effort ICMP listener thread per scanner
  (`icmp_receiver_loop`, counts type-3 packets). During the fast engine's wave
  loop, any new destination-unreachable observed across a wave forces a cwnd
  multiplicative decrease (`CongestionWindow::force_backoff`) *regardless* of
  the drop ratio — admin-prohibited / port-unreachable / frag-needed is a direct
  rate-limit signal, where a plain silent drop is not. Fail-safe: if the ICMP
  channel can't be opened (e.g. Windows without privilege), the counter stays 0
  and everything behaves exactly as in 0.100.0. One thread per scanner, not per
  host, so there's no thread-per-host leak.

### Changed
- **HTML report (`--oH`) trimmed to the interesting ports.** A `/24` full-port
  scan wrote a row for every closed/filtered port on every host, bloating the
  file to ~4.1 MB for 20 hosts (lab v0.100). `report::to_view` now keeps only
  `open` / `open|filtered` / `unfiltered` rows in the per-host table; the
  summary counts are unchanged. An honest "`+N closed/filtered port(s) scanned,
  not shown`" note is rendered under each host's table so the trim is visible,
  not silent.

### Notes
- Still opt-in: the ICMP back-off only runs on the fast engine (`--fast-engine`),
  which remains opt-in by design. NEEDS KALI validation: ICMP back-off behaviour
  against a rate-limiting host, and the trimmed HTML size/rendering.

## [0.100.0] - 2026-10-23

**Three of the four remaining big-list items (#8/#9, #2, #3).** 657/657 tests.
(#4 ICMP rate-limit deferred — see Notes.)

### Changed / performance
- **#8/#9 — the raw path now scans hosts with bounded concurrency** instead of
  one-at-a-time (`run_raw_tcp` uses `buffer_unordered`, like the connect path).
  The v0.99.0 `hyperfine` run showed a `/24` raw sweep was dominated by per-host
  wall time because hosts ran sequentially. Concurrency is capped **low**
  (≤4) because the per-probe path already spawns up to `--max-parallel` OS
  threads *per host* — a high host-concurrency would explode the thread count.
  The shared `RawTcpScanner` is safe across concurrent hosts (Mutex-serialized
  sends, replies demuxed by `(ip,port)`).

### Added
- **#2 — interactive HTML report (`--oH`).** Filter bar (host/IP/service search
  + "only hosts with open ports"), a risk filter (all / warn+ / high-only), and
  a high/warn finding summary — vanilla inline JS/CSS, no external deps.
- **#3 — `nmap-service-probes` send-directives.** `--nmap-service-probes` now
  parses the `Probe`/`ports`/`sslports`/`rarity` directives and decodes the
  `q|…|` payloads (`nmap_db::parse_probe_defs` + `decode_probe_payload`, both
  unit-tested), and `-sV` **replays** nmap's own probe payloads for a port when
  the built-ins didn't name a product (first cut; additive + gated — no DB
  loaded ⇒ no-op). Previously only `match`/`softmatch` lines were consumed.

### Notes
- **#4 (ICMP type-3 rate-limit signal) deferred.** Doing it right needs a second
  live raw ICMP socket + a reader-thread lifecycle in the core scanner (one per
  concurrent host now), which can't be tested on the Windows dev box and risks
  thread leaks / socket issues on the stable raw path. It will be its own
  Kali-validated change rather than a rushed bundle (drop-ratio already drives
  the cwnd back-off effectively).
- Needs Kali: the host-parallelism speedup on a real `/24` (re-bench vs the
  v0.99 numbers), `-sV` with `--nmap-service-probes` replaying probes against a
  real service, and the interactive HTML in a browser.

## [0.99.2] - 2026-10-22

**The two fixes the v0.99.1 re-test showed NOT fixed (SN-1, OS-1).** FP-1 and
FP-2 were confirmed fixed in that run. 655/655 tests (+1).

### Fixed
- **SN-1 (MEDIUM) — `--sn` MAC still empty.** The v0.99.1 fallback spawned
  `ip neigh` / `arp -a`, which returned nothing under `sudo` on Kali (`$PATH` /
  net-tools). `net_util::neighbor_macs` now reads **`/proc/net/arp` directly**
  (a plain file — no subprocess, always present) and only falls back to the
  commands if that's empty; incomplete (all-zero) entries are dropped. The ARP
  cache is warm after the sweep, so on-LAN hosts now get their MAC.
- **OS-1 (MEDIUM) — `-O` reported a real AP as "VirtualBox/QEMU Slirp NAT".**
  The Slirp heuristic (predictable ISN + NAT-gateway RST signature +
  `W=0xFFFF`) set that as the **headline OS verdict**, but that combination also
  occurs on real embedded-Linux stacks. It is now a **hint only, never the OS
  family** — a real device will no longer be reported as a VM. Load
  `--nmap-os-db` for the authoritative match.

## [0.99.1] - 2026-10-18

**Fixes from the v0.99.0 Kali run (`VALIDATION_0.99.md`).** 654/654 tests (+3);
all 607 scripts still pass the parse gate.

### Fixed
- **FP-2 (MEDIUM) — `default-cred-likely` flagged `[high]` "Tomcat manager" on
  lighttpd:8080.** Port 8080 fired *unless* `-sV` had positively identified a
  non-Tomcat server, so with empty/unknown product it wrongly asserted Tomcat.
  Now 8080 (the only ambiguous port) fires **only** on a positive Tomcat-family
  product marker (tomcat/coyote/jboss/wildfly) — the v0.87.1 "no assertion on a
  shared port without a positive marker" rule. Unambiguous ports (23/3306/…)
  unchanged.
- **FP-1 (LOW) — `Tech: Django, Django` on a Technicolor router.** The Django
  `web_fp` rule keyed on the generic `csrftoken` cookie (used by routers and
  many apps) and was **duplicated**, so it double-reported. Removed the
  duplicate and tightened the marker to Django-specific tokens
  (`csrfmiddlewaretoken` / `/static/admin/` / "django administration").
- **SN-1 (MEDIUM) / SN-2 — `--sn` MAC always `-`.** When hosts were found via
  TCP/ICMP discovery (or a proxy-ARP LAN), the ARP-sweep map didn't carry their
  MACs to the output. `--sn` now also consults the **OS neighbor table**
  (`ip neigh`, `arp -a` fallback) via `net_util::neighbor_macs` as a
  discovery-path-independent MAC source. Parser `parse_neigh_table` is
  unit-tested (Linux `ip neigh`, BSD/Windows `arp -a` paren/dash forms).

### Maturity (from the run)
- **`--cve-for` → Production** — lab-validated vs NVD (`OpenSSH 9.6p1` → 25 CVEs
  incl. CVE-2024-6387). **`--smb-audit` stays Beta** (the test host was
  firewalled → only the reject-path was re-validated, not a live SMB negotiate).
- **`-O` → Beta (demoted, honest).** The emitted fingerprint is byte-identical
  to nmap, but the match **without `--nmap-os-db`** fell back to a heuristic
  that misread an OmniAccess AP as "VirtualBox Slirp NAT" (OS-1). Re-promote
  after matching is validated on heterogeneous real hardware; pass
  `--nmap-os-db` for accuracy meanwhile.

## [0.99.0] - 2026-10-17

**Script engine 307 → 607 — nmap-NSE-count parity (user request #6).** 651/651
tests; all 607 pass the `all_builtin_scripts_parse` gate.

### Added
- **+300 built-in Rhai scripts** (307 → 607, ~nmap's ~600 NSE count), generated
  only in the two **FP-safe patterns** the v0.87.1 lab run hardened:
  - **HTTP detect (183 new):** soft-404-guarded — fetch a random nonce path
    first and suppress the hit if the server is a catch-all returning the same
    marker, so a 200-to-everything box doesn't false-positive. Covers dev/CI
    (Nexus/Artifactory/SonarQube/Confluence/Jira/TeamCity/Harbor/Rancher/Argo
    CD/Gitea…), monitoring (Grafana/Nagios/LibreNMS/Netdata/Zabbix…), data/ML
    (Superset/Metabase/NiFi/Airflow/Jupyter/MLflow/Ray…), self-hosted apps,
    network/security gear (pfSense/MikroTik/UniFi/Citrix/F5/Palo Alto…),
    cameras, and more.
  - **Banner/version (117 new):** match the `-sV` banner/product/version (never
    assert on a bare open port) — SSH/FTP/SMTP/IMAP/POP3/DNS/LDAP/ICS/DB
    (MariaDB/Postgres/Mongo/Redis/Cassandra/Oracle/MSSQL/…) and more.
- All carry `@category`/`@severity`/`@tags` metadata, so they're filterable via
  `--script-category` / `--script-tag` / `--script-catalog` like the rest.

### Notes
- Generated from two templates derived from working, lab-hardened examples;
  every script is parse-verified. A few `/`-path detectors with short markers
  were tightened (`ray`→`ray dashboard`, `axis`→`axis-cgi`, `plane`→`makeplane`,
  `outline`→`outline wiki`). **Kali should re-run the script sweep** (like the
  v0.87→v0.87.1 pass) to catch any residual substring false-positives on the
  generic-marker detectors; fixes land in a follow-up patch.

## [0.98.0] - 2026-10-17

**New capability — `--port-script`: run any external script per open port.**
User request #5. 651/651 tests (+2).

### Added
- **`--port-script <CMD>`** (`port_script` module) — runs a user-supplied
  script/command of *any* language once per OPEN port. The program is executed
  directly (no shell → no injection surface) as `CMD <ip> <port> tcp` with
  `RUSTYMAP_IP`/`RUSTYMAP_PORT`/`RUSTYMAP_PROTO`/`RUSTYMAP_HOST` in the
  environment; non-empty stdout (collapsed, bounded to 300 chars) becomes a
  `port-script` finding that flows into the summary, SARIF, reports and the exit
  code. The language-agnostic counterpart to the built-in Rhai scripts — drop in
  a `.sh`/`.py`/binary (shebang or real executable).
- Safety rails: opt-in (the flag), no shell, stderr suppressed, stdout capped at
  64 KiB and bounded in the finding, and a per-invocation `--timeout` that kills
  a hung script.

## [0.97.0] - 2026-10-17

**Toward v1.0 — richer `--sn`, and 4 features promoted to Production.** 649/649.

### Changed
- **`--sn` host discovery is now an inventory, not just "Host is up".** Each up
  host prints a row with **PTR hostname** (via the shared DNS cache), **latency**
  and **MAC + vendor hint** (from the ARP sweep, on-LAN hosts), plus the address
  family. The enriched hostname/MAC also ride into `--oN`/`--oG`/`--oJ`/`--oJL`
  so a `-sn` sweep produces a useful machine-readable inventory.
- **Maturity matrix — Beta → Production** for `-O`, `--sV`, `--tls-grade`,
  `--ssh-audit`, on the strength of recorded lab agreement with the reference
  tools (nmap `-O`/`-sV`, sslscan, ssh-audit) across prior runs. `--smb-audit`
  stays Beta (only the firewall-reject path was validated, not a live-SMB
  negotiate); the brute adapters and the Alpha set still need their lab runs
  (see `KALI_MATURITY_CHECKLIST.md`).

## [0.96.0] - 2026-10-17

**Toward v1.0 — closing deferred items. JSON-lines output (`--oJL`).** First of
the Fase 36 reporting leftovers. 649/649 tests (+1).

### Added
- **`--oJL FILE`** — JSON-lines (ndjson): one compact JSON object per host,
  newline-separated, stream-friendly for `jq` and log pipelines. Shares the
  per-host JSON shape with `--oJ` (refactored into `json_out::host_to_json`);
  `json_out::to_jsonl_string` is unit-tested (one valid JSON object per line).

### Notes
- Part of the post-roadmap "toward v1.0" work (the 9 feature phases 29→37 are
  done; the v1.0 cut itself is not greenlit). Remaining Fase 36 reporting item:
  interactive HTML (filters/charts). Other deferred/partial items tracked:
  ICMP rate-limit signal (Fase 31), `nmap-service-probes` send-directives
  (Fase 32); JA3 active mimicry (Fase 35) stays out (rustls controls our
  ClientHello) and mobile positive-detection (Fase 34) is code-complete pending
  a test device.

## [0.95.2] - 2026-10-17

**Congestion-window no longer collapses on a filtered-but-responsive host.**
Follow-up to the v0.95.1 Kali re-test. 648/648 tests (+1).

### Fixed
- The v0.95.1 re-test confirmed the hang fixes (`.13` silent host 11h → 3.1s;
  `--host-timeout` ceiling exact), but a *mostly-filtered* host that answered a
  few ports then had thousands of filtered ports (`.3`: 1 open, rest filtered)
  still took ~50 min on a full-port scan with no `--host-timeout`. Cause:
  `CongestionWindow` treated every all-filtered wave as congestion (drop ratio
  ≈ 1.0 with `replies_seen > 0`) and multiplicatively decreased, pinning the
  window at the floor → thousands of tiny waves. Now a wave with **zero
  replies** is treated as filtered/silent → the window **grows** (it is not
  congestion); back-off is reserved for a *mixed* wave that was answering and
  then lost a large fraction (the actual rate-limiting fingerprint). A
  filtered full-port host now runs at a large window → seconds/low-minutes
  instead of ~50 min, even without `--host-timeout`.

### Notes
- Rate-limit recovery is preserved: a wave still carrying replies but losing
  >20% still halves the window to recover dropped opens on the next wave.
- Needs a Kali re-check of the `.3`-type case (full-port, mostly filtered, no
  `--host-timeout`) — expected to drop from ~50 min to ≲1 min. This clears the
  last foot-gun before the fast engine can become the default.

## [0.95.1] - 2026-10-17

**Fixes from the v0.95.0 Kali validation (`VALIDATION_0.95.md`).** The feature
run passed 32→37; 31 passed on responsive hosts but a full-port scan of a
fully-filtered host could run for hours. 647/647 tests.

### Fixed
- **B1/B3 — no per-host time ceiling on the raw path (full-port hang).**
  `--host-timeout` was only honoured by the connect path; the raw SYN/stealth
  scan (where the hang was) ran in a blocking thread no `tokio::timeout` could
  stop. It is now a **cooperative deadline** passed into `run_raw_tcp_fast` /
  `run_raw_tcp_scan` and checked at each wave / per-port boundary; on expiry the
  host finalizes with its resolved ports (the rest as filtered). `--max-rate` /
  `--min-rate` cap rate, not total time — `--host-timeout` is the time ceiling.
- **B1 (automatic) — silence-shrink in the fast engine.** The per-wave collect
  window used the full `--timeout` on every wave of a non-replying host. Now the
  first wave gets the full timeout (a fair chance to reveal RTT) and, if the
  host has answered *nothing*, later waves drop to the timeout floor — a
  filtered port stays filtered whether we wait 150 ms or 1.5 s, so a silent
  full-port host finishes in seconds, not hours. The moment any reply arrives it
  reverts to the RTT-adaptive window.
- **B2 — `--legacy-engine` re-added.** Removed in v0.88.4; restored as the
  explicit opt-out (forces the per-probe engine, wins over `--fast-engine`), so
  scripts don't break and it is ready as the opt-out when the fast engine is
  promoted.

### Notes
- **B4** (`port_expand 1-65535` bench +26.7%): not a code change — the bench's
  `parse_ports` is a self-contained inline copy and `benches/` was untouched
  since v0.89.0, so the delta is Criterion noise from the concurrent long scan
  session. Documented in `PERFORMANCE.md`.
- **B5** (`--sL` double-dash vs nmap `-sL`): intended — RustyMap scan-type flags
  are double-dash; `-sL` would collide with clap short-flag parsing.
- **fast-engine default promotion** still waits: re-run the v0.95.0 full-port
  cases with `--host-timeout` set and confirm the hang is gone, then promote.

## [0.95.0] - 2026-10-16

**Fase 37 — speed consolidation + regression gate.** 647/647 tests (+2). Last
of the 9 feature phases (29→37); the v1.0 portfolio-polish cut (Fase 26) is the
only remaining step and needs explicit sign-off.

### Added
- **Process-global DNS cache** (`dns_cache`): reverse (PTR) lookups now go
  through one shared `hickory` resolver with a process-wide memo, instead of a
  fresh resolver per call-site. A repeated IP across phases (`-R`, `-sL`,
  cloud-fingerprint, reporting) becomes a cache hit — a measurable win on `/24`+
  sweeps with reverse DNS. `-R` and `-sL` reverse lookups rewired through it.

### Changed / docs
- `PERFORMANCE.md` gains a formal **regression gate**: a release is blocked if
  the raw engine is >10% slower than nmap on any of the four reference
  scenarios (SYN `/24`, full-TCP host, `-sV` ~50 hosts, `-O` ~10 hosts),
  measured same-session with nmap as the control. Harness: `benches/lab_compare.rs`
  + the hyperfine e2e table.

### Still to do on Kali
- Flamegraph profiling of the raw send/collect loop and the `nmap-os-db` scorer
  (`cargo flamegraph` under load) to pick the next lock-free/allocation wins —
  needs a Linux target + `perf`, so it is a Kali step, not a Windows-dev change.

## [0.94.0] - 2026-10-16

**Fase 36 — reports & output: SARIF export + service categorisation.** 645/645
tests (+4).

### Added
- **`--sarif FILE`** — write the scan as **SARIF 2.1.0** JSON (`sarif` module):
  each finding (CVE hit, weak/expired TLS, exposed service, script finding)
  becomes a `result` with a mapped level (`error`/`warning`/`note`) and a
  declared rule; each open port becomes an informational `note` tagged with its
  service category. Drops straight into GitHub code-scanning / Azure DevOps and
  other SARIF viewers.
- **`portdesc::category(port)`** — coarse service buckets (web / database /
  remote-access / file-share / mail / infra-directory / ics-ot / mobile-device
  / other) used to group/tag results.

### Notes
- Interactive-HTML enhancements (filter/charts/navigable topology), a visual
  scan diff and JSON-lines streaming remain for the v1.0 portfolio polish
  (Fase 26); the existing `--oH`/`--oMd` reports and CEF/LEEF/ECS/Syslog SIEM
  exporters are unchanged.

## [0.93.0] - 2026-10-16

**Fase 35 — evasion & camouflage: JA3/JA4 + random-order fragmentation.**
641/641 tests (+7).

### Added
- **`ja3` module + `--ja3 BROWSER`**: computes the JA3 (MD5) and JA4 TLS
  *client* fingerprints and ships real-browser profiles (Chrome/Firefox/Safari).
  `--ja3 chrome|firefox|safari|all` prints the canonical JA3 string + JA3 hash +
  JA4 for comparison against a captured handshake or to craft mimicry. GREASE
  code points are excluded per spec.
- **`--frag-random-order`**: emit IP fragments in random order (implies
  `--fragment`) to defeat naive reassembly-order IDS heuristics; also enabled by
  the `ghost` preset. `EvasionConfig.frag_random_order` + `fragment_ip_ordered`.

### Notes
- Active on-the-wire JA3 *mimicry* (making our own probe handshakes present a
  browser fingerprint) is **out of scope** here: rustls/reqwest control our
  ClientHello, so this release delivers the computation + reference DB, not CH
  injection. Documented as the remaining mimicry partial.
- Existing evasion (decoys, overlap fragmentation, TTL jitter, source-port,
  `--stack-profile`, bad-checksum, IP options, rotation, browser UA) is
  unchanged; this adds JA3/JA4 and fragment-order randomisation on top.

## [0.92.0] - 2026-10-16

**Fase 34 — mobile: network device detection + deeper APK static.** 634/634
tests (+6).

### Added
- **`--mobile-discover HOST`** — detect a mobile *device* on the network
  (`mobile_device`): Android ADB-over-WiFi (tcp/5555, an unauthenticated shell
  surface), iOS lockdownd (tcp/62078), and Apple mDNS service types
  (`_airplay`/`_raop`/`_companion-link`/`_apple-mobdev`). The classifier is a
  pure, unit-tested function (ADB wins over AirPlay mDNS as the stronger
  actionable signal); a reachable device sets exit 1. One host (not a CIDR);
  for Apple-mDNS-only devices it points at `--iot-discover`.
- **APK tracker/SDK detection** (`--apk-scan`): flags embedded ad/analytics/
  attribution SDKs by classpath marker — Google AdMob/Analytics, Firebase,
  Facebook, Flurry, AppsFlyer, Branch, Adjust, Mixpanel, Amplitude, OneSignal,
  Crashlytics. New `ApkReport.trackers`, shown as a `trackers / SDKs:` line.

### Notes
- `apk_scan` already surfaced dangerous permissions, exported components,
  `usesCleartextTraffic`/`debuggable`/`allowBackup` flags, network-security-
  config / cert-pinning references and embedded secrets — those were not
  duplicated.
- Device detection is TCP-based for ADB/lockdownd; Apple-mDNS classification is
  supported by the classifier and fed by `--iot-discover` data.

## [0.91.0] - 2026-10-16

**Fase 33 — modern `--web-scan`.** Tech fingerprinting, CSP/COOP/COEP analysis,
endpoint discovery and secret detection on top of the existing attack-surface
checks. 628/628 tests (+6).

### Added
- **Tech fingerprint** surfaced in the web-scan report: `web_fp` now recognises
  React, Vue, Angular, Svelte, Laravel, Django, Rails, ASP.NET (with version),
  Spring, jQuery (version), Bootstrap, Cloudflare, Vercel, Netlify — on top of
  the existing CMS/server set. Shown as a `Tech:` line.
- **`web_modern` module** (pure, unit-tested):
  - `analyze_csp` — flags missing CSP, `unsafe-inline`/`unsafe-eval`, wildcard
    sources, `data:` script sources, missing `frame-ancestors`, and missing
    COOP/COEP. Reported as `CSP:` lines.
  - `extract_endpoints` — pulls API/route paths from the landing page's HTML/JS
    (`href`/`src`, `fetch`/`axios`/`XHR` calls, quoted paths), skipping static
    assets. Shown as an `Endpoints:` line.
  - `secrets_in_body` — runs the shared secret-pattern matcher over the page
    body (leaked keys/tokens) → `secrets:` line.
  - `ssti_reflected` / `open_redirect_vulnerable` — reflection-check helpers for
    the SSTI and open-redirect probes.
- `WebScanResult` gained `tech` / `csp_issues` / `endpoints` / `secrets`
  (serde-default; JSON/report carry them).

### Notes
- GraphQL-introspection, OpenAPI/Swagger, `security.txt` and OIDC-discovery
  paths were already in the sensitive-path prober.
- Headless screenshot stays out by default (consistent with the project's
  no-headless-by-default choice); the SSTI / open-redirect *active* probes are
  the detection helpers wired for a later active-probe pass.

## [0.90.0] - 2026-10-16

**Fase 32 — service-probe parity: `-sV` behind TLS.** Closes the long-standing
gap where a TLS-wrapped service (lighttpd on 443, services on 8443, …) showed
only as `ssl/https`. 622/622 tests (+5).

### Added
- **`-sV` now identifies the service *behind* TLS.** At `--version-intensity ≥ 7`
  (or `--version-all`/`-A`), for TLS ports the scanner completes the handshake,
  sends an application-layer payload over the decrypted stream (an HTTP `GET` on
  web ports; read-only on ports that greet on connect such as 465/993/995), and
  runs the reply through the same matchers — so it reports e.g.
  `lighttpd 1.4.59` instead of a bare `ssl/https`. `tls_probe::probe_app`
  returns the decrypted banner alongside the cert; `service_probe` extracts the
  HTTP `Server` header (`split_product_version`) or falls back to the generic
  signature / loaded-`nmap-service-probes` matchers.

### Notes
- `--nmap-service-probes FILE` (already present) consumes `match`/`softmatch`
  rules from a user-supplied GPLv2 file; the DB's own `Probe`/`ports`/`rarity`
  **send** directives are still not replayed (we match against the banners our
  built-in probes collect) — documented as the remaining service-probe partial.
- The TLS app-probe only runs at intensity ≥ 7 (a handshake per port is a full
  RTT), so default `-sV` speed is unchanged.

## [0.89.0] - 2026-10-16

**Fase 31 — congestion control for the raw fast engine.** A cwnd-style
in-flight window with AIMD + a precise rate pacer, so `--fast-engine` stops
flooding on big scans and backs off on rate-limiting hosts. 617/617 tests
(+6). No behaviour change to the default per-probe path or the connect path
(which already has `--adaptive`).

### Added
- **`CongestionWindow`** (`rate.rs`): a TCP-style window bounding how many
  probes the fast engine keeps in flight. Slow-start ramp, then AIMD — a wave
  that drops a large fraction of probes **on a host that is otherwise
  answering** halves the window (rate-limit/congestion back-off, so lost
  "open" results are recovered on the next, gentler wave); a clean wave grows
  it. A silent/filtered host (no replies at all) is **not** treated as
  congestion, so a filtered sweep still finishes fast. Clamped to
  `[min, max]`.
- **`RatePacer`** (`rate.rs`): a single-threaded token-bucket making
  `--max-rate` a precise packets/sec ceiling on the fast engine (not just the
  old `scan-delay` approximation).
- **`--min-rate PPS`**: raises the congestion-window floor so back-off can't
  throttle the fast engine below roughly this rate.
- The fast engine now sends each retransmit round in **cwnd-sized waves**
  instead of one unbounded burst. `--max-parallel` caps the window.

### Why
- Fixes the v0.88.3 full-port instability at the root: the old fast engine
  burst *every* port at once (up to 65535), outrunning the single receiver and
  tripping host RST rate-limiting → dropped replies, lost opens, σ≈19s
  variance. A bounded, self-tuning window keeps the wire busy without
  overrunning it.
- Delivers the lab-tracked "router loses open under flood" item: on a
  rate-limiting host the window shrinks and the dropped opens come back.

### Still partial / deferred
- **ICMP type-3 rate-limit signal** (code 13 admin-prohibited / code 4 frag /
  code 3 port-unreach) is **not yet wired** — the back-off is driven by reply
  drops only. Capturing ICMP alongside the TCP raw socket needs a separate
  receiver and is untestable on the Windows dev box; deferred as a tuning
  follow-up.
- The congestion window applies to `--fast-engine` only; the default per-probe
  path keeps its thread-bounded parallelism. Re-promoting the (now
  congestion-controlled) fast engine to default is a separate step, after a
  Kali re-bench confirms the full-port stability.

### Verification
- 617/617 tests incl. new `rate.rs` unit tests (slow-start, AIMD back-off,
  filtered-host-stays-fast, min floor, pacer maths). The raw path itself needs
  **Kali** (admin/root) to exercise — the window logic is pure and unit-tested;
  the wiring is compile-verified.

## [0.88.4] - 2026-10-15

**Revert the default-flip — the fast raw engine is OPT-IN again.** The Kali run
(`VALIDATION_0.88.3.md`) led to keeping the stable per-probe path as the
default until Fase 31. 611/611 tests.

### Changed
- **Default raw engine is the per-probe path again** (reverts v0.88.3). Raw TCP
  scans (`--sS`/`--sA`/`--sW`/`--sF`/`--sN`/`--sX`/`--sM`) use the original
  per-probe engine unless `--fast-engine` is given.
- **`--fast-engine` is a real opt-in flag again** (no longer a deprecated
  no-op).

### Removed
- **`--legacy-engine`** (introduced in v0.88.3) — redundant now that per-probe
  is the default. CLI surface is back to the v0.88.2 posture.

### Why
- **No code regression.** `git diff v0.88.2 v0.88.3` shows the engine code
  (`raw_scan.rs`, both the fast path and the legacy `run_raw_tcp_scan`) is
  byte-identical across those tags — only the dispatch boolean and flag/docs
  changed. The alarming v0.88.3 benchmark deltas were **environmental**: the
  nmap control (an unchanged binary) itself doubled on the /24 sweep (42→85s,
  up to 207s) in that run, and legacy (unchanged code) swung too, so the
  cross-run comparison is invalid.
- **One real, pre-existing signal:** within the v0.88.3 run the fast engine was
  unstable on full-65535 (σ=19s vs legacy σ=0.3s). The `sendmmsg` burst can
  outpace the receiver / trigger host RST rate-limiting on huge port sets →
  dropped replies → retransmit variance. This is a **congestion-control** gap
  (same code already in v0.88.2), so the fast engine stays opt-in until **Fase
  31 (v0.89.0)** adds an in-flight window / pacing. It still wins on sweeps and
  SYN ranges, hence remains available via `--fast-engine`.

## [0.88.3] - 2026-10-15

**Fase 30 capstone — the fast raw engine is now the DEFAULT.** After the Kali
validation (`VALIDATION_0.88.2.md`): F1 correctness == default path, F2 the
fast engine beats both the default engine and nmap on every scenario (SYN `-F`
/24 sweep flipped from 3.0× slower in v0.88.0 to 1.13× faster; full-65535
1.76×; SYN 1-1000 2.29×; ACK 1.43×). 611/611 tests.

### Changed
- **Raw TCP scans (`--sS`/`--sA`/`--sW`/`--sF`/`--sN`/`--sX`/`--sM`) now use the
  fast engine by default on all platforms** (burst-send + adaptive-collect; on
  Linux the `sendmmsg(2)` batch). No flag needed.

### Added
- **`--legacy-engine`**: opt out of the fast engine and use the original
  per-probe path (synchronous send→block→next, one thread per port chunk) — a
  troubleshooting fallback. If both `--legacy-engine` and `--fast-engine` are
  given, `--legacy-engine` wins.

### Deprecated
- **`--fast-engine`** is now a **no-op** (the fast engine is the default). The
  flag is kept for backward compatibility and prints a one-line note pointing
  at `--legacy-engine`.

### Notes
- Non-Linux (Windows/macOS) uses the fast engine's burst+adaptive-collect path
  without the `sendmmsg` batch (same logic, validated on Linux; raw scans there
  need admin/root anyway). `--legacy-engine` restores the old path everywhere.
- Residuals (non-blocking, tracked for Fase 31): on lossy/rate-limited hosts
  both engines find fewer ports than nmap (retransmit/pacing); FIN/NULL/Xmas
  show ±1-2 port timing variance inherent to those scan types.

## [0.88.2] - 2026-10-15

**Fase 30 — Linux `sendmmsg(2)` batched burst for `--fast-engine`.** The real
throughput lever: collapse N per-probe `send_to` syscalls into ~N/1024
`sendmmsg` calls. No new flags (same `--fast-engine`). 611/611 tests.

### Added
- **`sendmmsg` burst path** (`raw_scan::linux_batch`, `#[cfg(target_os =
  "linux")]`). When `--fast-engine` is on, evasion is passive, and the OS is
  Linux, the fast engine's per-round send loop is replaced by a single
  `sendmmsg(2)` per up to 1024 probes on a dedicated send-only `SOCK_RAW` /
  `IPPROTO_TCP` socket. `IP_HDRINCL` is left **off**, so the kernel builds the
  IP header exactly as pnet's Layer4 sender does, and the TCP segments come
  from the **same** `evasion::build_tcp_segment` call as the per-probe path —
  so the packets on the wire are identical; only the syscall count drops.
  Replies are demuxed by the existing pnet receiver thread via the unchanged
  `(dst_ip, port)` pending map; the batch socket is never read from.
- `RawTcpScanner::batch_eligible` (passive-evasion + Linux gate) and
  `send_probe_batch` (bulk pending-insert + segment build, mirroring
  `send_probe`). `--trace-raw` prints `sendmmsg burst … (N queued)` when the
  batch path engages.

### Notes
- **Gated to passive evasion.** Decoys, fragmentation, TTL tricks, source
  spoof, IP options, rotation (all `needs_layer3`) and per-probe timing jitter
  keep the per-probe path — batching would change their on-wire timing/headers.
  Custom source port, padding and bad-checksum ride inside the TCP segment, so
  they stay batch-safe.
- **Degrades safely.** A partial/failed `sendmmsg` (send-buffer pressure) just
  leaves unsent ports to the normal retransmit round (`--max-retries`).
- **Cross-verified without Kali where possible.** Windows build + 611 tests
  green (the module is `cfg`-excluded there); the Linux FFI (every `libc`
  symbol, `mmsghdr`/`sockaddr_in`/`iovec` field, and the `sendmmsg` signature)
  was type-checked in isolation for `x86_64-unknown-linux-gnu` (`cargo check`,
  no link). The full raw path still needs **Kali** to compile end-to-end
  (`cargo build --release`) and to confirm (a) `--fast-engine` correctness ==
  default path and (b) throughput — now expecting fast ≥ default on the SYN
  `-F` /24 sweep and full-65535, which v0.88.1 left ~1.1–1.2× behind.

## [0.88.1] - 2026-10-15

**Fase 30 follow-up — adaptive collect window for `--fast-engine`.** Fixes a
worst-case latency flaw in the v0.88.0 fast engine on firewalled/lossy hosts.
No new flags. 611/611 tests.

### Fixed
- **`--fast-engine` no longer burns the full `--timeout` on filtered ports.**
  The poll-collect loop only ends a round early once *every* pending port has
  replied (`pend.is_empty()`). A dropped or filtered port never replies, so on
  a firewalled host the pending set stays non-empty and — with the old fixed
  deadline — each retransmit round waited the entire `--timeout`. The collect
  window is now **adaptive** (`rate::adaptive_timeout`): it shrinks toward
  ~10×RTT once a few replies have been observed, clamped to
  `[timeout_floor, --timeout]`, exactly like the default per-probe path. The
  engine feeds its RTT EWMA (`RawTcpScanner::record_rtt`) from the first reply
  of each burst, and the EWMA is shared across hosts in a sweep. Open/closed
  ports (which reply) already exited early and are unaffected; filtered sweeps
  stop pinning at the worst case.

### Notes
- Still **opt-in and Windows-compile-verified only** — the raw path needs
  admin+Npcap/root to exercise. Kali must confirm (a) correctness unchanged
  (same open/closed/filtered as the default path, per `KALI_TEST_v0.88.md`
  F1) and (b) that filtered `/24` sweeps with `--fast-engine` now track the
  default path instead of lagging it (F2).
- The Linux `sendmmsg`/`AF_PACKET`-ring batched burst (the real throughput
  multiplier) is still the next step, to be built and benchmarked on Kali.

## [0.88.0] - 2026-10-13

**Fase 30 — native packet engine (first cut).** An nsock/ultra_scan-style raw
engine that decouples send from receive, behind `--fast-engine` (opt-in;
default path unchanged → zero regression). 611/611 tests.

### Added
- **`--fast-engine`**: for `--sS` and the stealth/ACK/Window/Maimon raw scans,
  instead of one OS thread per port chunk each doing a synchronous
  send→block→next, a single sender **bursts every probe**, the existing
  receiver thread demuxes replies asynchronously, and we **poll-collect**
  within the timeout window, then **retransmit** the unanswered ports in waves
  (bounded by `--max-retries`). Same packets on the wire, same state logic
  (`response_to_state`/`no_reply_state` shared with `probe()`), far fewer
  threads (~2 vs up to `--max-parallel`). `RawTcpScanner::send_probe` /
  `clear_pending` added; `run_raw_tcp_fast` in `raw_scan.rs`.

### Notes
- This is the **cross-platform restructure** — the foundation. The Linux
  `sendmmsg`/`AF_PACKET`-ring batched burst (collapsing N send syscalls into
  ~N/50 — the real throughput multiplier) is a **later step**, to be built
  and benchmarked on Kali (no Linux target available on the Windows dev box to
  compile-check syscall code here).
- **Opt-in until lab-proven**: the default raw path (validated byte-identical
  for `-O`, SYN parity) is untouched. Benchmark `--fast-engine` vs default vs
  nmap on Kali (`--sS -F /24`, `-p 1-65535`); promote to default only if it
  wins. Needs Kali: correctness (same open/closed/filtered as the default
  path) + throughput.

## [0.87.1] - 2026-10-12

Fixes the 5 bugs from the v0.87.0 Kali script-engine run (report:
`VALIDATION_0.87.md`, 78% → bugs triaged). 611/611 tests + 307-script parse
gate.

### Fixed
- **BUG-2 (HIGH) — HTTP marker scripts false-positived on catch-all 200
  pages.** The ~76 generated `http-*` detect scripts now do an inline soft-404
  baseline (fetch a random path first) and skip a hit when that random path
  also returns 200 with the same (or empty) marker — the `--web-scan` soft-404
  logic, now in the scripts. Empty markers were also replaced with distinctive
  ones (e.g. `.bash_history`→"cd ", `.svn/wc.db`→"sqlite").
- **BUG-3 (MED) — port-only scripts asserted a service on shared ports.**
  `clickhouse-native` (:9000), `vmware-vsphere-8443` (:8443), `grafana-3000`,
  `kibana-5601` now require a matching `-sV` product/banner marker before
  firing (silent otherwise). `exposed-management` dropped from HIGH-asserting
  to a low-severity "port NNNN open — commonly X" hint (folds in the real
  product when `-sV` knows it). Fixes "SonarQube on an IP camera :9000".
- **BUG-5 (LOW) — banner scripts missed when `-sV` stored the string in
  product/version, not banner.** The ~38 banner scripts now match over
  `banner + product + version` combined, so e.g. `ssh-dropbear-detect` fires on
  Dropbear 2017.75.
- **BUG-1 (LOW) — catalog FILE export ignored the filter.** `--script-catalog
  <file>` now honours `--script-category`/`--script-tag`/`--script-severity`/
  `--script-cve` (e.g. `--script-category ics` → 8 of 307 exported).
- **BUG-4 (LOW) — `rtsp-options` never fired.** The OPTIONS request was built
  in a backtick template that didn't interpret `\r\n`, so the server never
  answered; rebuilt with real CRLF, broader `RTSP/` match, and a 401-aware
  message.

### Notes
- Runtime script subsetting by category/tag (filtering which scripts *run*
  during a scan, vs the catalog view) is still not wired — a candidate
  enhancement, not a bug.
- BUG-2/BUG-4 fixes want a Kali re-run (catch-all host, live RTSP camera) to
  confirm the FP flood is gone and rtsp-options now fires.

## [0.87.0] - 2026-10-12

**Fase 29 — script engine ≥300.** The built-in Rhai script set goes from
**117 → 307**, re-adapting the logic of the most-used NSE checks (logic
ported, not Lua copied). 611/611 tests + the `all_builtin_scripts_parse`
gate covers all 307.

### Added — +190 scripts across families
- **HTTP tech/panel detection (~36):** Tomcat/JBoss/WebLogic manager+console,
  Drupal/Joomla/Magento/GitLab/Harbor/Nexus/Artifactory/Rancher, Webmin/
  cPanel/Plesk, OWA/Exchange/SharePoint/ColdFusion, Citrix/Fortinet/Pulse VPN
  portals, vCenter, Zabbix/Nagios/Cacti, Solr/Airflow/Superset/Keycloak/WSO2,
  WordPress/Django/Flask-debug.
- **Banner/version (~38):** vsftpd/ProFTPD/Pure-FTPd/FileZilla, Dropbear/
  Cisco/MikroTik/Huawei/libssh SSH, Telnet (Cisco/BusyBox), Postfix/Exim/
  Sendmail/Exchange SMTP, Dovecot/Courier, MariaDB/MySQL/Postgres/Mongo/Redis
  banners, Asterisk/FreeSWITCH SIP, Mosquitto/RabbitMQ, X11/finger.
- **Port exposure (~75):** ICS (Modbus/S7/DNP3/BACnet/EtherNet-IP/PROFINET/
  IEC-104/Niagara-Fox), legacy-cleartext (rexec/rlogin/rsh/tftp/chargen/
  daytime/echo), DBs (Oracle-TNS/Db2/Firebird/Cassandra/CockroachDB/
  ClickHouse/HBase), remote-mgmt (WinRM/Cockpit/Proxmox/pcAnywhere/Winbox/
  BMC), VPN (PPTP/L2TP/IKE/OpenVPN), printers (JetDirect/IPP/LPD),
  directory (LDAPS/Kerberos/GC), monitoring/stream (Splunk/Logstash/Graylog/
  ActiveMQ/Pulsar/NSQ), iSCSI/AFP/git-daemon/SVN/X11.
- **HTTP files/endpoints/vuln-hints (~40):** .idea/.vscode-sftp/.aws/.netrc/
  .git-config/.svn/.hg, Dockerfile/.npmrc/composer/package.json, web.config/
  WEB-INF/appsettings/application.yml, Jolokia/Druid/Hystrix/Spring-H2,
  Actuator mappings/loggers/beans, Jenkins script console, Struts2 dev-mode,
  OpenAPI/Swagger.
- Every script carries `@category`/`@severity`/`@tags` metadata, so the
  existing `--script-category` / `--script-tag` / `--script-catalog` selection
  works over the full set (307 scripts across ~25 categories: http 98, vuln
  32, db/database 28, misc 30, ics 8, ssh 7, …).

### Notes
- Quality gate: all 307 compile in `all_builtin_scripts_parse`; detection
  scripts are heuristic (path/banner/marker), tuned conservative.
- Minor taxonomy overlap to tidy later: `db` vs `database`, `http` vs `web`.

## [0.86.1] - 2026-10-11

Fixes the three bugs from the v0.86.0 Kali lab run (report:
`VALIDATION_0.86.md`, 2 reproducible runs, 90% pass). 611/611 tests.

### Fixed
- **Bug #1 — `--sS -p <range>` looked like it probed only 1–2 ports.** It was
  a **display** bug, not a scan bug: the rich footer counted
  `host.ports.len()`, and the raw SYN/stealth path drops closed+filtered from
  `host.ports`, so the sum collapsed to the OPEN count. The footer now uses the
  real `scan_stats::ports_done()` counter (connect + raw). Verified locally:
  `--sT -p 1-1000` probes all 1000 and finds every open port. (The router's
  1-vs-5-open discrepancy vs nmap was router-side — firmware/rate-limiting —
  not a RustyMap scan bug.)
- **Bug #2 — web probes rejected a bare host** ("relative URL without a
  base"). `--cms-detect`, `--http-methods`, `--owasp-scan`, `--web-crawl` now
  normalise a scheme-less target to `http://…` (new `normalize_url`).
  `--iot-discover` with a CIDR (it's a single-host unicast probe) now gives a
  clear config error (exit 3) instead of "failed to lookup address
  information".
- **Bug #3 — `--update-cve-db` timed out** on a slow link. The per-request
  NVD timeout went 120s → 300s, and the parse error now suggests retrying or
  setting `NVD_API_KEY` (higher rate limit).

### Notes
- No new flags; all three are fixes. The v0.86.0 lab run otherwise passed
  44/49 executed (90%), confirming ssl-enum exotic suites (:8443 42%→90%),
  device-fp gateway, enriched reports, real scan-stats, mDNS, SIEM/compliance.

## [0.86.0] - 2026-10-10

Real progress %/ETA, enriched HTML/MD reports, IPv6-raw UX, and a hydra
parity harness — tackling the deferred `%/ETA` item and the ⬜ blocks of
`COMMAND_COVERAGE.md`. 611/611 tests.

### Added — real progress %/ETA
- The `ScanStats` counter is now **wired into the scan hot-path**: the connect
  (`scanner.rs`) and raw (`raw_scan.rs`) loops call `record_result` as each
  port resolves, via a process-global `scan_stats::global()`.
- **`--progress` is now a determinate bar with a true %/ETA** (ports
  resolved / total), not a spinner — driven by that counter. Hidden when
  stderr isn't a TTY (like colour), so pipes/CI stay clean.
- **`--scan-stats` now shows real numbers** (sent/replied/open/filtered) —
  the counters were never bumped before (the hot-path was a documented TODO).

### Added — richer HTML/MD reports (`--oH` / `--oMd`)
- Port tables gained **Version** (from `-sV`) and a risk-annotated **Note**
  column (‼/⚠ + plain-language description, from `portdesc`), and each host
  now shows its **OS guess**. Previously the reports were a bare
  port/state/service list — far thinner than the console. XML stays
  nmap-compatible.

### Improved — IPv6 raw UX
- When a raw scan receives zero reply packets, the "fix your firewall" hint is
  now **address-family aware**: it suggests `ip6tables` (not `iptables`) for
  IPv6 targets, on its own copy-pasteable line, with the `--sT` fallback —
  IPv6 conntrack drops the unsolicited SYN-ACK especially often (lab N2).

### Added — bruteforce hydra parity harness
- **`HYDRA_PARITY.md`**: turnkey RustyMap↔hydra command pairs for all 13
  brute adapters (+ a no-target smoke check), so the Kali second-opinion run
  is ready to execute. The actual cross-check stays a lab task.

### Notes
- `--progress`/`--scan-stats` are behaviour upgrades, no new flags.
- Still needs Kali: observe the live %/ETA bar on a `/24`; `--oH`/`--oMd`
  render on a real multi-service host; the IPv6-raw `ip6tables` hint on a
  dual-stack target; the hydra parity runs.

## [0.85.0] - 2026-10-10

Docs + web-scan depth + a filtered-port accuracy fix + HTTP anti-detection.
611/611 tests.

### Fixed — filtered-port accuracy
- **Raw SYN/stealth scans now retransmit before concluding Filtered.** The
  connect scan already retried filtered ports (`--max-retries`, default 2),
  but the raw path (`raw_scan.rs`) probed once and reported Filtered on a
  single dropped packet. It now retries up to `--max-retries` on a
  no-response (Filtered / OpenFiltered), the way nmap does — cutting
  false-filtered from transient loss / ICMP rate-limiting. Definitive replies
  (SYN-ACK/RST → Open/Closed/Unfiltered) are terminal and never retried.

### Added — web-scan
- **+22 sensitive paths**: `.git/` dir listing, `.git-credentials`,
  `.htpasswd`/`.htaccess`, `web.config`, `WEB-INF/web.xml`, `appsettings*.json`,
  `dump.sql`/`database.sql`, `.npmrc`, `.dockercfg`, `sftp-config.json`,
  `.vscode/sftp.json`, `secrets.yaml`, `credentials.json`, phpMyAdmin/Adminer,
  WordPress REST user-enum, OIDC discovery, Docker registry catalog.
- **+9 WAF/CDN signatures**: Fortinet FortiWeb, Citrix NetScaler, Sqreen,
  Wallarm, DDoS-Guard, StackPath, Azure Front Door, Google Cloud, AWS API GW.
  (Security-header grade keeps the 6 standard headers — adding COOP/COEP would
  make grading stricter than most tools and cause false F's.)

### Added — HTTP anti-detection
- HTTP probes (`--web-scan` etc.) send an **identifiable RustyMap User-Agent
  by default** (correct for authorised testing — defenders can tell the scan
  from an attack, like nmap), but **rotate a realistic current-browser UA when
  an evasion mode is active** (`--evasion <preset>` or `--rotate-evasion`), so
  a WAF/IDS can't block/log the scanner's default signature. The old UA was a
  stale hardcoded `RustyMap/0.82 web-scan`. (`evasion::http_user_agent`.)

### Added — docs
- **`--help`** rewritten: quick-start lines, a DOUBLE-dash flag-syntax note,
  exit-code legend, and pointers to `--guide`/`--examples` (was a stale
  "Phase 1/Phase 2" blurb).
- **`--guide` combined-examples** expanded into a progressive, phase-grouped
  recipe set (Recon → Detection+Vuln → Web → Exploit handoff → Bruteforce →
  Stealth → Workflow), showing how flags compose into real multi-stage runs.
  Every command group keeps runnable examples (curated — modifier flags like
  `--timeout` don't get a standalone example to avoid bloat).

## [0.84.1] - 2026-10-10

Flag-syntax drift cleanup prompted by a `--guide` review: several surfaces
showed/emitted single-dash scan flags (`-sV`, `-sT`, `-Pn`, `-sI`, `-sO`,
`-sR`) where the real flag is double-dash (`--sV` …) — the single-dash form
errors in clap. Same class as the v0.83.1 `--Pn` fix. 608/608 tests.

### Fixed
- **`--guide` maturity matrix** (`src/maturity.rs`): feature keys `--sT`,
  `--sS`, `--sU`, `--sn`, `--Pn`, `--sV`, `--sI` were single-dash; now
  double-dash (`-O` stays — it has a real short). This was the bulk of the
  drift, since the matrix renders into `--guide`.
- **Wizard (functional bug)**: the interactive builder pushed `-sV` into the
  assembled argv, so a wizard-built "service detection" scan would fail with
  a clap error when run. Now emits `--sV` (prompt text matched up too).
- **`--profile` preset descriptions** and the **`--recommend` MSF hint** (both
  added in v0.84.0) showed `-sV`; corrected to `--sV`.
- **Error labels** in `--sR` / `--sO` scan paths printed the single-dash form;
  corrected.
- Guide examples/`-A` help line: `-sV` → `--sV`.

Remaining single-dash references are now only in source code comments
(developer-facing, non-functional).

## [0.84.0] - 2026-10-10

A large MINOR: a professional, descriptive **rich output** style (now the
default console view), the residuals from the Fase L lab run, and a batch of
UX/test-infra improvements. Machine formats (`--oN/--oG/--oX`) stay
nmap-compatible. 608/608 tests.

### Added — professional output
- **`--output-style rich|terse`** (default `rich`). Rich adds, on top of the
  existing nmap-like table:
  - a per-host **Exposure** headline (risk-ranked open services);
  - a descriptive **NOTE** column — plain-language service description + a
    risk glyph (‼ high / ⚠ notable / · info), from the new `portdesc` map
    (~140 ports);
  - a **findings footer** (the executive summary, now shown by default in
    rich mode) and an honest **scan-stats line** (port-probes, open, probes/s).
  `terse` reproduces the compact v0.83 table for scripts/eyeballing.
- **JSON output enrichment**: each open port now carries optional `note` and
  `risk` fields (same source as the rich NOTE column), so the native JSON
  format matches what the console shows. XML stays strictly nmap-compatible.
- **`-v` now implies the REASON column** (why open/closed/filtered — nmap-style
  reasons), no separate `--reason` needed.

### Added — test infra
- **`--self-test`**: spawns this binary with a set of no-privilege commands
  against 127.0.0.1 and checks none crash (a panic aborts with exit 101; any
  other exit is "handled"). A pre-release smoke net; exits 2 if any case
  crashed.
- **`COMMAND_COVERAGE.md`**: a category matrix of every command's lab-test
  status (✅/🟡/⬜), the companion to `LAB_VALIDATION.md`, to make the
  "keep testing toward nmap parity" effort systematic.

### Fixed — Fase L residuals
- **`--ssl-enum` missed exotic TLS 1.2 suites**: added ARIA-GCM, AES-CCM,
  CAMELLIA-CBC and SEED-CBC (19 suites) so the enumeration matches sslscan's
  broader list on appliance/embedded TLS (lab L2b: was 13/31). Full TLS 1.3
  suite enumeration still shows the negotiated suite only (needs a 1.3
  key_share ClientHello — documented micro-gap).
- **`--msf-import` now auto-creates the workspace** (`db.add_workspace`,
  best-effort) instead of failing with msfrpcd HTTP 500 when it didn't exist
  (lab L1).
- **Device fingerprint**: a residential gateway / ISP modem is no longer
  mislabelled "Synology NAS" — ports 5000/5001 alone are a weak hint (no
  vendor claim) and are ignored when the host also serves DNS, plus a positive
  "residential gateway" signal (DNS + web admin + UPnP/TR-069). (lab: TIM modem
  → "Synology NAS 90%".)
- **Guide/CLI drift**: `--guide` showed `-sV` (single dash) in several places,
  but the flag is `--sV`; the single-dash form errors in clap. Corrected
  (same drift class as the v0.83.1 `--Pn` fix).

### Notes
- Router ports 631/6699 (lab "2/13 missed"): both are in the top-ports list —
  the difference was filtered-port display-collapsing, not a coverage gap. No
  change.
- **BUG 0.A provenance confirmed**: the closed/filtered "Not shown" reporting
  landed in **v0.68.2** (commit 67b1a9e), not a 0.83.x change.
- A determinate mid-scan **%/ETA** was intentionally *not* added: it needs the
  `ScanStats` counter wired into the async scan hot-path (a flagged follow-up).
  The `--progress` spinner (live elapsed + scope) and the new post-scan
  stats line cover throughput honestly without fabricating an ETA.
- **Needs Kali re-run**: rich output on a real multi-service host; ssl-enum
  exotic suites vs sslscan on :8443; msf-import against a fresh (uncreated)
  workspace; device fingerprint on the TIM gateway.

## [0.83.1] - 2026-10-10

Small follow-up fixes found while checking `--sn` (ping-only / host
discovery). 603/603 tests.

### Fixed
- **`--sn` silently ignored output-file flags.** `--sn --oX file.xml` (and
  `--oJ`/`--oN`/`--oG`) produced no file because the ping-only path returned
  before the output stage. It now writes the up hosts as port-less results
  through the same writers, matching `nmap -sn -oA`. Report formats
  (`--oH`/`--oMd`/`--oP`/`--template`) — which have nothing to render for a
  bare sweep — print a one-line skip note instead of silently doing nothing.
- **`--guide` showed `-Pn` (single dash) for the skip-discovery flag**, but
  the flag is `--Pn`; the single-dash form errors out in clap. Corrected the
  guide line and its example (guide/CLI drift).

## [0.83.0] - 2026-10-10

**Fase 28 (UX hardening)** plus the three code-level bugs from the v0.82.1
lab sweep (report: `VALIDATION_0.82.md` / `LAB_VALIDATION.md`, where the 3
residual fixes passed and the never-tested areas N1–N13 were swept). A MINOR
release — new flags and behaviour, no breaking changes. 603/603 tests (+7).

### Added
- **Exit-code discipline** (new `src/exit.rs`): the process now exits
  `0` clean · `1` findings (correlated CVEs, script findings, or
  deprecated/weak TLS) · `2` scan error · `3` config error · `130`
  interrupted. `main` is split into a thin wrapper over `run()`; clap usage
  errors map to `3` (and `--help`/`--version` to `0`). Documented in
  `--guide`.
- **Curated `--profile` presets** — `--profile <name>` now resolves a
  built-in preset without a TOML file: `pentest-internal` (SYN + -sV + -O,
  T4 adaptive), `compliance-pci` (all TCP ports + -sV + TLS grade, T4),
  `bugbounty-web` (connect web ports + --web-scan + TLS grade, T3),
  `homelab-discover` (SYN top-100, T4 adaptive). A path is still loaded as a
  TOML file; an unknown value lists the presets.
- **`--color`** forces coloured output even through a pipe. Colour now
  **auto-disables** when stdout is not a TTY, or when `NO_COLOR`/`CI` is set
  (the no-color.org convention), unless `--color` overrides.
- **`-vvv`** now tops out the verbosity ladder by enabling level-1 category
  debug (`[net]`/`[probe]`/`[parse]`/`[scan]`) when `-d` wasn't given, the
  way nmap's `-vvv` does. `-v` = RTT + all non-open ports; `-vv` = per-port
  extra columns; `-vvv` = + packet-level logging.

### Fixed
- **`--msf-import <ws>` imported nothing even with a target** (lab bug N8).
  The flag was handled only in a pre-scan early-return block that always
  pushed an empty host list. It now runs **after** the scan — pushing real
  hosts, open services, and CVE-derived vulns into the MSF workspace — while
  the standalone no-target form just explains what to run. `--msf-suggest`
  and `--msf-import` now share one CVE→Finding mapping.
- **`--ssl-enum` reported only ECDHE suites** (lab bug N6). Cipher
  enumeration ran a single TLS 1.2 ClientHello, so suites a server only
  accepts under TLS 1.0/1.1 (RSA-kx, DHE, legacy CBC) never surfaced. It now
  enumerates once **per supported legacy version** (1.0/1.1/1.2) and unions
  the distinct suites, matching sslscan's broader list.
- **smb-audit printed "bogus SMB response length 1"** on a modern Windows
  host that accepts the TCP connect then RSTs the SMB negotiate (lab bug on
  SMB-deep). The raw read failure and implausible NetBIOS header are now
  turned into a clear verdict ("likely a firewall reject or a non-SMB
  service on this port") instead of a bare I/O error.

### Changed
- **`--recommend` rebuilt** from the lab sweep: HTTP ports now also suggest
  `--web-scan` (and note the lab-validated `--shellshock`/`--webdav-probe`/
  `--csp-cors` probes); TLS ports add the `--vuln-ssl-ccs` CCS-injection
  check; SMB notes point at `--vuln-ms17-010`; 443 suggests `--quic`; any
  CVE-prone service points at the `-sV --msf-suggest` chain.
- Config-level errors (bad flag combos, unreadable `--profile`, invalid
  `--every`, unknown `--evasion`/`--stack-profile`/framework, missing
  `--msf-url`/targets, bad `--oX`-family output dir) now carry a
  what-happened/what-to-do message and exit `3` (anyhow-message audit).

### Notes — needs Kali re-run
- `--msf-import <ws> <target> --msf-url …` end-to-end against a live
  `msfrpcd` (confirm hosts/services/vulns land in `workspace <ws>`).
- `--ssl-enum` now lists DHE/RSA/CBC suites on the lab router/server that
  only showed ECDHE before (vs sslscan).
- `--smb-audit` against firewalled Win11 shows the new clear verdict.
- Exit codes: a scan with findings returns `1` (CI-gate-friendly); confirm
  on a target with a real CVE/TLS finding.

## [0.82.1] - 2026-10-09

Fixes the three residual bugs from the v0.82.0 lab run (report:
`VALIDATION_0.82.md`). 596/596 tests.

### Fixed
- **`-p 1-1000` scanned the top-1000-by-frequency set (incl. high ports like
  1935/8000/9000), not ports 1–1000 sequentially.** Root cause: `--ports`
  defaulted to the string `"1-1000"`, so `p_was_set_explicitly =
  args.ports != "1-1000"` treated an explicit `-p 1-1000` as "no `-p` given"
  and fell into the frequency-default branch. `--ports` is now an
  `Option<String>` (`None` = default top-1000-by-freq; `Some(spec)` = exactly
  that spec), via `Cli::ports_spec()` / `ports_explicit()`. This was NOT
  "adds top-ports" and NOT the scripts (those are off on raw scans since
  v0.82.0).
- **`--web-scan` still flagged `.env`/`config.json` on catch-all servers.** The
  soft-404 suppression only covered marker-*less* paths; `.env`'s `=` and
  `config.json`'s `{` matched the catch-all HTML page. Now, on a catch-all
  server, a marker hit is suppressed too unless the body size differs
  meaningfully from the soft-404 baseline.
- **`--msf-suggest` / `--msf-suggest-cve` found 0 modules (even EternalBlue).**
  msfrpcd's `module.search` returns a bare **array** of module hashes;
  `parse_search_result` only handled a `{"modules":[...]}` wrap, so
  `as_map()` was `None` and the list came back empty. It now parses a
  top-level array first (keeping the wrapped shape as a fallback), and also
  reads msfrpcd's `disclosuredate` key.

## [0.82.0] - 2026-10-08

A broad release off the v0.81.0 lab validation: fixes all six bugs found,
makes bare port scans fast (the real speed win), expands `--web-scan`, and
activates the dormant Metasploit module-suggestion path. 595/595 tests (+3).
Raw-socket/live-service parts want Kali validation as usual.

### Fixed (the six v0.81.0 bugs)
- **Built-in scripts no longer auto-run on bare port scans (bug #1, #4, and the
  A1 residual).** They now auto-run only in a *triage* context — a bare
  `rustymap <host>` (no scan-type flag) or `-sV`/`-A` — never on an explicit
  raw port scan (`--sS`/`--sT -F`/…). Firing ~117 Rhai scripts against every
  open port was what made small scans look 25–64× slower than nmap and
  surfaced ports *outside* `-p` (the scripts probed their own ports). A
  `--sS -F` is now a plain, fast port scan; `--force-scripts` overrides, and
  `-sV`/`-A` keep the rich output. (`Cli::explicit_scan_type`.)
- **SCTP ports mislabelled `/tcp` (bug #2)** → interactive output now prints
  `/sctp` for `--sY`/`--sZ`.
- **SCTP host discovery failed without `--Pn` (bug #3)** → SCTP scans now imply
  `-Pn` (like ACK/Window/Maimon); our TCP/ICMP discovery doesn't speak SCTP and
  was wrongly marking responsive hosts down.
- **ARP discovery found fewer hosts than nmap (bug #5)** → ARP requests are now
  retransmitted (up to 2 extra rounds) to still-missing targets within the
  deadline, so slow/sleeping devices (phones) are caught.
- **`--web-scan` false positives on catch-all servers (bug #6)** → a soft-404
  baseline (random path) detects servers that answer `200` to everything;
  marker-less path hits are then suppressed, and the two previously
  marker-less paths (`backup.zip`, `config.json`) gained content markers.

### Speed
- The script opt-in above is the headline win: on hosts with open ports a
  `--sS -F` drops from ~19 s (117 scripts) to the scan itself. Combined with
  v0.81's RTT-adaptive timeout, bare scans are now competitive with / faster
  than nmap in the cases the lab flagged. **Honest note:** nmap's pcap engine
  can still edge raw SYN throughput on some very responsive hosts — "faster in
  every case" is not claimed; the big, reproducible regressions are closed.

### Added — `--web-scan` depth
- **HTTP method probe** (OPTIONS) flags dangerous verbs (PUT/DELETE/TRACE/…).
- **CORS misconfiguration check** — reflects an arbitrary `Origin`, flags
  `ACAO: *`, origin reflection, and the account-takeover-class
  reflection-with-credentials case.
- **+12 sensitive paths** (`.env.local/.production`, `.svn/entries`,
  `.ssh/id_rsa`, `docker-compose.yml`, `actuator/heapdump`, `debug/pprof`,
  Symfony `_profiler`, Laravel `telescope`, `graphql` introspection,
  `wp-config.php.bak`, …) with content markers.

### Added — Metasploit
- **`--msf-suggest`** — after the scan, searches msfrpcd (`module.search`) for
  modules matching *every* correlated CVE and prints pre-filled RHOSTS fire
  lines. Read-only; never fires. Activates the previously-dead
  `suggest_for_findings` path. Needs `--msf-url` + auth.

## [0.81.0] - 2026-10-07

Addresses every point from the full RustyMap-vs-nmap lab comparison, hardest
first. 592/592 tests (+13). The raw-socket timing/SCTP changes compile + unit-
test on Windows but want Kali validation; the service/script/DB changes are
exercised by unit tests.

### Changed / Fixed
- **SYN & connect slow-ramp on small scans (the #1 gap — nmap was 10–35× faster
  on 1-1000 ports).** Root cause: a flat `--timeout` (1500 ms) × retries was
  paid in full on every filtered port, and RTT was never measured. Added
  nmap-style **adaptive per-probe timeout** (`rate::adaptive_timeout`): once a
  few real RTTs are seen, the wait shrinks toward `~10×RTT`, clamped to
  `[floor, --timeout]` where `floor = (--timeout/10)` bounded to 50–300 ms. On a
  LAN (RTT < 1 ms) a filtered port now waits ~150 ms instead of 1500 ms, while a
  slow WAN host keeps a long timeout (the product rises with RTT). Wired into
  both the connect scan (via the adaptive limiter's new persistent RTT EWMA) and
  the raw scan (`RawTcpScanner` now tracks RTT and shrinks its `recv_timeout`).
  The full `--timeout` is still used while warming up and as the hard cap.
- **SCTP scan hung instead of timing out (B28).** `sctp_scan::await_response`
  computed a deadline then **discarded it** while `ipv4_packet_iter().next()`
  blocked with no timeout — so a host with no SCTP stack never returned. The
  blocking read now runs on a dedicated thread bounded by `recv_timeout`, so a
  silent target yields `filtered` after the timeout as intended.
- **`-sV` version detection (was "ssh/domain/https", no versions).**
  - **SSH** identification is normalised to nmap-style product + version:
    `SSH-2.0-dropbear_2017.75` → *Dropbear sshd 2017.75 (protocol 2.0)*,
    `OpenSSH_8.9p1` → *OpenSSH 8.9p1*; unknown software keeps its raw token.
  - **DNS (53)** now sends a CHAOS TXT `version.bind` query and names the
    resolver (dnsmasq / ISC BIND / Unbound / PowerDNS / Knot / CoreDNS) with its
    version — previously it was a bare "domain".
  - Added signatures: gSOAP (ONVIF/IP-camera), mini_httpd, thttpd, Boa, dnsmasq.
- **Built-in scripts no longer auto-run on multi-host sweeps.** Firing all ~117
  Rhai scripts against every host of a /24 made discovery take minutes. They now
  auto-run only for focused scans (≤ 8 hosts); on a larger sweep they are
  skipped with a one-line notice (nmap keeps scripts opt-in at scale). New
  `--force-scripts` runs them on every host regardless.
- **`-O` auto-loads a system `nmap-os-db`.** With `-O` and no `--nmap-os-db`,
  RustyMap now probes the standard paths (`/usr/share/nmap/nmap-os-db`,
  `/usr/local/share/...`, `~/nmap-os-db`, the Windows Nmap dir) and loads the
  first found, so OS detection gets full probabilistic matching by default
  instead of silently falling back to the coarse heuristic (the "server 55%"
  surprise). An explicit `--nmap-os-db` still wins.

### Notes
- Raw-socket behaviour (adaptive SYN/connect timeout wall-clock, SCTP timeout)
  needs a Kali run to confirm the speedup and the SCTP `filtered` result; the
  pure timing math and the service/DNS parsing are unit-tested (+13 tests).

## [0.80.0] - 2026-10-05

Closes **Fase 27** (performance): the two deliverables that were still TODO —
a Criterion bench harness for the scan-scenario hot paths, and a reproducible
performance methodology. No CLI or scan-behaviour change; dev-tooling + docs
only. Tests unchanged (579/579).

### Added
- **`benches/lab_compare.rs`** — five Criterion microbenchmarks covering the
  deterministic, CPU-bound work on the critical path of the four lab scan
  scenarios (a regression here is taxed on every host):
  - `target_cidr` (/24, /22) and `port_expand` (1-65535, top-ish) → SYN /24
    and full-TCP enumeration;
  - `service_regex` (banner vs probe table) → service detect (`-sV`);
  - `osdb_score` (observed fp vs 1000 and ~6500 entries) and `seq_analysis`
    (GCD/ISR/SP + jackknife band over nmap's six SEQ probes) → OS detect.
  Like `benches/parsers.rs`, the bin-only crate means each bench re-implements
  its hot loop inline, mirroring the in-tree source it names (`src/target.rs`,
  `src/ports.rs`, `src/nmap_db.rs`, `src/nmap_fp.rs`) 1:1.
- **`PERFORMANCE.md`** — two-layer methodology: (1) reproducible Criterion
  microbenchmarks with a `--save-baseline`/`--baseline` workflow and the
  roadmap's **>10% regression gate**; (2) a documented end-to-end wall-clock
  comparison vs nmap on real lab targets via `hyperfine` (scenarios A–E with
  matched command pairs, a per-release results table, and the previously
  observed figures kept as re-measurable context). Network I/O is explicitly
  out of the microbench harness because it is not reproducible there.

### Notes
- Per the roadmap, concrete perf wins are chosen **after** the bench numbers
  point at them, not assumed — `PERFORMANCE.md` documents that workflow.

## [0.79.1] - 2026-10-05

Single fix from the v0.79.0 Kali validation run (17/17 PASS, no functional
regressions — full report in `VALIDATION_0.79.md`).

### Fixed
- **B27 (OS fingerprint T1 line, display).** The emitted `T1(...)` line carried
  `W=` (window) and `O=` (options) fields, but nmap's canonical T1 **omits**
  them — they are already reported in `OPS(O1)` and `WIN(W1)` for the same
  probe #1. RustyMap now drops W and O from T1, so the `-O -v` T1 line is
  byte-identical to `nmap -O -d` (the one remaining divergence the v0.79.0 run
  flagged). The surviving `R/DF/T/S/A/F/RD/Q` fields were already byte-matching.
  **No scoring change:** with `--nmap-os-db` loaded the matcher already skips any
  observed field that has no MatchPoints weight (nmap weights no `T1.W`/`T1.O`),
  so these fields never entered the denominator; this fix also removes the
  latent deflation in the no-MatchPoints edge case. The data is unchanged — the
  probe #1 window and options are still reported, via OPS/WIN.

## [0.79.0] - 2026-10-01

Polish pass before the next Kali OS-detection run: the three sampling-dependent
SEQ fields now carry a measured range, and the built-in Rhai library grows from
101 to 117 scripts.

### Added
- **SP/ISR/TS sampling band.** SP, ISR and TS are the only SEQ fields nmap
  records as *ranges* (it aggregates them over many hosts); a single live scan
  can't reproduce that cross-host spread, so RustyMap now reports this run's own
  sampling band. `seq_analysis` computes **jackknife (leave-one-out) min/max**
  for SP and ISR from the rate samples, and `run_seq` derives the TS band from
  the per-adjacent-pair timestamp frequency min/max. Under `-O -v` a new
  `SEQ sampling band: SP=lo-hi%ISR=lo-hi%TS=lo-hi` line sits next to the coded
  `nmap-fp:` block, so the `nmap -O` comparison reads as "inside nmap's range".
  The `fingerprint()` SEQ line keeps the single **point** values — that is what
  the os-db matcher compares against nmap's reference ranges, so matching is
  unchanged.
- **16 new built-in Rhai scripts (101 → 117).** Text/HTTP-protocol checks, no
  fragile binary framing: `clamav-clamd`, `zookeeper-ruok`, `nats-info`,
  `telnet-exposed`, `rtsp-options`, `http-trace-enabled`, `sonarqube-exposed`,
  `mongo-express-exposed`, `arangodb-exposed`, `couchbase-exposed`,
  `jupyter-no-auth`, `smtp-starttls-check`, `http-xmlrpc-exposed`,
  `http-phpinfo`, `docker-registry-exposed`, `nacos-exposed`. All pass the
  `all_builtin_scripts_parse` gate and are auto-listed by `--script-list` /
  `--script-catalog`.

### Notes
- The SP/ISR/TS bands are self-contained unit math (two new tests assert the
  point estimate sits inside its own jackknife band and that a perfectly linear
  ISN yields a zero-width band); no raw-socket behaviour changed, so the live
  `SEQ sampling band` line still wants a Kali `-O -v` cross-check vs `nmap -O`.

## [0.78.1] - 2026-09-28

### Fixed
- **B26 (SEQ CI/II, MEDIUM).** The B22 RD threshold was applied to all IP-ID
  flows, so CI (closed-port) and II (ICMP-echo) — which have only 2–3 samples
  — were over-flagged **RD** where nmap reports **RI**. `ip_id_class` now
  requires **≥3 diffs (≥4 samples)** for RD, matching nmap's rule that RD is
  "not possible for II" and needs enough evidence; with fewer samples a large
  jump reads as RI. TI (6 SEQ samples) stays RD; CI/II now read RI.

### Confirmed by the v0.78.0 lab run
- **OPS O1–O6, WIN W1–W6 and T1 byte-identical** to `nmap -O -d`; T2–T7, ECN
  (canonical), U1 (10/10) and IE (4/4) byte-identical; SEQ SP/GCD/ISR/TI/TS
  match (ISR ±1 sampling). **os-db ranking fixed (B25)**: localhost now
  top-matches Linux (90%), the Slirp gateway top-matches AT&T BGW210 with the
  VirtualBox Slirp NAT in the runner-ups — matching nmap.

## [0.78.0] - 2026-09-28

Emits the **OPS / WIN / T1** fingerprint lines — the last missing (and most
discriminating) part of the nmap OS-detection field set. RustyMap now sends
nmap's six distinct SEQ probes and reports the full block.

### Added
- **Six distinct SEQ probes (nmap's Packet #1–#6).** `capture_seq_sample`
  now sends each SEQ probe with its exact nmap window + TCP-option set
  (probe #6 deliberately omits window-scale, which is what makes its response
  differ), taken from the nmap OS-detection reference:
  | # | window | options |
  |---|--------|---------|
  | 1 | 1   | WScale(10),NOP,MSS(1460),TS,SACK |
  | 2 | 63  | MSS(1400),WScale(0),SACK,TS |
  | 3 | 4   | TS,NOP,NOP,WScale(5),NOP,MSS(640) |
  | 4 | 4   | SACK,TS,WScale(10) |
  | 5 | 16  | MSS(536),SACK,TS,WScale(10) |
  | 6 | 512 | MSS(265),SACK,TS |
- **OPS line (O1–O6)** — each probe's SYN/ACK **TCP options** in M/N/W/S/T/L
  notation, and **WIN line (W1–W6)** — each probe's SYN/ACK **window** in hex.
  These are the fields nmap weights most heavily for OS matching, so loading
  `--nmap-os-db` now discriminates far better (closes the residual gap behind
  the B25 denominator fix).
- **T1 line** — probe #1's full coded response (R/DF/T/W/S/A/F/O/RD/Q), which
  the fingerprint block previously omitted.
- The `-O -v` `nmap-fp:` block and the os-db observed fingerprint now include
  SEQ + **OPS + WIN + T1** + T2–T7 + ECN + IE + U1 — the complete nmap set.

### Note
- Raw-socket; needs Kali-root validation of OPS/WIN/T1 vs `nmap -O -d` and of
  the improved os-db match ranking. Tests green.

## [0.77.1] - 2026-09-28

Fixes from the v0.77.0 lab validation. The report confirmed the U1 quoted
fields (10/10) and IE DFI/CD (4/4) are **byte-identical** to `nmap -O -d`, and
SP/ISR land in nmap's range — the four fixes below close the residual deltas.

### Fixed
- **B25 (os-db ranking, MEDIUM).** The matcher denominator only counted
  fields present in *both* the observed and reference fingerprints, so a
  sparse embedded signature could score 95% by matching its few fields
  (localhost ranked "Adtran 424RG 95%" over "Linux 6.X"). It now uses the
  **subject's full field weight as the denominator** (nmap's method): a
  reference that doesn't constrain a field we observed scores *lower*, so
  dense real-OS entries win.
- **B22 (SEQ TI/CI/II, MEDIUM).** `ip_id_class` now checks nmap's order —
  **a ≥20000 IP-ID jump is `RD` (randomized), tested before `RI`** — fixing
  the Slirp NAT `RI` vs nmap `RD` mismatch. RI/BI/I thresholds aligned to the
  nmap reference.
- **B24 (ECN format, LOW).** The ECN line emitted `S/A/F/RD` (which belong to
  T1–T7, not ECN). It now emits nmap's canonical ECN fields only:
  `R/DF/T/W/O/CC/Q`.
- **B23 (SEQ TS, LOW).** The timestamp rate used inaccurate per-probe RTTs for
  its time delta; it now uses accurate global capture timestamps, tightening
  TS toward nmap (still sampling-dependent, like SP/ISR).

### Confirmed working (from the report)
- U1 IPL/UN/RIPL/RID/RIPCK/RUCK/RUD and IE DFI/CD byte-identical to nmap on
  localhost and the Slirp gateway; T2–T7 byte-identical; SP/ISR in range;
  GCD/CI/II match. On 10.0.2.2 both RustyMap+DB and nmap top-match "AT&T
  BGW210" and RustyMap's heuristic separately flags the Slirp NAT.

## [0.77.0] - 2026-09-27

Adds the full **nmap-os-db probabilistic matching engine** — the last
conceptual gap. RustyMap already *emitted* nmap's fingerprint fields; now it
*matches* them against the real ~6500-signature database with nmap's
weighting, instead of only the 100-signature heuristic.

### Added
- **nmap-os-db probabilistic matcher (`nmap_db.rs`).** `--nmap-os-db FILE`
  now parses the full test lines (SEQ/OPS/WIN/ECN/T1–T7/IE/U1) of every
  fingerprint **and** the `MatchPoints` weight block. Under `-O`, the raw
  observed fingerprint is scored against every DB entry with nmap's
  MatchPoints weighting:
  - `field_matches` handles nmap's value grammar — exact, hex ranges
    (`FA00-FB00`), comparisons (`>80`/`<40`) and alternation (`Z|A|A+`);
  - `match_fingerprint` sums matched-field weights / applicable-field
    weights per entry and returns the best matches as **OS name + CPE +
    confidence %**, just like `nmap -O`.
  - When loaded, a ≥85% match takes final priority over the built-in
    heuristic and sets the OS family/CPE; lower scores are surfaced as
    "nmap-os-db guesses".
  The observed fingerprint reuses the same `parse_test_line` as the DB, so
  emitted and reference formats can't drift. The built-in 100-signature
  heuristic remains the default when no DB is loaded.
- Guide updated: `--nmap-os-db` now documents full matching.
- Unit-tested: MatchPoints parsing, test-line parsing into entries, and the
  `field_matches` grammar (ranges/alternation/comparisons/exact/empty).

### Note
- Needs the user's own `nmap-os-db` file (GPLv2 — kept on disk, parsed at
  runtime, never bundled). The live match quality needs Kali-root validation
  vs `nmap -O` on real hosts, since it feeds on the raw probe suite.

## [0.76.0] - 2026-09-27

Closes the remaining lab-report items (B12, U1/IE quoted fields, B19, B20).

### Fixed
- **B12 — connect scan missed slow/proxied ports.** The default was
  `--max-retries 0` (single-shot), and the adaptive-limiter path didn't retry
  at all, so VirtualBox-Slirp-forwarded ports (e.g. 902/16012) that SYN found
  were reported filtered. Default is now **2 retries** and the limiter path
  retries on timeout like the plain path; pass `--max-retries 0` for the
  fastest scan.
- **B19 — `-sV` HTTP banner sometimes empty on slow hosts.** `probe_once` did
  a single read that could time out before the response arrived. It now
  accumulates reads until end-of-headers / 8 KiB / EOF, over up to 2× the
  per-op timeout, so the Server/version line is captured.
- **B20 — UDP over-reported open|filtered.** Targets rate-limit ICMP
  port-unreachables (~1/s on Linux), so a single high-parallelism pass
  suppressed most of them. RustyMap now re-probes the undecided ports
  sequentially with pacing (up to `--max-retries` rounds), reclassifying
  genuinely-closed UDP ports as closed.

### Added
- **U1 quoted-packet fields.** The UDP probe is now a hand-crafted datagram
  (fixed IP ID 0x1042, 300 'C' bytes) and the ICMP port-unreachable is parsed
  for nmap's U1 fields: **IPL** (reply IP length), **UN** (ICMP unused),
  **RIPL/RID** (returned IP length/ID vs sent), **RIPCK** (returned IP-checksum
  integrity G/Z/I), **RUCK** (returned UDP checksum) and **RUD** (returned UDP
  data intact) — plus DF.
- **IE CD/DFI fields.** The two ICMP-echo probes now follow nmap's shapes
  (code 9/DF/120B and code 0/plain/150B); the SEQ/IE block reports **CD**
  (ICMP response-code test) and **DFI** (DF-order test) alongside II.
- Pure parsers (`parse_u1_quote`, `ie_cd`, `ie_dfi`, `ones_sum`) unit-tested.
  The raw U1/IE wire behaviour needs Kali (root) validation vs `nmap -O -d`.

## [0.75.3] - 2026-09-27

Closes the SEQ-line gaps (B14/B15/B16) so `-O -v`'s SEQ matches `nmap -O -d`.
Algorithm taken from the nmap OS-detection reference, not guessed.

### Fixed
- **SP (B14).** Was computed from the raw ISN diffs; nmap computes the
  standard deviation of the **rate** values (diff ÷ elapsed time), dividing
  by GCD only when GCD > 9. Switched to that (rates array, GCD>9 guard,
  sample variance) — the previous ~30-too-low SP was exactly this
  diff-vs-rate error (rates are ~10× the diffs → +~26 to SP).
- **SP/ISR/GCD output (B14).** Now printed in **uppercase hex** like nmap
  (ISR 269 → `10D`, in nmap's observed 104–10D range) instead of decimal.
- **TS (B16).** Now `round(log2(freq))` in hex (≈2 Hz→`1`, ≈100→`7`,
  ≈200→`8`, ≈1000→`A`), the nmap formula, instead of ad-hoc classes.
- **II (B15).** Added: RustyMap now sends **two** ICMP echo (IE) probes and
  classifies their IP-IDs (Z/I/RI/BI/RD) into the II field, which was
  previously missing from the SEQ line.
- SEQ line now omits empty fields (TI/CI/II) like nmap, and renders
  `SEQ(SP=..%GCD=..%ISR=..%TI=..%CI=..%II=..%TS=..)`.

### Note
- SP/ISR are inherently sample-dependent (nmap itself reports them as a
  range across runs), so exact run-to-run equality isn't expected — the
  formula and base now match, putting values in nmap's range.

## [0.75.2] - 2026-09-27

**JARM now byte-identical to Salesforce `pyjarm`.** Finishes B21 by porting
the exact algorithm from the canonical source.

### Fixed
- **B21 (JARM byte-parity, HIGH → resolved).** Two remaining defects found by
  diffing against the reference:
  1. The cipher **coding table was missing `c0a0`/`c0a1`** (67 entries vs the
     canonical 73), which shifted every cipher code from `c0a2` onward by +2
     — the exact "+2" the lab report saw.
  2. The JARM ClientHello wasn't byte-exact: added the **max_fragment_length**
     and **renegotiation_info** extensions, added group `0x0019` to
     **supported_groups**, corrected **ec_point_formats**, used JARM's full
     **9-protocol ALPN** list, made **supported_versions** conditional/shaped
     exactly as JARM (present for TLS-1.3 and 1.2_SUPPORT probes; 3 vs 4
     versions), and added the **GREASE key_share/version** entries.
  Result — **verified byte-identical to pyjarm 0.0.5** on cloudflare.com,
  google.com, httpd.apache.org and microsoft.com (all 62/62 chars, including
  the SHA-256 extension-hash tail). The `--tls-scan` JARM output is now
  labelled Salesforce-compatible and is safe to look up on jarm.online.

## [0.75.1] - 2026-09-27

Fixes from the v0.75.0 lab validation (73/90 PASS). Honest status: the JARM
work is a real fix but **not yet confirmed byte-identical** to Salesforce
JARM — re-validate on the lab.

### Fixed
- **B21 (JARM version coding, HIGH).** `version_code` was one letter low on
  every probe: it indexed `"abcdef"` by `nibble-1` instead of the last
  version nibble directly (Salesforce `version_byte`), so a TLS 1.2 legacy
  version (0x0303) coded as `c` instead of `d`. Also, JARM now reads the
  ServerHello **legacy** version field (0x0303 on modern servers) rather
  than following the supported_versions extension, matching pyjarm.
- **B21 (JARM hash material + probes).** The extension-hash material now
  follows JARM's format (negotiated ALPN string + hyphen-joined hex of the
  server's extension types); `supported_versions` sends the correct version
  *lists* (1.2 → {1.0,1.1,1.2}; 1.3 → {…,1.3}); and the extension blocks are
  emitted in **reverse order** on the four probes that require it. This moves
  JARM toward byte-parity but is **not verified** here — re-run against
  `pyjarm`/jarm.online on the lab and report the remaining diff.
- **B13 (Akamai cloud-fp).** Added a PTR-keyword fallback (akamai/cloudflare/
  fastly/googleusercontent/amazonaws/azure/cloudfront) so a provider is
  identified even when the exact PTR suffix isn't in the table, without
  double-reporting a provider already matched by suffix.

### Known / deferred (from the report, unchanged this release)
- **B12** connect scan misses a couple of Slirp-proxied ports (902/16012 on
  10.0.2.2) that SYN finds — a Slirp connect-latency quirk; not blindly
  widening the global connect timeout to chase it.
- **SEQ** SP/ISR/TS values and the II field don't match nmap's exact formula
  (INFO — doesn't change classification); **U1/IE** don't emit the
  IPL/UN/RIPL/…/CD quoted-packet fields (only needed for full nmap-os-db
  pattern matching, which RustyMap doesn't do).
- **B19** `-sV` HTTP banner occasionally empty on slow hosts (web-scan gets
  it); **B20** UDP over-reports open|filtered where nmap says closed.

### Validated in the report (kept green)
- OS 16-field block **byte-identical** to `nmap -O -d` on T2–T7/ECN (incl. the
  new S/A/O/RD/Q/CC), U1 TTL, Slirp NAT id, kernel-RST guard; EUI-64 → MAC
  byte-identical to the real MAC; cert self-signed/expired/wildcard flags;
  all scan types; web-scan; TLS matrix/ALPN/HSTS. 22× faster `-A` on LAN.

## [0.75.0] - 2026-09-27

Extends `--tls-scan` with JARM active fingerprinting and certificate
analysis. No privileges; deterministic logic unit-tested.

### Added
- **JARM active TLS fingerprint (`jarm.rs`).** Sends the 10 canonical
  Salesforce JARM ClientHellos (version/cipher-order/GREASE/ALPN/
  supported_versions permutations), records each server's chosen cipher +
  version + response extensions, and assembles the standard **62-hex-char**
  JARM hash (30 chars cipher/version coding + 32-char SHA-256 of the
  extension material). Clusters stacks / CDNs / C2 the same way across the
  internet. The cipher-order transforms (FORWARD/REVERSE/TOP_HALF/
  BOTTOM_HALF/MIDDLE_OUT), the cipher/version coding tables and the hash
  assembly are unit-tested. Implemented from the published algorithm —
  **cross-check the value against a reference (jarm.online) on the lab**,
  as it isn't byte-validated here.
- **Certificate extraction in `--tls-scan`.** Reuses the rustls + x509
  probe to report subject / issuer / **SAN list** / validity / key size /
  signature algorithm, and flags weaknesses: **expired**, **self-signed**,
  **weak key** (RSA < 2048), **weak signature** (SHA-1/MD5), and **wildcard
  SAN**.
- Guide updated for the richer `--tls-scan`.

### Notes
- JARM runs 10 handshakes; each probe is capped so a slow host can't stall
  the scan. Certificate facts come from the same rustls path used elsewhere
  (self-signed accepted, since we're scanning).

## [0.74.0] - 2026-09-27

Adds a dedicated **web attack-surface scanner** and **HTTPS/TLS deep scan**
as new strengths, and extends IPv6 further. All plain TCP/UDP (no
privileges); pure logic unit-tested.

### Added
- **Web scan (`--web-scan`, `web_scan.rs`) — new capability.** For each open
  HTTP(S) port it produces one consolidated report:
  - **security-header grade A–F** (HSTS, CSP, X-Frame-Options,
    X-Content-Type-Options, Referrer-Policy, Permissions-Policy) with the
    exact gaps;
  - **WAF/CDN detection** (Cloudflare, Akamai, Imperva, F5, AWS, Fastly,
    Sucuri, ModSecurity, Barracuda, Wordfence) from headers/cookies;
  - **sensitive-path prober** — a curated high-value list (`.env`, `.git/HEAD`
    + config, Spring `/actuator/env`, `/server-status`, `/metrics`, Swagger/
    OpenAPI, `phpinfo`, `.DS_Store`, `backup.zip`, `.aws/credentials`) with
    body-marker confirmation to avoid false 200s;
  - **insecure-cookie flags** (missing HttpOnly/Secure/SameSite).
- **HTTPS/TLS deep scan (`--tls-scan`, `tls_scan.rs`) — new capability.**
  Self-contained ClientHello/ServerHello (rustls can't offer ≤1.1):
  - **TLS version matrix** — negotiates 1.0/1.1/1.2/1.3 individually and
    flags deprecated 1.0/1.1;
  - **ALPN** — offers h2/http-1.1 and reports the negotiated protocol
    (HTTP/2 support);
  - **HSTS** — presence, max-age, includeSubDomains, preload.
- **IPv6 (extended `ipv6_intel.rs`).** Now also decodes **IPv4-mapped**
  (`::ffff:v4`), **NAT64/DNS64** (`64:ff9b::/96`, embedded v4), **ISATAP**
  (embedded v4), and names well-known **multicast groups** (all-nodes,
  all-routers, mDNS, LLMNR, SSDP, DHCP, solicited-node). New
  **`--ipv6-sweep PREFIX`**: a full /64 is unscannable, so it probes the
  common manually-assigned IIDs (`::1`, `::53`, `::80`, `::443`, vanity) via
  TCP connect and reports live hosts with their address intel.
- Guide synced (`--web-scan`, `--tls-scan`, `--ipv6-sweep`).

### Notes
- Web/TLS scans use `reqwest` (rustls) with self-signed certs accepted since
  we're scanning; ALPN is read from the cleartext 1.2 ServerHello (1.3 hides
  it in EncryptedExtensions).
- Test suite green; graders, WAF detection, TLS ClientHello/ServerHello
  parsing, and IPv6 range decoding are all unit-tested.

## [0.73.0] - 2026-09-27

Second breadth pass over the six detection areas, led by **IPv6 as a
first-class strength**. Pure logic is unit-tested; raw-socket paths stay
experimental until Kali-root validated.

### Added / improved
- **#6 (headline) — IPv6 address intelligence (`ipv6_intel.rs`).** A v6 IID
  is not opaque: RustyMap now decodes it on *every* IPv6 target and prints an
  `IPv6 address intel:` line —
  - **EUI-64 → embedded MAC → NIC vendor** (via `device_fp::vendor_from_mac`):
    leaks the real hardware through a firewall;
  - **privacy/temporary** (RFC 4941/8981) — random IID, MAC hidden;
  - **low-byte / manually configured** (`::1`, `::443`) — hand-assigned server;
  - **Teredo** (decodes server + client IPv4) and **6to4** (site IPv4);
  - scope/class: loopback, link-local, ULA, multicast, documentation.
  Plus the raw IPv6 SYN/ACK stack classifier from 0.72 stays. nmap has no
  equivalent address-structure analysis.
- **#1 — modern fingerprint fields.** `tcp_fp::modern_tcp_features` detects
  **TCP Fast Open** (kind 34), **Multipath TCP** (30), **TCP-AO** (29) and
  **User Timeout** (28) in the SYN/ACK — 2020s-stack signals nmap's classic
  engine ignores; surfaced on `-O` as `modern TCP: …`.
- **#2 — service detection for 2020–2026 software (+30 signatures).** LLM
  servers (Ollama, vLLM, TGI, LocalAI), vector DBs (Qdrant, Weaviate,
  Meilisearch, Typesense), modern Redis forks (DragonflyDB, KeyDB, Valkey),
  Redpanda, PocketBase/Supabase/Appwrite, Immich/Jellyfin/Uptime-Kuma/n8n,
  SeaweedFS/Garage, oauth2-proxy/Pomerium, SigNoz/OpenObserve/Quickwit/Alloy,
  Coolify/Dokploy/CapRover.
- **#3 — new scan: QUIC/HTTP-3 detection (`--quic`, `quic_probe.rs`).** Sends
  a QUIC Version-Negotiation trigger over UDP and enumerates the QUIC versions
  a server speaks — HTTP/3 endpoints are invisible to every TCP scan. No
  privileges required.
- **#4 — built-in Rhai script library 63 → 101 (+38).** Modern-service
  exposure checks (Ollama/Qdrant/Weaviate/Meilisearch/Typesense/PocketBase/
  Supabase/Jellyfin/Immich/n8n/Uptime-Kuma/MinIO/SeaweedFS/Redpanda/Coolify/
  Traefik/OpenObserve/SigNoz/Jaeger/Loki/VictoriaMetrics/node-exporter/
  cAdvisor/Alloy/DragonflyDB·KeyDB·Valkey) and high-value web exposures
  (`.env`, open dir listing, Swagger/OpenAPI, Spring Actuator, Apache
  server-status, Laravel debug, `.DS_Store`, phpMyAdmin/Adminer, WordPress
  detect + REST user-enum, Next.js, exposed Vite dev server). All pass the
  `all_builtin_scripts_parse` gate.
- **#5 — hardened `kernel_guard.rs`.** The RST-drop rule is now scoped to our
  probe **source-port range (40000–60000)** as well as the target, so only
  our own probe RSTs are suppressed (not the host's legitimate ones); the
  nftables path uses a **dedicated table** deleted atomically on drop (the old
  `nft delete rule` form couldn't clean up without a handle).
- Guide synced (`--quic`, IPv6 intel, modern TCP fields).

### Notes / validation
- `--quic`, FTP bounce, RDP `-sV` and the 38 scripts are plain TCP/UDP — no
  privileges. The IPv6 raw SYN/ACK probe and the OS suite need `sudo`.
- Test suite green (pure logic for every new module unit-tested; the
  builtin-script parser gate covers all 101 scripts).

## [0.72.0] - 2026-09-27

A broad detection-parity release taking all six items from the nmap
comparison in one cut. Several parts are raw-socket and **experimental
until Kali-root validated** (compiled + unit-tested here; the pure logic
is fully tested, 546/546).

### Added
- **#1 — nmap-style 16-test fingerprint fields (`nmap_fp.rs`).** Pure,
  unit-tested computation of the coded fields nmap matches on: **S**
  (seq), **A** (ack), **O** (options), **RD** (RST-data CRC32), **Q**
  (quirks: reserved bits / urgent-without-URG), **CC** (ECN), plus the
  SEQ line — **GCD / ISR / SP** (ISN predictability) and **TI/CI**
  (IP-ID class) and **TS** (timestamp rate). `tcp_probe_suite` now captures
  seq/ack/IP-ID/options/quirks per probe and adds six SEQ SYN probes, so
  `-O -v` emits a real `SEQ(...) T2(...) … U1(...)` block via
  `SuiteResult::fingerprint()`, directly comparable to `nmap -O -d`. (Full
  `nmap-os-db` pattern-language matching remains future work; scoring stays
  heuristic + the built-in signature set.)
- **#2 — service detection: RDP binary probe.** `binary_probe` now speaks
  X.224 to 3389, confirming "Microsoft Terminal Services (RDP)" and
  reporting the negotiated security layer (standard / TLS / **CredSSP-NLA**),
  like nmap's `rdp-ntlm-info`.
- **#3 — FTP bounce scan (`-b` / `--ftp-bounce`, `ftp_bounce.rs`).** Scans
  the target *through* a relay FTP server's `PORT` command; flags
  misconfigured bounce-capable relays, cleanly reports "relay blocked" on
  hardened servers. (The `-sA`/`-sW`/`-sM`/`-sO`/`-sI`/`-sY`/`-sZ` scans the
  comparison listed as "missing" already shipped — FTP bounce was the gap.)
- **#4 — NSE-equivalent Rhai scripts (+10).** `http-robots`,
  `http-git-exposed`, `http-server-tech`, `http-security-txt`,
  `mysql-greeting`, `ftp-banner-info`, `smtp-banner`, `ssdp-upnp-info`,
  `sip-options`, `rdp-exposed` (built-in library 53 → 63). An honest batch,
  not a full port of nmap's ~600 scripts.
- **#5 — local-kernel RST guard (`kernel_guard.rs`).** During the raw OS
  suite, transiently installs a target-scoped `iptables`/`nft` rule that
  drops the scanning host's own outbound RSTs (RAII: removed on drop), so
  T5–T7 stop reading `R=N` spuriously (the 10.0.2.2 lab discrepancy).
  Linux + root only; inert elsewhere.
- **#6 — IPv6 as a real detector (`tcp_fp_v6.rs` + `os_fp_v6::classify_v6`).**
  A raw IPv6 SYN/ACK probe captures window + TCP options and a new stack
  classifier (window-scale/timestamp/SACK) names Linux / Windows /
  macOS·BSD from the signature — lifting IPv6 `-O` past the old port-only
  heuristic.
- Guide (`src/guide.rs`) synced: `-b`, the coded fingerprint block, kernel
  guard and IPv6 detection.

### Notes / validation
- `-sV` RDP is plain TCP (no privileges). The T-suite/SEQ fingerprint, the
  kernel guard and the IPv6 raw probe need `sudo` + a raw driver and are
  unvalidated on the lab — run `sudo rustymap -O -v <host>` (v4 and `-6`)
  and compare the block with `nmap -O -d`, and `rustymap -b releay <target>`
  for bounce.
- 546/546 tests pass (+ new suites: `nmap_fp`, `kernel_guard`, RDP,
  `ftp_bounce`, `classify_v6`).

## [0.71.1] - 2026-09-26

Fixes surfaced by the v0.71.0 Kali lab validation (22/26 PASS → the 4 FAILs
addressed here). All in the raw-socket OS-probe path; needs Kali-root re-run.

### Fixed
- **B8 — T5/T6/T7 skipped when no closed port was found.** The suite pushed
  `R=N` for all closed-port probes when the scan had no confirmed-closed TCP
  port (common on fully-filtered hosts and VirtualBox NAT). Now it probes a
  **presumed-closed high port**, exactly as nmap does — eliciting the RST
  that fingerprints Slirp-style stacks and reading a true `R=N` on genuinely
  filtered hosts. (nmap got `T6/T7 R=Y` on 10.0.2.2 where RustyMap reported
  `R=N`.)
- **B9 — UDP U1 probe always reported `TTL=0`.** The ICMP port-unreachable
  was received on a Layer4 channel that hides the outer IP header. Now
  received on a **Layer3** channel so the reply TTL is captured (nmap sees
  255 on the NAT gateway, 64 on Linux).
- **B11 — window-scale printed in decimal (`NW10`) instead of nmap's hex
  (`NWA`).** `encode_options`/`parse_wscale` now use hex in the `O=` field,
  so RustyMap's T1 options string is byte-comparable with nmap's.

### Added
- **VirtualBox/QEMU Slirp NAT heuristic (B10).** A single T1 signature can't
  separate Slirp from Linux, so `-O` now flags the gateway from the
  *combination* the suite observes: max-TTL (255) replies with the DF bit
  **cleared** + a predictable ISN + a `0xFFFF` SYN/ACK window
  (`SuiteResult::nat_gateway_signature()`). Fixes the "Linux general purpose"
  misclassification of 10.0.2.2/10.0.2.3.

### Notes
- Text-banner `-sV` (SSH/HTTP) is **not** broken — the v0.71.0 report's
  `scanme:22` "gap" was a network timeout to scanme; extraction verified
  working against github (`af8ca74 2.0`). No change made.
- T1 `TTL=0`/`DF` via the connect path remains a known limitation (the suite
  now supplies the authoritative TTL); not a regression.
- 527/527 tests pass (+2: NAT signature, hex window-scale).

## [0.71.0] - 2026-09-26

Closes the two largest detection gaps left open at 0.70.0: binary-protocol
`-sV` and the secondary OS-probe suite. The SMB/MSRPC probes are plain TCP
(testable anywhere); the T2–T7/ECN/ICMP/UDP suite needs raw sockets (root).

### Added
- **`-sV` binary-protocol probe engine (`binary_probe.rs`, bug B2).** Three
  common enterprise ports speak pure binary and never emit a printable
  banner, so the text-probe engine returned nothing for them. Now:
  - **SMB (445/139)** — an SMB2 NEGOTIATE reports the top dialect
    (2.0.2 → 3.1.1), and an SMBv1 SESSION SETUP carrying an NTLMSSP
    NEGOTIATE (delegated to `smb_deep`, pre-auth, **no credentials**)
    harvests the OS build, NetBIOS host and workgroup/domain.
  - **MSRPC (135)** — a DCE/RPC BIND to the endpoint-mapper interface;
    a BIND_ACK/BIND_NAK confirms "Microsoft Windows RPC".
  - **VMware Authentication Daemon (902)** — recognised from its `220`
    text greeting via a new `service_probe` signature.
- **Secondary OS-probe suite (`tcp_probe_suite.rs`).** nmap's T2–T7 probes
  (NULL/Xmas-ish/ACK to open ports, SYN/ACK/FIN to closed ports, each with
  its own window and DF setting), the ECN probe, an ICMP echo (IE) and a
  UDP U1 probe to a closed port. Built on an IPv4 **Layer3** channel so the
  reply's TTL and DF bit are captured (which the Layer4 T1 path could not) —
  this also gives `-O` a multi-probe TTL **mode** that is far steadier than a
  single ping, feeding `os_db::match_os` a better initial TTL. Surfaces an
  nmap-style diagnostic block (`T2(R=N) T5(R=Y TTL=64 W=0 F=AR) …`) and
  behavioural notes (ECN negotiated, closed-port RST, UDP unreachable) on
  `-O`. Experimental: unvalidated on the lab and can be perturbed by the
  scanning host's own kernel emitting RSTs — treat as best-effort until
  Kali-root validated.
- Guide (`src/guide.rs`) updated for both under SERVICE & OS DETECTION.
- New unit tests: SMB2/DCE-RPC packet framing + response parsing, probe-table
  shape, TCP-flag notation, IPv4/TCP packet building, TTL-mode selection and
  diagnostic rendering. Full suite green.

### Notes / validation
- SMB and MSRPC probes are ordinary TCP and run without privileges — test
  with `rustymap -sV -p 135,445 <host>`.
- The T2–T7/ECN/IE/U1 suite requires `sudo`/Administrator + a raw-capable
  driver (Npcap on Windows) and only fires under `-O` when the T1 SYN already
  got a reply; validate with `sudo rustymap -O -v <host>` and compare the
  diagnostic block against `nmap -O`.

## [0.70.0] - 2026-09-26

Deepens OS detection toward nmap parity: a built-in signature database and
ISN sequence-prediction. Raw sockets + open port (root); validated on Kali.

### Added
- **Built-in OS fingerprint DB — top 100 signatures (`os_db.rs`).** Extracted
  from the upstream `nmap-os-db` (Linux, Windows, macOS/iOS, *BSD, Cisco,
  and common devices), keyed on the fields a single SYN/ACK exposes:
  initial TTL, window size, window-scale shift, timestamp/SACK presence.
  `match_os()` scores an observed signature against all 100 and returns the
  best matches with a 0–100 confidence, so `-O` now reports a specific
  **OS + version** ("Linux 5.X", "Windows 10", "FreeBSD 13.X") instead of
  just a family, with runner-up matches surfaced as a hint. Partial nmap-os-db
  parity (bug 5.B) — matches on the SYN/ACK-observable subset, not the full
  16-test signature.
- **ISN sequence-prediction (`tcp_fp::probe_isn_class`).** Sends several SYN
  probes, samples the SYN/ACK initial sequence numbers and classifies the
  increments (constant / small-increment / time-dependent / randomized) —
  nmap's "TCP Sequence Prediction". Surfaced on the `-O` line.
- OS classification now uses the **real (ping) TTL** rather than the
  TCP-capture path's unavailable TTL, fixing family selection.
- 512/512 tests pass (`match_os` and `analyze_isn` unit-tested).

### Still open — the two largest raw-socket efforts
- **`-sV` binary-protocol probe engine (bug B2).** Version detection works
  for text-banner services (SSH/HTTP) but not for MSRPC/135, SMB/445,
  VMware-auth/902, which need protocol-specific probes.
- **Full secondary probe suite (T2–T7 / ECN / ICMP IE / UDP U1).** Only the
  T1 SYN and the SEQ/ISN probes are implemented; the remaining probes and
  full nmap-os-db 16-test scoring would close the last OS-detection gap
  (exact device ID like "VirtualBox NAT"). Both need lab (root) validation.

## [0.69.3] - 2026-09-26

Tackles the last big Tier-2 item — **OS fingerprinting beyond TTL** (bug
B6 / #20–22). Needs raw sockets + an open port (root); validated on Kali.

- **`-O` now classifies from the full SYN/ACK stack signature, not just the
  TTL.** `tcp_fp` already captured the window size, TCP option order,
  window-scale value, timestamp/SACK presence and DF bit from the SYN/ACK
  (nmap's T1 probe) — but the OS guess still came from the TTL alone, so
  Linux, macOS/BSD and appliances all collapsed to "Linux/Unix" and
  TTL-255 hosts were mislabelled. New `tcp_fp::classify_stack()` maps the
  signature to an OS:
  - initial TTL 128 + WS 8 + SACK → Windows 10/11 / Server 2016+
  - initial TTL 64 + timestamp + WS 7 → Linux (with a kernel-era hint from
    the window size), WS 6 → macOS/FreeBSD, no timestamp → embedded/appliance
  - initial TTL 255 → network device / router / Solaris-AIX (no longer
    mislabelled as a desktop OS)

  The stack classification replaces the TTL family guess when it is at
  least as confident, and raises confidence to 60–88%.
- 507/507 tests pass (`classify_stack` unit-tested for Linux/macOS/Windows/gear).

### Scope / still open
This is a real step past TTL-only but **not full nmap parity**: no ISN
sequence-prediction, no T2–T7/ICMP/UDP secondary probes, and no matching
against the ~6100-signature `nmap-os-db` (wiring that in — bug 5.B — needs
nmap's fingerprint scoring algorithm). So `-O` gives OS family + a rough
version bracket, not nmap's exact "Linux 5.0–6.2 (95%)" / specific-device
identification. The `-sV` binary-protocol probe engine (B2) also remains.

## [0.69.2] - 2026-09-26

Bug fixes from the full v0.69.1 lab validation (57 tests, 85% pass, all
regressions held). Closes the five low/medium bugs found.

- **B1 — UDP `--top-ports` used the TCP ranking.** A UDP scan with
  `--top-ports N` scanned the TCP top-N, missing the common UDP services
  (tftp/69, ntp/123, snmp/161, dhcp/67, isakmp/500, upnp/1900). Added a
  separate `top_udp()` list from the nmap-services UDP frequency ranking;
  UDP scans (and the default port set under `-sU`) now use it.
- **B4 — default port set was a sequential 1-1000.** Without `-p` we swept
  ports 1-1000 in order, missing high-frequency ports above 1024 that nmap
  includes (5357/wsdapi, 9080). The default is now the nmap-style top-1000
  **by frequency** (TCP or UDP), matching nmap's default.
- **B7 — `--origin-discovery` reported 127.0.0.1 as HIGH-confidence origin.**
  Cloudflare sinkholes non-existent subdomains to 127.0.0.1, which piled up
  as an 18-source "origin". Loopback/unspecified/link-local/multicast/
  broadcast are now filtered before scoring (private RFC1918 IPs are kept —
  a leaked internal address is a real finding).
- **B3 — `--cloud-fingerprint` missed Akamai.** Added the 23.192.0.0/11,
  23.0.0.0/12, 96.x Akamai ranges and a `.akamaitechnologies.com` PTR rule.
  Verified: `akamai.com` now → Akamai (by PTR and IP range).
- **B5 — two ECDSA-CBC cipher suites missing from `--ssl-enum`.** Added
  `ECDHE_ECDSA_AES_128/256_CBC_SHA` (0xC009/0xC00A) and the SHA384 variant
  to the enumeration candidate list.
- 505/505 tests pass.

### Not fixed here — the two big items
- **B2 (`-sV` depth).** Version detection **works** for text-banner services
  (SSH, HTTP — verified `github:22` → a version string), but does not cover
  binary protocols with no plaintext banner (MSRPC/135, SMB/445,
  VMware-auth/902) which need protocol-specific probes, and banner parsing
  is still crude. Real fix = a probe-execution engine (like nmap's
  service-probes). Dedicated effort.
- **B6 (OS fingerprinting).** Still TTL-only; real TCP/IP stack
  fingerprinting is the last big Tier-2 item.

## [0.69.1] - 2026-09-25

Two more Tier-3 lab items. Both use raw sockets and are validated on the
Kali (root) lab; from the Windows dev box they compile and fail closed to
the previous behaviour.

- **RST-only remote hosts wrongly "down" (lab bug 0.D).** Default discovery
  was TCP-connect ping only, so a host that answers ICMP but not on any of
  the probe ports (or RSTs on a port outside the probe set) was missed.
  Added an ICMP-echo fallback: IPv4 targets the TCP ping didn't confirm are
  re-probed with an echo request before being declared down. Needs raw
  sockets (root/Npcap); when unavailable it fails closed and the TCP result
  stands.
- **Traceroute all-`*` through firewalls (lab bug 1.C).** `--traceroute`
  now runs an nmap-style TCP trace to an open port on Unix
  (`traceroute -T -p <port>`), which traverses firewalls that drop the
  ICMP/UDP probes the default mode uses. The port is chosen from the host's
  open ports (443/80/22 preferred); with no open port it falls back to the
  default probe. Windows `tracert` stays ICMP-only.
- 503/503 tests pass.

## [0.69.0] - 2026-09-25

Tier-2/Tier-3 work from the lab comparison. Ships the two items that could
be built and validated from here; the remaining ones need raw sockets and
real-target lab validation (see below).

### Added / improved
- **Full TLS cipher-suite enumeration (Tier 2, lab bug #26/#27).** `--ssl-enum`
  previously showed only the single suite rustls negotiated per version
  (2 ciphers vs nmap's 17+). New `tls_cipher_enum` module does sslscan-style
  protocol-level enumeration: it offers candidate suites in a hand-crafted
  ClientHello, reads the server's pick from the ServerHello, removes it and
  repeats — enumerating the full accepted set, **including weak suites
  rustls will not negotiate** (3DES/SWEET32, RC4, CBC, export). Each is
  flagged `⚠ weak`, weak suites raise a compliance finding, and the summary
  reports `N ciphers (⚠M weak)`. Verified against google:443 (10 suites, 5
  weak incl. 3DES). TLS 1.3 suite still comes from the rustls probe.
- **Cloud/CDN detection by IP range (Tier 3, lab bug 4.A).** `--cloud-fingerprint`
  matched only CNAME/PTR suffixes, so apex domains fronted by a plain A
  record in a provider's IP space went unidentified. Added the well-known
  published edge ranges for Cloudflare, Google, AWS CloudFront, Fastly and
  Akamai, matched against the resolved A/AAAA records. Verified:
  `google.com` → Google, `cloudflare.com` → Cloudflare.
- 503/503 tests pass.

### Still open — need raw sockets + Kali (root) lab validation
These can't be implemented safely from the Windows dev box (no raw-socket
testing), so they're deferred rather than shipped untested:
- **OS fingerprinting** via real TCP/IP stack analysis (SYN-ACK window, MSS,
  options ordering, DF) + wiring `--nmap-os-db` (Tier 2, bugs #20–22/5.B).
- **RST-only remote host discovery** (0.D) — ICMP echo / TCP-ACK probe
  fallback in the default discovery path.
- **TCP-based traceroute** (1.C) instead of ICMP-only.
- **nmap-service-probes parser** coverage (5.C).

## [0.68.3] - 2026-09-25

Third lab-report wave. Closes the tractable Tier-1/Tier-3 bugs; the two
Tier-2 architectural items (real TCP-stack OS fingerprinting, full SSL
cipher enumeration) plus a few probe/data-heavy items are called out as
remaining work below — they need packet-level implementation and varied
real-target validation, not a rushed one-commit change.

### Fixed
- **CVE version-range false positives (lab bug 2.B).** `--cve-for` /
  correlation matched a wildcard-version CPE against *every* version of a
  product — e.g. CVE-2024-6387 (regreSSHion, affects OpenSSH 8.5–<9.8) was
  reported for OpenSSH 6.6.1. The NVD `versionStart/End Including/Excluding`
  bounds are now captured during sync and enforced at match time.
  **Re-run `rustymap --update-cve-db`** to populate the ranges (old caches
  fall back to the previous behaviour until re-synced).
- **`-n` with a hostname errored out (lab bug 3.4).** `-n`/`--no-dns` now
  only suppresses *reverse* DNS; command-line hostnames are still forward-
  resolved (via the system resolver), matching nmap. `rustymap -n
  scanme.nmap.org` scans instead of failing "DNS disabled".
- **`--http-methods` over-flagged rejected methods (lab bug 4.C).** A PUT
  that came back 405/403/422 was labelled `critical`. Severity is now
  contextual: a method's inherent risk only applies when the server
  actually *accepts* it; refused/inconclusive answers are `info`.
- **UDP ports were labelled `/tcp` and states were hidden (lab bug 1.A).**
  UDP scans now print `/udp`, and per-port UDP states (open / open|filtered
  / closed) are shown individually or collapsed via the 0.68.2 "Not shown"
  path instead of a bare summary count.
- **Confusing `NOT_TLS` label (lab bug 5.D).** The CCS-injection check now
  prints `n/a (port not TLS)` instead of the verdict-looking `NOT_TLS`.
- Removed dead `arp_discover` wrapper (superseded by `arp_discover_timed`).
- 501/501 tests pass; core commands smoke-tested.

### Still open (dedicated follow-ups, not in this release)
- **OS fingerprinting** is still TTL-only — real TCP/IP stack
  fingerprinting (ISN, window, options, DF, T1–T7) and using `--nmap-os-db`
  is a substantial effort (Tier 2).
- **SSL cipher enumeration** still shows the negotiated cipher only; full
  per-suite enumeration (+ SWEET32/3DES warnings) is Tier 2.
- **Discovery of RST-only remote hosts (0.D)** needs an ICMP/ACK probe
  fallback (raw sockets) validated against varied lab targets.
- `--cloud-fingerprint` for Google/Cloudflare needs IP-range data (4.A);
  `nmap-service-probes` parser coverage (5.C); TCP traceroute (1.C).

## [0.68.2] - 2026-09-25

Reliability fixes from the second v0.68.1 vs nmap 7.99 lab comparison —
targeting the "affidabilità 4/10" cluster (port-state coverage).

- **Closed/filtered ports were invisible (lab bug 0.A).** The scanner only
  kept open ports unless `-vv` was set, so a default scan of a host with 13
  ports showed 3 (open) and silently dropped the other 10, and an
  all-closed/all-filtered host printed "no probed ports yielded a state".
  Non-open results are now retained by default and the report collapses
  them nmap-style: open ports are always listed, and closed/filtered are
  either listed individually (with `-v`, or when there are ≤25) or summed
  into a `Not shown: N (… closed, … filtered)` line. `--open` still
  suppresses them entirely.
- **Loopback wrongly reported "host seems down" (lab bug 0.C).** Scanning
  `127.0.0.1` on a host with no service on the discovery probe ports (a
  fresh Kali) failed discovery. Loopback is now always treated as up, the
  same localhost shortcut nmap has.
- **"Network Distance: 0 hops (directly connected)" on remote hosts (lab
  bug 5.A).** When a remote host's observed TTL happened to equal a
  standard initial value (64/128/255), the hop count came out 0 and the
  line falsely claimed the host was directly connected. Remote hosts now
  report `Network Distance: unknown (TTL … at an initial-value boundary)`;
  "directly connected" is reserved for genuinely local (loopback/private)
  targets.
- 500/500 tests pass.

## [0.68.1] - 2026-09-25

Bug-fix wave from the first v0.68.0 lab comparison against nmap 7.99
(scanme.nmap.org / github.com, Kali). Addresses the two CRITICAL findings
plus a panic they exposed and the top-ports gap.

- **CRITICAL — remote host discovery reported "0 hosts up" (lab bug #1).**
  A public target (scanme.nmap.org, github.com, …) could match a local
  interface carrying a broad/unusual subnet and be routed into an ARP
  sweep, which of course got no reply, so the host was marked down and
  nothing was scanned without `-Pn`. ARP is now restricted to genuinely
  on-link targets (RFC1918 private, RFC3927 link-local, RFC6598 CGNAT) at
  the single chokepoint both the LAN check and the sweep pass through —
  matching nmap, which only ARP-scans local-net targets. Public IPs go
  via the gateway and straight to TCP-ping discovery. (Subsumes the
  earlier loopback guard: localhost is non-private too.)
- **Panic on remote scans, exposed by the fix above.** Once discovery
  worked, HTTP scripts finally ran against live web ports and crashed:
  `Cannot drop a runtime in a context where blocking is not allowed`. The
  script engines use `reqwest::blocking`, which created and dropped its
  own runtime inside our async runtime. The script-findings phase now runs
  on a blocking thread via `spawn_blocking`, the canonical fix.
- **CRITICAL — reported scan time excluded post-scan work (lab bug #2).**
  The "RustyMap done: scanned in X" line was printed before CVE
  correlation and script findings, so their (sometimes slow, network-
  bound) time was not counted, making the number misleading against
  wall-clock. The summary now prints LAST, after those phases, nmap-style,
  and the same total feeds the DB record and every report writer, so
  console and file outputs agree.
- **top-ports missed high-frequency high ports (lab bug #3).** `--top-ports
  N` above ~200 fell back to a numeric 1-1024 sweep, so ports like 9929
  and 31337 — which are in nmap's top-1000 (ranks ~923/929) but sit above
  1024 — were never scanned. Replaced with the real 1000-port
  nmap-services frequency ranking, so `--top-ports N` now matches nmap.
- 500/500 tests pass.

## [0.68.0] - 2026-09-24

Fase 27 kickoff — richer-than-nmap scan output, a host-discovery
optimization, and a localhost-scan hang fix. (The Criterion bench harness
and `PERFORMANCE.md` are the remainder of Fase 27, still to come.)

### Output detail — now exceeds nmap's default report
- **Per-port RTT column** (shown at `-v`). nmap does not print per-port
  round-trip times at all; RustyMap now surfaces the RTT it was already
  measuring (previously captured then discarded as dead code).
- **Accurate host latency.** The "Host is up" line now reports the
  fastest real probe RTT instead of the scan wall-clock, which was
  inflated by filtered-port timeouts (localhost went from a bogus
  "1.504s latency" to a true "0.000292s"). Sub-millisecond latencies
  print at 6-decimal precision like nmap.
- **MAC Address line with OUI vendor** on LAN scans. The ARP-discovered
  MAC is finally plumbed into the host result — it used to be discovered
  and then dropped (the "real MAC plumbing happens later" TODO), so the
  device classifier always saw `None`. Now it feeds both the MAC line
  and device classification.
- **Network Distance** (hop count) derived from the fingerprinted
  TTL/hop-limit, the way nmap reports it.
- **Raw service banner** printed at `-vv` — the actual bytes matched on,
  more transparent than nmap's cooked service line.
- **"Service Info:" rollup** line summarising OS, device class, and every
  distinct product detected across the open ports.
- Port-table columns are assembled dynamically (REASON/RTT slot in
  cleanly) and state colouring no longer throws off column alignment.

### Performance
- **Host discovery short-circuits.** `tcp_ping` probed 10 high-value
  ports concurrently but then `collect()`ed *all* results before
  deciding — so a host proven up by an open port in 1 ms was still held
  hostage by 9 filtered ports resolving only at the full timeout. It now
  streams with `.any()` and returns on the first positive probe, bounding
  per-host discovery latency by the fastest reply instead of the slowest
  timeout. Compounds across a `/24` sweep.

### Fixes
- **Localhost scan hung for minutes.** `127.0.0.1` was matched by the
  Npcap loopback adapter's `127.0.0.0/8` and driven into an ARP sweep
  that could never get a reply and blocked well past its deadline (Npcap
  ignores `read_timeout` on an idle adapter). ARP now refuses loopback /
  unspecified / broadcast targets at the single chokepoint both the LAN
  check and the sweep pass through. A localhost scan that previously hung
  >4 minutes now completes in ~0.03s. Regression tests added.

- 497/497 tests pass.

## [0.67.6] - 2026-09-24
- **Root cause found: the `[KEV]` badge was never broken.** v0.67.3–0.67.5
  chased a missing `[KEV]` badge on `CVE-2024-6387` (regreSSHion) under
  the assumption that it is a CISA KEV entry. It is not. Verified against
  the live CISA KEV feed: **1721 entries, zero OpenSSH CVEs, no
  CVE-2024-6387.** regreSSHion never entered KEV because there was no
  confirmed in-the-wild exploitation (the exploit is a hard-to-win race).
  A missing badge on it is *correct output*, not a bug. The sync → save →
  load → lookup pipeline is healthy; the diagnostic premise was wrong.
- **Fix — the wrong assumption was baked into the code.** The
  `--inspect-exploit-cache` reference probe hardcoded
  `CVE-2024-6387 (regreSSHion, known KEV)` as its "known KEV" anchor, so
  every diagnostic run kept re-confirming a false hypothesis. Replaced
  with `CVE-2021-44228` (Log4Shell), a permanent CISA KEV entry, and
  reworded the output: if the anchor shows `kev:true` and the probed CVE
  doesn't, the pipeline is healthy and the probed CVE simply isn't
  KEV-listed.
- **Fix — hardcoded cache path in diagnostic.** `--inspect-exploit-cache`
  printed a literal `~/.cache/rustymap/exploit_refs.json`, which is only
  correct when `dirs_cache_dir()` takes the `HOME/.cache` branch. It
  resolves elsewhere under `XDG_CACHE_HOME` or the `LOCALAPPDATA`
  fallback. Now prints the actual resolved `exploit_refs::cache_path()`
  so the operator always looks in the real location.
- **Guide sync.** `--inspect-exploit-cache` (added in v0.67.5) was missing
  from `--guide`; added it next to the other exploit-refs diagnostics,
  documenting the Log4Shell KEV anchor.
- **LAB_VALIDATION.md.** Logged the finding and added a KEV-badge
  validation task that anchors on Log4Shell, so this thread stays closed.
- 495/495 tests pass.

## [0.67.5] - 2026-05-22
- **New diagnostic flag — `--inspect-exploit-cache CVE-XXXX-NNNN`.**
  v0.67.4 sync said "1602 CISA KEV CVEs flagged" but --cve-for
  still showed no [KEV] badge on CVE-2024-6387. Without poking
  the on-disk JSON manually we can't tell whether the entry was
  saved with kev:true, whether the load() path is reading the
  right file, or whether the CVE id is stored under a slightly
  different key (e.g. case / whitespace).
  - Prints catalog summary: total CVEs / KEV count / ExploitDB /
    Metasploit / Nuclei counts.
  - Prints the JSON entry for the requested CVE id (uppercased
    automatically).
  - If the user passed a different id, ALSO prints CVE-2024-6387
    as a sanity reference (we know that's in CISA KEV).
  - Helps localise where the badge pipeline drops: in the sync,
    on disk, or in the lookup at print-time.
- 495/495 tests pass.

## [0.67.4] - 2026-05-22
- **Diagnostic — `--update-exploit-refs` silently produced 0 KEV
  flags.** Lab on v0.67.3: `--cve-for "OpenSSH 7.4p1"` finally got
  ExploitDB hits (catalog populated) but still no [KEV] badge on
  CVE-2024-6387 (regreSSHion) despite CISA listing it in KEV.
  Root cause: the KEV-fetch chain `client.get(KEV_URL).send().and_
  then(|r| r.text())` swallows every error class — HTTP non-2xx,
  body-read failure, JSON parse failure — and produces zero KEV
  entries silently. The same URL works fine on the build machine
  (1602 KEV entries), so the failure mode is environment-specific
  (TLS handshake, user-agent block, transient outage). Fix:
  - Explicit `match` on each step (`send` → `status` → `text` →
    `serde_json::from_str`) with named diagnostic prints for each
    failure path.
  - Verbose summary line "[exploit-refs]   CISA KEV: N CVEs
    flagged" so the operator sees the count.
  - Tells the user exactly what to do (network, parse, status).
- 495/495 tests pass.

## [0.67.3] - 2026-05-21
- **Bugfix — `[KEV]` badge missing on CVEs that ARE in CISA KEV.**
  v0.67.0 set `kev=true` from NVD's `cisaExploitAdd` field, but
  that field is sparsely populated on historical CVEs (e.g. lab
  found `CVE-2024-6387` regreSSHion + `CVE-2023-38408` ssh-agent
  PKCS#11 path traversal returning HIGH/CRITICAL but with no [KEV]
  badge even though both are in the CISA catalog). The CISA KEV
  JSON we sync separately via `--update-exploit-refs` is the
  authoritative source. Fix: `version_cve_match::print_match` and
  `lookup` now OR the NVD-derived `kev` flag with a lookup against
  the local `exploit_refs` catalog. Reorder also runs on the OR'd
  value so true-KEV entries float to the top regardless of CVSS.
  Run `rustymap --update-exploit-refs` after upgrade if you
  haven't yet.
- 495/495 tests pass, release clean.

## [0.67.2] - 2026-05-21
- **Bugfix — `--cve-for "OpenSSH 7.4p1"` returned 0 entries.** Even
  with a fully-populated NVD cache (352k entries), the CPE matcher
  missed every OpenSSH CVE because NVD's canonical OpenSSH CPE is
  `cpe:2.3:a:openbsd:openssh:7.4:p1:*:*:*:*:*:*` — version="7.4",
  update="p1" as SEPARATE fields. The v0.67.0 `cpe_string_matches`
  only checked the version field (parts[5]) and ignored the update
  field (parts[6]). Fix: when the CPE's update field is non-wildcard,
  the matcher now compares the target against `cpe_version+cpe_update`
  (combined). When the update is `*`/`-`, it falls back to numeric-
  prefix match so a banner of "7.4" still matches the wildcard-
  update CPE row.
- New tests:
  - `cpe_string_matches_split_version_and_update` — covers the
    canonical OpenSSH NVD CPE shape end-to-end.
  - `cpe_string_matches_wildcard_update_accepts_prefix` — covers
    the `version="7.4" update="*"` shape and asserts 7.4 / 7.4p1 /
    7.4p9 all match but 7.5 doesn't.
  - `split_head_tail_extracts_alpha_tag` — covers the new helper
    for numeric-prefix / alpha-tail split with 7.4p1, 1.3.5e,
    1.0rc1, 2.4.59.
- 495/495 tests pass, release clean.

## [0.67.1] - 2026-05-21
- **Bugfix — `--update-cve-db` returned 404 from NVD API.** The
  sync URL passed only `pubStartDate`, but NVD JSON 2.0 rejects
  bounded queries without both `pubStartDate` AND `pubEndDate`
  together (max 120-day range). 5-year window therefore wasn't
  even reachable through one request. Fixes:
  - Drop the bad date filter entirely; walk the full dataset.
  - Honor `NVD_API_KEY` env var (50 req/30s rate limit, ~0.7s
    inter-page pacing) when set. Without a key: 5 req/30s,
    ~6.5s pacing — full first sync ≈ 13 minutes.
  - Error message on non-2xx now includes the actual URL, the
    response-body snippet, and a pointer to the free key signup
    page.
  - Verbose mode prints "inserted N so far · M total to fetch"
    per page so the operator sees progress on the long walk.
- 492/492 tests still pass, release clean.

## [0.67.0] - 2026-05-21
- **Fase 25 — vuln-intel depth.** No new scan capability — this
  release doubles down on the one area where RustyMap genuinely
  outclasses nmap (integrated CVE/KEV/exploit correlation +
  compliance + MSF bridge). 492/492 tests pass (+16 new), release
  clean.

### `src/cpe_match.rs` — new CPE 2.3 version comparator
The previous `nvd::lookup` did a literal substring match against
the cached CPE strings — fine for clean banners, broken on:
- Distro suffixes (`2.4.59-1ubuntu1` doesn't substring-match a
  vanilla `2.4.59` CPE entry).
- Banner-product → CPE-vendor:product mismatch (`Apache httpd` →
  CPE uses `apache:http_server`, `OpenSSH` → `openbsd:openssh`,
  `Microsoft-IIS` → `microsoft:internet_information_server`).
- Wildcards: CPE rows with `*` or `-` for version were silently
  failing the substring check.

The new module exposes:
- `normalize_version()` — strips `-1ubuntu1`, `+deb11u3`, trailing
  `(Ubuntu)`, distro tails after the first non-pattern dash.
- `product_aliases()` — maps ~25 common banner names to their
  (vendor, product) CPE coordinates.
- `version_compare()` — semver-aware ordering that also handles
  alphanumeric tails (`7.4p1` > `7.4`, `7.4p2` > `7.4p1`).
- `cpe_string_matches(cpe, vendor, product, version)` — parses
  cpe2.3, honors `*` and `-` wildcards on vendor/product/version.
- `cpe_matches_banner()` — best-effort: tries every alias for the
  banner product, falls back to substring-with-normalized-version
  when no alias is registered.
- 14 unit tests including the `version_compare_real_world_vectors`
  battery with 30+ CVE-derived assertions covering OpenSSH, nginx,
  Apache, MySQL/MariaDB, PostgreSQL, Redis, PHP, Tomcat, Exim,
  BIND, ProFTPD, vsftpd, Samba, Postfix, Log4j.

### `nvd::lookup` rewired
- Resolves banner product to CPE aliases up front, queries SQLite
  once per alias, dedupes by CVE id.
- Per-CPE-entry filtering uses `cpe_matches_banner` so wildcard
  rows and distro-tagged versions both land correctly.
- Result set is sorted **KEV-first**, then CVSS, then date — so
  in-the-wild exploitation entries are at the top regardless of
  base score.

### `--cve-for` output enriched
- New columnar layout: `CVE | SEVERITY | CVSS | EXPLOIT | DESC`.
- KEV hits get an inline `[KEV]` badge prefixing the CVE id.
- EXPLOIT column shows `ExploitDB×N · Metasploit×N · Nuclei×N`
  pulled from the existing `exploit_refs` cache.
- Footer line summarises KEV count with patch-priority pointer.

### MSF auto-suggest enrichment (`msf_suggest::print_suggestions`)
- Every suggested module now emits a copy-pasteable
  `rustymap --msf-fire ... --msf-fire-confirm --msf-fire-opt
  RHOSTS=<finding-host>` line. Exploit-class modules also get
  `--msf-fire-exploits` because plain `--msf-fire` refuses
  exploits otherwise. `$MSF_URL` / `$MSF_TOKEN` are env-var
  placeholders to keep secrets out of the suggestion.
- 2 new tests on `build_fire_line`.

### Compliance remediation (`compliance::remediation_for_kind`)
- New lookup maps every finding kind (`tls_protocol_legacy`,
  `ssh_weak_kex`, `rdp_no_nla`, `smb_v1`, …) to a one-line
  remediation. The fix is a property of the *finding kind*,
  not the framework — PCI 8.3.1 and NIST IA-5 both fail on
  `ssh_weak_kex` with the same answer, so we keep the text in
  one place instead of duplicating it across 50 Control
  entries.
- `print_report` emits a `fix:` line per unique finding kind in
  each failed control's evidence.
- `write_markdown` does the same in a `- **Fix (kind):** …`
  bullet so the generated MD report is useful as-is to hand to
  the team owning remediation.
- Covered kinds: TLS (legacy/weak-cipher/classic-vuln/no-modern),
  SMB (v1, no-signing), SSH (KEX/cipher/MAC), RDP (no-NLA), SMTP
  (STARTTLS-missing, clear-creds), OWASP (XSS/SQLi/redirect/SSRF),
  CVE-critical, port-exposure, cloud (IMDSv1, IAM-role, bucket-
  public), mobile (hardcoded secret, ATS disabled, low-TLS,
  cleartext).

### Notes
- No CLI surface changes — every existing flag works the same;
  output is just denser and more useful.
- No new dependencies. Build time unchanged.

## [0.66.7] - 2026-05-21
- **BUG-09 — `--all-ports` returned 0 open ports.** Root cause:
  v0.66.3's auto-bump to 3× parallel (1500 at default
  --max-parallel=500) tripped Linux's default soft RLIMIT_NOFILE
  of 1024. Each in-flight TCP connect() syscall holds a fd, so
  with 1500 concurrent we got an EMFILE storm and every port
  got classified as Filtered → zero open ports reported on a
  host the user knew had ten open. Fixes:
  - Scaled the auto-bump down to 2× (1000) — still halves
    wall-clock vs the old pre-v0.66.3 default, but stays under
    typical ulimits.
  - New `fd_safe_cap()` helper queries RLIMIT_NOFILE at runtime,
    tries `setrlimit` to raise soft→hard (allowed without root),
    then caps the parallel value at `soft - 64` so stdin/stdout/
    log/network metadata fds aren't crowded out. On Windows it's
    a no-op (different fd model). Applied unconditionally to
    every `args.parallel()` call site, not just --all-ports — so
    users with hand-set `--max-parallel` larger than their
    ulimit are still safe.
- 476/476 tests pass, release clean.

## [0.66.6] - 2026-05-21
- **Fase 24 — sixth lab-report bundle (5 bugs).** 476/476 tests
  pass (+1 BUG-11 regression test).
- **BUG-11 — `--diff-against` failed on every JSON --oJ produced.**
  Root cause: the baseline parser expected `target.ip` (nested)
  but `json_out::JsonHost` writes `ip` flat at host root, so every
  baseline file generated by the tool itself was unreadable. Fix:
  `BaselineHost` now accepts BOTH shapes — flat `ip` (current
  --oJ output) and legacy `target.ip` (hand-written baselines /
  test fixtures). Added regression test `parses_flat_ip_shape_
  from_oj_output`. The earlier v0.66.4 fix made it surface as
  Err with exit 1 instead of silent — now the actual parse
  succeeds.
- **NEW BUG — `--iR N` always failed with "no targets specified".**
  Root cause: the early-exit check at top of `run()` fired
  before `random_targets::generate()` populated the target list.
  Fix: the check now accepts EITHER a positional target, a
  non-zero `--iR N`, or a `--resume-from` file as a valid
  target source.
- **BUG-24b — `--all-ports` + `-p` silent precedence.**
  Extension of the v0.66.5 mutex warning: now also covers
  the case `--all-ports + -p X,Y` where --all-ports wins and
  -p was silently ignored. User now sees an explicit `[!]`
  warning.
- **BUG-18 — `--smb-deep` exit code on failure.** When ALL
  targets failed (no SMB data captured anywhere), the run now
  exits non-zero with an aggregate error mentioning the count
  and pointing at TCP/445 reachability. Partial-success runs
  (some hosts work, some fail) still exit 0 — those are
  meaningful results.
- **NEW BUG — `--explain` dictionary missing common flags.**
  `--Pn`, `--PR`, `--oN`, `--oG`, `--sV` and many other widely-
  used flags reported as "(flag sconosciuto)". Glossary expanded
  with the missing host-discovery suite (`--Pn`, `--PR`, `--PE`,
  `--PM`, `--PP`, `--PO`, `--PS`, `--PA`, `--PY`, `-sn`), the
  full stealth/SCTP/idle scan-type set, output formats
  (`--oN`, `--oG`, `--oM`), service-detection variants
  (`--version-light`, `--version-all`, `--version-intensity`,
  `--os`, `--no-dns`, `-n`, `--reason`), and the `--iR` /
  `--internet-consent` pair.

## [0.66.5] - 2026-05-20
- **Fase 24 — fifth lab-report bundle.** Critical regression fix
  + SVG corruption fix + four more validation gates. 475/475 tests
  pass, release build clean.
- **BUG-08 (regression) — `active-http-title` Rhai runtime error.**
  v0.66.3's hardened parser used `lo.len` (property access) which
  doesn't exist on Rhai 1.18 strings, causing extract_title to
  return Unit and the next line to crash with "Unknown property
  'len' on type '()'". Switched every length access to the global
  `len(s)` function, added `type_of()` defensive guards. Empty
  titles still strictly suppressed.
- **BUG-22 (critical) — SVG topology output contained Rust source
  code.** Found via lab report: `topology_svg::render` opened a
  raw string literal with `r##"` but closed it with `"#` (one
  hash). Rust skipped the early terminator and extended the
  literal to the next `"##` four lines down, swallowing `let _ =
  writeln!(&mut s,` and friends into the SVG output. Fixed
  delimiters to balanced `r##"..."##`. SVG output is now valid.
- **BUG-06 (re-fix) — ARP latencies still synthetic at ~1.5s.**
  Root cause was deeper than just the RTT field. pnet's
  `datalink::channel(&iface, Default::default())` uses pcap's
  default mmap-ring buffer which batches packets up to 1s before
  delivery — so `rx.next()` returned each ARP reply 1+ second
  after it actually arrived. Set `read_timeout =
  Duration::from_millis(50)` on the channel config so packets
  flush per-arrival instead of batched.
- **BUG-04 (follow-up) — FIN scan all-closed against Windows.**
  Even with the v0.66.3 fix keeping Closed ports visible, Windows
  RSTs FIN/NULL/Xmas probes per RFC 793 violation so every port
  comes back Closed and the user can't distinguish "no open
  ports" from "wrong scan strategy for this target". Now: when
  the breakdown is all-Closed on FIN/NULL/Xmas, emit a hint
  pointing the user at --sS or --sT.
- **BUG-23 — `-t 6` silently clamped.** Added clap
  `range(0..=5)` so out-of-range timing levels fail at parse time
  with a clear message.
- **BUG-25 — `--top-ports` + `-p` silent precedence.** When the
  user combines port-selection flags, the previous silent
  precedence (–F > –top-ports > –p) meant `-p` was effectively
  ignored. Now emits an explicit `[!]` warning naming which flag
  is taking effect and which were dropped.
- **BUG-24 — `--top-ports` + `--all-ports` mutex.** Same
  treatment in the same warning block. `--top-ports` wins and the
  user is told.
- **BUG-26 — `0.0.0.0/0` blocked silently.** New CIDR pre-check
  in `target::expand_one` refuses any IPv4 prefix <12 (>1M
  hosts) outright with a pointer to `--iR` for internet-scale
  random sampling. Same rationale as the existing IPv6 /112 cap.
- 475/475 tests still pass. Release build clean.

## [0.66.4] - 2026-05-20
- **Fase 24 — fourth lab-report bundle (12 bugs).** Single drop.
  475/475 tests pass (+2 BUG-10 regression tests), release clean.
- **BUG-10 (critical) — `--oJ` / `--oG` regression test.** The JSON
  output path was visibly correct on Windows (couldn't reproduce
  the Linux empty-array). Added explicit regression tests in
  `json_out::tests` that assert every Open port from `HostResult`
  appears in the serialized JSON. If the Linux failure recurs on
  v0.66.4, please report with the exact `--script-list` /
  `--script-catalog` JSON to localize.
- **BUG-11 — `--diff-against` silent exit 0 on parse failure.**
  Now propagates the error so the process exits non-zero. Output
  pipelines see the failure.
- **BUG-12 — `--version-intensity 10` / `--delay-jitter 150`
  silently broken.** Added clap `value_parser!(u8).range(0..=9)`
  and `range(0..=100)` respectively. Out-of-range values now fail
  at parse time with a clear "X is not in 0..=9" message.
- **BUG-13 — `999.999.999.999` silently resolved to `127.0.0.1`.**
  Pre-check in `target::expand_one`: any 4-dotted-numeric spec
  that fails IpAddr parse is rejected explicitly with "octets
  must be 0-255". DNS fallback is bypassed for these.
- **BUG-14 — `--explain last` returned an empty command.**
  `history::load(1)` had an off-by-one in the slice math
  (`split_off(len)` always returned empty for last_n=1). Fixed
  formula: `split_off(len - min(last_n, len))`.
- **BUG-15 — `--evasion invalid_preset` silently accepted on
  -sT.** The validation lived inside `build_evasion_config`
  which is only called by raw scans, so connect-scan never
  validated. Now a pre-flight check rejects unknown preset names
  at top of main with the valid set listed.
- **BUG-16 — OS fingerprint over-classified TTL≥128 as Cisco.**
  TTL=255 is the default for Solaris, FreeBSD, AIX, many embedded
  Linux boxes, and IoT firmware — not just Cisco. Re-labeled the
  TTL≥128 branch as "Network device or Unix-like (TTL≥128)" and
  dropped its confidence from 50% to 30% so port-mix / banner
  signals dominate the final classification.
- **BUG-17 — Output path validated post-scan.** New pre-flight
  loop at startup verifies every `-oN / -oG / -oJ / -oX / -oH /
  -oM / -oP` path's parent directory exists. Saves a few minutes
  of scan when the path is wrong.
- **BUG-18 — `--smb-deep` raw error messages.** Wraps each
  per-target IO error with host:port context + human-readable
  hint ("timed out → filtered", "eof → server closed", "reset →
  RST", "refused → TCP/445 refused").
- **BUG-19 — `-p abc` Rust internal error.** `ports::parse_ports`
  now wraps every `parse::<u32>()` failure with "invalid port
  '<token>' in -p/--ports '<spec>': expected …" plus the format
  reminder.
- **BUG-20 — Severity casing JSON vs display.** `Severity` enum
  now derives `#[serde(rename_all = "lowercase")]` so JSON exports
  match display labels. `--script-list` SEV column widened to
  show full "critical" / "medium" instead of truncated "crit" /
  "med". Output is consistent for downstream parsers.
- **BUG-21 — `--top-ports 70000` silently clamped.** `top_ports`
  field type changed to `Option<u32>` with `range(1..=65535)`
  validator. Out-of-range now fails at parse with a clear
  message.

## [0.66.3] - 2026-05-20
- **Fase 24 — third lab-report bundle (9 bugs).** All single-drop.
- **BUG-01 — `default-cred-likely` false positive Tomcat on lighttpd
  port 8080.** Script triggered on port alone, ignoring `--sV`
  banner. Now: when service is identified, the 8080 hint only fires
  if banner mentions tomcat/coyote/jboss/wildfly. nginx/lighttpd/
  apache/iis/caddy/openresty banners short-circuit it.
- **BUG-02 — CVE correlator marked HIGH when version unknown.**
  Now: hits where version is empty AND the CVE entry has no
  version_regex (matched on product alone) get `unconfirmed: true`,
  the severity is downgraded (critical→medium, high→low,
  medium→info, low→info), and the line gets a "(unconfirmed —
  version unknown)" suffix.
- **BUG-03 — `--sS` no auto-ARP for LAN-local Windows hosts.** Was:
  ARP only ran when `--PR` was explicit, so Windows boxes that drop
  ICMP came back "Host seems down" even when right next to us. Fix:
  if any target is on the same broadcast domain AND no other
  discovery flag was set, ARP runs automatically. ARP-alive hosts
  + TCP discovery results for non-LAN hosts are merged.
- **BUG-04 — FIN/NULL/Xmas scan: "closed or filtered (0 filtered)".**
  raw_scan was throwing away Closed ports for stealth scans, leaving
  host.ports empty and the summary line mathematically nonsensical.
  Fix: keep all states for stealth scans, since the *distinction*
  between Closed (RST received) and Filtered (no reply) is the
  whole reason to run those scans. SYN scan still drops Closed to
  avoid spam.
- **BUG-05 — `--sA` ACK scan didn't separate filtered vs unfiltered.**
  The output's "all closed or filtered (N filtered)" was the only
  signal — defeating the main use case of ACK scan (firewall rule
  mapping). Fix: when zero ports are open, print an explicit state
  breakdown: "No open ports. State breakdown: 2 unfiltered, 3
  filtered." Unfiltered count is now visible.
- **BUG-06 — ARP latencies all ≈ discovery timeout.** host.elapsed
  was scan wall-clock time, not RTT. Added `arp_discover_timed`
  that records each reply's actual RTT. Post-scan, host.elapsed
  is overwritten with the ARP RTT for any host that came in via
  ARP. Output's "Host is up (Xs latency)" now reflects real ARP
  RTT (sub-ms on a healthy LAN) instead of the 1.5s timeout.
- **BUG-07 — 32 built-in scripts had no metadata.** `--script-list`
  showed category="-", severity="-", tags="" for them, so
  `--script-category` / `--script-severity` filters were useless.
  Fix: backfilled `// @name: / @description: / @category: /
  @severity: / @tags:` block on all 32 scripts. ALSO fixed 13 of
  my own v0.65 NSE-port scripts that used `@key value` (no colon)
  syntax which the parser silently ignored — converted to the
  canonical `@key: value` form. All built-in scripts now have
  proper metadata.
- **BUG-08 — `active-http-title` always empty title reported.**
  Original script had a guard against empty titles but a quirk in
  the parser still emitted the empty line in some cases. Hardened:
  primary `<title …>…</title>` extraction now handles attributes
  on the tag, plus a fallback to `<meta property="og:title">` for
  JS-rendered SPAs. Strict guard — empty titles are NEVER pushed.
  Truncated to 200 chars to avoid log spam.
- **BUG-09 — `--all-ports` lento (198s su LAN).** Default parallel
  pool was 500 for T3 — at 1.5s connect timeout and ~80% filtered
  ports on a firewalled host, the math is 65535/500 × 1.5 ≈ 198s.
  Fix: when `--all-ports` (or `-p -`) is set at T3+, the parallel
  pool auto-bumps to 3× `max_parallel` (default 1500). Cuts batch
  count from 131 to ~44 → expected ~70s instead of 198s. User can
  still override with `--max-parallel`. Lower timing levels (T0-T2)
  stay conservative. Fase 27 will do the real perf bench.
- 473/473 tests still pass. Release build clean.

## [0.66.2] - 2026-05-19
- **Fase 24 — lab-report patch bundle.** Fifteen bugs found across
  the user's first two lab validation runs, all fixed in a single
  drop.
- **Bug #3 — `--oA` silently fails when combined with a probe-only
  mode** (vuln-ssl-*, brute-*, msf-*, broadcast probes, etc.). Root
  cause: those dispatches return Ok before reaching the file-output
  stage, so `-oA` expansion happened but nothing wrote files. Fix:
  added `is_probe_only_invocation()` predicate + explicit eprintln
  warning at startup explaining that `-oA / -oN / -oG / -oJ / -oX /
  -oH / -oM` are only honored by scan modes. The user now gets a
  clear message instead of silent failure.
- **Bug #6 — `--recommend` only probed 31 hardcoded ports** so
  hosts with services on non-default ports came back empty. Fix:
  widened `PROBE_PORTS` from 31 to 62 ports (Grafana 3000, etcd
  2379, K8s API 6443, Vault 8200, Spark 8080, ClickHouse 8123,
  modern admin/monitoring ports), AND added support for `-p` as
  override: `rustymap --recommend HOST -p 1-65535` now probes the
  user-specified set. Added a note in the output explaining the
  default scope.
- **Bug #4 — `-sA` (ACK scan) false negative in host discovery.**
  ACK scan exists exactly to bypass stateful firewalls that also
  drop discovery probes, so running discovery first defeats the
  point. Fix: `-sA` / `-sW` / `-sM` now imply `-Pn` automatically
  with an `[i]` info line. New `--discover-on-ack` opts back into
  the old behavior if you really need it.
- **Bug #5 — `--vuln-ssl-dh` silently skipped when combined with
  `--vuln-ssl-ccs`.** Root cause: vuln-ssl-ccs dispatch returned
  Ok before vuln-ssl-dh's branch could run. Fix: merged both into
  a single dispatch block that runs both probes sequentially when
  both flags are set.
- **Bug #7 — OS candidates with confidence summing >100%.** Root
  cause: `confidence` was normalized to *max* score instead of
  *sum* of scores, so the top candidate hit ~99% and the others
  were a fraction of the top, not a fraction of the total. Result:
  Linux 99% + BSD 19% + macOS 15% = 133%. Fix: divide by sum,
  not max — column now reflects an actual probability distribution
  (sums ≤100, rounding can shave 1-2 points).
- **Bug #2 — `--brute-protocol http-basic` error message unhelpful.**
  Was: "--brute-http-url is required for http-basic". Now: full
  explanation of why HTTP basic uses URL-scope not host:port, plus
  a copy-pasteable example. Same treatment for `http-form` +
  `--brute-form-spec`.
- **Bug #1 — `--sF` / `--sN` mutex documentation.** The mutex is
  correct (only one scan strategy runs per invocation by design),
  but the clap error message didn't say so. Doc strings now
  explicitly note the constraint + suggest running rustymap twice
  for multiple scan types.
- **Bug #8 — `--sM` / `--sW` / `--sN` / `--sF` ignored `--Pn`.**
  Root cause: raw_scan computed `host.up = !interesting.is_empty()`
  post-scan, so stealth scans against quiet/firewalled targets
  marked hosts as down even when the user explicitly said `-Pn`.
  Fix: post-scan loop forces `host.up = true` when
  `effective_skip_discovery` is set.
- **Bug #14 — LEEF format broken for QRadar.** Two bugs in one:
  (1) the delim was `^` instead of the QRadar-default tab; (2) the
  body fields had a spurious `^` after each `=` producing
  `dst=^10.0.0.1^dstport=^443` (malformed). Fix: use TAB as delim,
  drop the trailing `^` so output is `dst=10.0.0.1\tdstport=443`.
  Test updated.
- **Bug #9 — `--explain "flags…"` didn't accept multi-arg input.**
  Was: `Option<String>` (single quoted blob only). Now: takes
  `Vec<String>` via `num_args = 1.., allow_hyphen_values = true`
  so both `--explain "--sT 10.0.0.5"` and `--explain --sT 10.0.0.5`
  work. The literal `last` keyword still pulls from --history.
- **Bug #10 — `--version-all` (intensity 9) empty VERSION for
  HTTP/RTSP/RTMP.** Root cause: no RTSP probe in `probes_for_port`,
  so port 554 falls through to the HTTP fallback which RTSP servers
  reject without a Server header. Fix: added `RTSP_PROBE` for
  554/8554 (`OPTIONS * RTSP/1.0`) + regex matching `Server:` in
  the RTSP response. RTMP (1935) still needs a binary handshake we
  don't implement — documented in code comment + remains empty.
- **Bug #11 — `--auth-audit` silent on non-standard ports.** When
  the only open ports were 554/1935/8000/9000 (none matching SSH/
  SMB/RDP/SMTP standard ports), the auth-audit pass ran but emitted
  zero lines. Fix: tracks `audited_anything`, emits an `[i]` info
  message at end if no port matched any audited protocol.
- **Bug #12 — `--cve-for` unclear when cache empty.** Was: dimmed
  one-liner saying "cache may be empty". Now: bold yellow header
  + numbered list of likely causes (cache stale, CPE name mismatch
  examples, version really has no CVE) + improved error message
  for missing cache file with explicit path + ~80 MB size note.
- **Bug #13 — Alpha-tier features not surfaced in `--help` (-h).**
  The maturity matrix lived in `--guide` but not in clap's auto-
  generated help. Fix: prepended `[ALPHA — requires
  --experimental-confirm]` to the doc comments of
  `--osdb-submit`, `--web-crawl`, `--owasp-scan`, `--apk-scan`,
  `--ipa-scan`, `--ics-scan`, `--os-fp-v6`, `--threat-intel-misp`,
  `-sI`. Now visible in `rustymap -h`.
- **Bug #15 — `--oA` silently fails (lab re-confirmation).** Same
  root cause as #3 (probe-only mode + `-oA` produces no files).
  The v0.66.2 warning now makes this loud. If you see the warning,
  re-run with a scan-type flag (`--sT/--sS/--sU`). If you see
  silence with a scan-type flag set, that's a different bug —
  report the exact invocation.
- 473/473 tests still pass. Release build clean.

## [0.66.1] - 2026-05-19
- **Bugfix:** `rustymap --update` on Linux distros where `/tmp` is
  `tmpfs` (Kali, recent Debian, Fedora, most systemd setups) was
  failing with `Invalid cross-device link (os error 18)`. Root cause:
  `swap_in` called `std::fs::rename(/tmp/rustymap, /usr/local/bin/
  rustymap)` and rename(2) returns EXDEV when source and target live
  on different filesystems. Fix: detect `errno == 18` and fall back
  to a copy-then-atomic-rename via a sibling staging file inside the
  target directory, so the final rename is intra-filesystem and
  still atomic. Permissions are explicitly set to 0o755 on the
  staged binary before the rename. Added `cross_fs_install_intra_fs_smoke`
  unit test (Unix only — Windows uses the rename-self trick and is
  unaffected). 473/473 tests pass on Windows, 474/474 on Unix.

## [0.66.0] - 2026-05-19
- **Fase 24 — Lab validation infrastructure.** Pivot from breadth to
  hardening. No new features; the release adds the tier system, the
  gating flag, the maturity matrix in the guide, and the lab-validation
  tracking file. Actual lab runs happen off-session and update tiers
  via subsequent patch releases.
- `src/maturity.rs` — curated registry of CLI features → `Tier::
  {Production, Beta, Alpha}` + per-feature `note` describing the
  limitation or what validation is needed. Implicit default for
  unlisted flags is Production. Initial classification:
  - **Production** (silent): `-sT`, `-sS`, `-sU`, `-sn`, `-Pn`
  - **Beta** (silent, listed in matrix): `-O`, `-sV`, `--ssh-audit`,
    `--smb-audit`, `--tls-grade`, `--cve-for`, all brute adapters
    from waves 1+2 except those listed as Alpha
  - **Alpha** (requires `--experimental-confirm`): `--brute-protocol
    rdp` + `mssql`, `--apk-scan`, `--ipa-scan`, `--threat-intel-sync`,
    `--osdb-submit`, `-sI`, `--os-fp-v6`, `--owasp-probes`,
    `--ics-scan`, `--web-crawl`
- `--experimental-confirm` flag — acknowledges running Alpha-tier
  features. Without it, Alpha dispatches abort with an error citing
  the limitation. Beta and Production unaffected.
- `maturity::announce_and_gate(key, confirmed)` wired into main.rs at
  each Alpha dispatch (brute mssql/rdp, apk/ipa, threat-intel-misp,
  osdb-submit, os-fp-v6 single + multi, ics-scan, web-crawl,
  owasp-probes, idle scan).
- `src/guide.rs` MATURITY MATRIX section — auto-rendered from
  `maturity::registry()` so the guide stays in sync with the code.
- `LAB_VALIDATION.md` template — tracks which features have been
  lab-validated against a reference tool (nmap / hydra / sslscan /
  testssl.sh / crackmapexec). Promotion procedure documented; ladder
  starts empty and gets filled as the user runs the lab work.
- 6 new tests in `maturity::tests`: registry lookup, Alpha gate
  rejects without confirm, Alpha gate passes with confirm, Beta
  passes silently, unlisted keys treated as Production, no duplicate
  keys in registry. 473/473 pass.

## [0.65.0] - 2026-05-16
- **Fase 23 — Rhai SDK expansion + NSE port batch.** Two more
  bruteforce adapters (MSSQL TDS, RDP CredSSP), a wider Rhai
  scripting SDK, and nine new built-in scripts using it.
- `src/brute_mssql.rs` — MSSQL SQL Server Authentication via
  TDS 7.4. PRELOGIN (type 0x12) advertises ENCRYPTION=NOT_SUP
  so the server speaks cleartext for our LOGIN7 (type 0x10).
  Password obfuscation per [MS-TDS] §2.2.6.4: `swap_nibbles(b)
  ^ 0xA5` per byte over the UTF-16LE password. Response
  classifier walks the token stream: `0xAD` (LOGINACK) →
  success, `0xAA` (ERROR) → failure. Default port 1433.
- `src/brute_rdp.rs` — RDP NLA via CredSSP / TSRequest
  ([MS-CSSP]) — best-effort, with explicit limitation: full
  pubKeyAuth (RC4 of TLS SPKI under NTLM session key) is not
  implemented. Flow: X.224 CR with PROTOCOL_HYBRID → TLS
  (accept-all verifier) → BER-encoded TSRequest version=6 with
  NTLM NEGOTIATE → read CHALLENGE → send AUTHENTICATE → read
  reply. NTSTATUS in the `[4] errorCode` field classified:
  `0xC000006D` / `0xC000006A` / `0xC0000064` / `0xC0000071` /
  `0xC0000234` / `0xC0000022` → false. A reply with no
  errorCode is treated as probable success but is **not**
  authoritative — document this in the security advisory before
  acting on a hit. Default port 3389.
- `--brute-protocol` now accepts `mssql` (1433) and `rdp`
  (3389) on top of the v0.64 set. Total adapters: 15
  (ftp, http-basic, http-form, telnet, smtp, pop3, imap, snmp,
  ssh, smb, mysql, postgres, ldap, vnc, mssql, rdp).
- **Rhai scripting SDK expansion** (`src/scripting.rs`). New
  primitives registered on every engine:
  - `udp_send(host, port, payload, timeout_ms) -> str`
  - `hex_encode/hex_decode`, `base64_encode/base64_decode`
  - `md5`, `sha1`, `sha256`, `hmac_sha256(key, msg) -> hex`
  - `regex_match`, `regex_capture`, `regex_find_all`
  - `sleep_ms(n)` (capped at 5s), `is_private_ip(s)`
  - Bumped `set_max_expr_depths(128, 64)` — the default 64/32
    was tripping on built-ins with deep string-interpolation
    chains (cookie-flags-audit).
- **Nine new built-in Rhai scripts** using the new SDK:
  `memcached-info` (UDP amplification probe via stats),
  `clickhouse-no-auth` (HTTP /play SELECT), `etcd-v3-no-auth`
  (auth/status enabled=false), `influxdb-no-auth`
  (SHOW DATABASES), `vault-no-auth` (uninitialized + unsealed
  detection), `prometheus-pushgateway-exposed`,
  `couchdb-no-auth` (_all_dbs anonymous), `android-adb-exposed`
  (A_CNXN handshake), `gitea-public-signup`,
  `flink-dashboard-exposed`, `spark-master-ui-exposed`. All
  scripts carry the `@name @description @category @severity
  @tags @cve @author` metadata block.
- 18 new tests: MSSQL obfuscation correctness, PRELOGIN /
  LOGIN7 packet layout, LOGINACK vs ERROR classifier (9 in
  total); RDP X.224 CR layout, CredSSP detection in CC,
  TSRequest BER structure, version field, error-code parser
  (7); scripting SDK smoke test (hex / base64 / md5 / sha1 /
  sha256 / regex / is_private_ip), all built-in scripts parse
  (2). 467/467 pass.

## [0.64.0] - 2026-05-09
- **Fase 22 completion — credential bruteforce adapters wave 2.**
  Six new protocols on top of the v0.63 framework. MSSQL (TDS)
  and RDP (CredSSP) deferred to a future patch; both need
  significant protocol-engineering work and warrant a separate
  release window.
- `src/brute_ssh.rs` — SSH password auth via the Pure-Rust
  `russh` client. Permissive host-key handler (we only care
  whether credentials work, not whether server identity is
  trusted). Adds ~30s to clean compile time and ~200 KB to the
  binary; trade we accept because SSH brute is the highest-value
  adapter.
- `src/brute_smb.rs` — Full NTLMSSP three-message flow with
  NTLMv2 response: NEGOTIATE → CHALLENGE → AUTHENTICATE. Computes
  NT hash (MD4 of UTF-16LE password), NTLMv2 hash (HMAC-MD5 of
  NT hash over uppercase user || domain), and response (HMAC-MD5
  over server-challenge || blob). NT_STATUS 0x00000000 →
  success; 0xC000006D / 0xC000006A → bad credentials.
- `src/brute_mysql.rs` — `mysql_native_password` scramble:
  `SHA1(pw) XOR SHA1(salt || SHA1(SHA1(pw)))`. Extracts the
  20-byte salt from the v10 handshake (salt1 || salt2), builds
  HandshakeResponse41, reads OK (0x00) vs ERR (0xff).
- `src/brute_postgres.rs` — PostgreSQL v3.0 startup, handles
  AuthenticationOk (`R 0`), CleartextPassword (`R 3`), and
  MD5Password (`R 5` + 4-byte salt). MD5 path:
  `"md5" + md5_hex( md5_hex(pw + user) + salt )`. SASL/SCRAM
  (`R 10`) returns false — out of scope for this release.
- `src/brute_ldap.rs` — Simple-bind via BER. resultCode 0 →
  success; 49 (invalidCredentials) → fail. Reuses the same BER
  layout as `src/ldap_enum.rs`.
- `src/brute_vnc.rs` — RFB 3.x challenge-response DES. Famous
  VNC bit-reversed-byte key derivation handled; password padded
  to 8 bytes or truncated, then bit-reversed per byte, then used
  as the DES key on the two 8-byte halves of the 16-byte
  challenge.
- `--brute-protocol` now accepts: `ssh | smb | mysql |
  postgres | postgresql | ldap | vnc` in addition to the v0.63
  set. Default port mapping extended (22 / 445 / 3306 / 5432 /
  389 / 5900).
- New deps: `russh`, `russh-keys`, `md-5`, `md-4`, `sha1`,
  `hmac`, `des`. Total ~250 KB binary impact + ~30s compile
  time on clean build.
- 31 new tests: LDAP bind-result parser (success / invalid-creds /
  malformed); VNC bit-reverse known vectors + key padding +
  encrypt determinism; PostgreSQL startup layout + password-msg
  prefix + MD5 self-consistent vector + per-password/per-salt
  variance; MySQL native scramble determinism + empty-pw zero
  case + per-password/per-salt variance + handshake-response
  shape + salt extractor on synthetic handshake; SMB NT-hash
  known vectors ("password" → 8846f7ea…) + NTLMv2 determinism +
  variance + challenge extractor + NT_STATUS parse; SSH adapter
  protocol-string assertion. 449/449 pass.

## [0.63.0] - 2026-05-09
- **Fase 22 — Credential bruteforce framework.** First half of
  the 14-adapter roadmap. Ships the framework + 8 adapters that
  require zero new dependencies. SSH / SMB / MySQL / PostgreSQL /
  MSSQL / VNC / RDP / LDAP deferred to v0.63.1 (they need
  protocol-heavy crates that warrant a separate dep review).
- `src/brute.rs` — common framework: `BruteAdapter` async trait,
  `BruteConfig` (target / timeout / rate / max-tries / consent /
  default-creds-only / form-spec), `PairSource` (fixed list or
  user×pass cross-product), `run()` driver with safety gate +
  rate-limit + stop-on-success + max-tries cap + audit-trail.
- `src/brute_defaults.rs` — ~120 vendor-default `(user, pass)`
  pairs from SecLists / vendor manuals (Cisco / Mikrotik /
  Ubiquiti / D-Link / HP iLO / Dell iDRAC / Supermicro / IBM IMM /
  databases / app-management / IoT / printer defaults).
  `--brute-default-creds-only` mode uses this list and bypasses
  the `--brute-confirm-authorized` consent gate (low lockout risk).
- `src/brute_tcp_text.rs` — 4 adapters:
  - `ftp`: RFC 959 USER/PASS dialogue, 230 = success.
  - `http-basic`: reqwest with `basic_auth()`, non-401 = success.
  - `http-form`: configurable POST with fail-marker absence check.
    Spec format `url=…,user=…,pass=…,fail=…`.
  - `telnet`: prompt-driven, looks for `login:` then `Password:`
    then absence of error markers.
- `src/brute_mail_snmp.rs` — 4 adapters:
  - `smtp`: EHLO + AUTH PLAIN with `\0user\0pass` base64.
  - `pop3`: USER / PASS dialogue, +OK = success.
  - `imap`: tagged LOGIN with proper quoting for special chars.
  - `snmp`: SNMPv1 GET sysName.0 with the candidate community
    string — any reply = community valid.
- `--brute-confirm-authorized` is **mandatory** for everything
  except `--brute-default-creds-only`. Rate-limit defaults to
  1 attempt/sec; `--brute-rate N` to override. Hard cap
  `--brute-max-tries 1000` by default.
- New deps: `async-trait = "0.1"` (~5 KB, needed for the
  `BruteAdapter` trait).
- 18 new tests cover framework consent gate, default-creds-only
  bypass, stop-on-success short-circuit, max-tries cap,
  pair-source cross-product; default-creds list size + classic
  defaults + blank-password sample; HTTP form-spec parser
  (full / defaults / missing-url / unknown-key / no-equals);
  IMAP quoting (alnum passthrough / special chars / escapes);
  SNMP packet shape (SEQUENCE prefix, community + sysName.0 OID
  embedded); adapter-protocol-string uniqueness. 418/418 pass.

## [0.62.0] - 2026-05-09
- **Fase 21 — Metasploit integration.** Four new modules wire
  RustyMap into the exploitation phase. All four are **read-only
  by default**; firing modules requires explicit per-call gating.
- `src/msf_rpc.rs` — MessagePack-RPC client for msfrpcd. Auth via
  `auth.login` → token, or pre-supplied permanent token. Generic
  `call(method, args)` returns the raw msgpack `Value`. TLS
  optional-trust via `--msf-insecure`. `core.version` exposed as
  liveness check (`--msf-ping`).
- `src/msf_import.rs` — `--msf-import WORKSPACE`: push every up
  host (`db.report_host`), every open port with banner
  (`db.report_service`), and every compliance finding
  (`db.report_vuln`) into the named MSF workspace. CVE id refs
  parsed out of finding details. Service-name guesser maps
  product banner + port → MSF service-name (ssh/http/https/smb/
  rdp/mysql/postgresql/redis/mongodb/etc.).
- `src/msf_suggest.rs` — `--msf-suggest-cve CVE-XXXX-NNNN`
  invokes `module.search "cve:..."` and ranks by MSF's own
  rank (excellent → manual). Also `suggest_for_findings()`
  fans out across every finding whose detail mentions a CVE
  and deduplicates by module fullname.
- `src/msf_fire.rs` — `--msf-fire MODULE` with double gating:
  (1) `--msf-fire-confirm` flag mandatory, (2) stdin prompt
  requires typing the module name back. Auxiliary-only by
  default; `--msf-fire-exploits` opts in to exploit-class.
  `module.info` is queried first to read the rank — `manual` /
  `low` rejected unless `--msf-fire-allow-low` is passed.
  Datastore options via `--msf-fire-opt KEY=VALUE` (repeatable).
- New deps: `rmp-serde = "1"`, `rmpv = "1"` (~80 KB total).
- 22 new tests cover msf_rpc value extraction (String / Binary /
  other), map key lookup, error-flag detection; msf_import map
  shapes for host / service / vuln + CVE ref extraction; service-
  name guesser known ports + product-overrides-port; msf_suggest
  module entry parse + empty-modules / missing-modules-key cases;
  msf_fire option parser (basic / no-equals / empty-key /
  whitespace-trim) + auxiliary-default invariant. 400/400 pass.

## [0.61.0] - 2026-05-09
- **Fase 20 — Performance & scale.** Honest delivery: full work-
  stealing scheduler / sendmmsg packet-batching is multi-release
  effort, deferred. Four tractable wins ship now.
- `src/adaptive_timing.rs` — RTT EWMA + sliding-window loss-rate
  observer. State machine the scanner can poll between batches:
  loss ≥25% halves parallel + adds 100ms delay; ≥10% trims 20% +
  25ms; RTT > 500ms triggers a softer 10% backoff; clean batches
  ramp parallel back up after 3 consecutive good streaks. Pure —
  no IO, no globals; the scanner threads `record(outcome, rtt)`
  and read `suggested_parallel() / suggested_extra_delay()`.
- `src/scan_stats.rs` — `--scan-stats N` spawns a reporter that
  emits a compact stats line every N seconds:
  `[stats] t=15s sent=12450 replied=11308 (rate 829/s) open=42 \
   filt=1100 rtt=24.6ms peak=192 mem=43MB`. Lock-free atomics for
  the hot updates; per-probe `record_probe_sent / record_probe_done`
  + `record_open / record_filtered` paths. Linux RSS via
  `/proc/self/statm`; 0 elsewhere (no extra crate).
- `--max-hostgroup N` nmap-compatible cap on batch size below
  `--max-parallel`. 0 = use parallel as the cap. Folded into
  `Cli::parallel()` so every scan type respects it transparently.
- `benches/parsers.rs` — Criterion micro-bench harness. Targets
  CRC32c (64B / MTU / jumbo), DNP3 CRC-16, BER integer encoder,
  banner parser (slash / space / trailing-tokens). Run with
  `cargo bench`; reports under `target/criterion/`. Dev-dep only,
  doesn't affect the binary size.
- 19 new tests cover AdaptiveState across the loss/RTT policy
  branches (severe / moderate / RTT-only / good-streak ramp /
  min_parallel floor / window evict / EWMA seed-and-smooth),
  ScanStats counters + peak tracking + RTT-avg edge cases + open/
  filtered + reporter-stops-on-flag. 382/382 pass.

## [0.60.0] - 2026-05-09
- **Fase 19 — OS fingerprint depth.** Four additions on top of the
  existing `os_fp::fingerprint` single-best-match path.
- `src/os_fp_multi.rs` — `--osscan-guess N` (nmap-style) returns
  top-N OS candidates with normalised 0-100 confidence percentages
  plus the per-signal evidence list. Combines TTL/hop-limit votes,
  port-mix heuristics (3389 → Windows, 9100 → printer, SSH+SNMP
  no SMB → router, …) and service-banner votes. Tie-breaks on
  signal count.
- `src/cpe.rs` — `--cpe-out` emits CPE 2.3 strings alongside the
  OS guess:
  `cpe:2.3:o:linux:linux_kernel:5.10:*:*:*:*:*:*:*`
  Maps free-text family → CPE vendor/product (Microsoft × Windows
  10/11/Server 201X/2022; Linux × linux_kernel; Apple × macos;
  FreeBSD/OpenBSD/NetBSD × *bsd; Cisco × ios / ios_xe; Oracle ×
  solaris; Google × android). Pairs naturally with the
  `src/nvd.rs` `lookup` so OS-CVE matching is one CLI step.
- `src/osdb_submit.rs` — `--osdb-submit HOST:LABEL` runs a
  focused scan + `os_fp::fingerprint` and dumps a community-DB
  submission pack with `Fingerprint <label>`, `Class … | … | … | …`,
  `CPE …`, plus the raw signals observed. Writes to stdout or
  `--osdb-submit-out FILE`. Local-only — never auto-uploads.
- `src/os_fp_v6.rs` extension — `fingerprint_target_multi` probes
  a port list, sums per-port family scores, raises the confidence
  ceiling from 70% → 85% when ≥2 ports agree. New
  `--os-fp-v6-multi HOST --os-fp-v6-ports 22,80,443` CLI.
- 21 new tests cover family-name normalisation across 8 OS strings,
  TTL voting at 64/128/255 boundaries, port-mix weighting
  (RDP / SMB+NetBIOS / SSH-only / JetDirect), banner voting
  (Ubuntu, Microsoft-IIS, FreeBSD, Darwin, Cisco), CPE generation
  across Windows generations + Linux + macOS + FreeBSD + Cisco
  IOS/IOS-XE distinction + unknown placeholder + field
  normalisation (`X:Y` → `x_y`), osdb pack content includes the
  label/class/CPE/TTL/ports/CPE-2.3 prefix, version-extractor
  picks 5.15.0 / 22.04 / None correctly. 363/363 pass.

## [0.59.0] - 2026-05-09
- **Fase 18 — Broadcast & multicast discovery.** Five protocols
  that an attacker (or auditor) wants to fire **once per LAN**
  rather than per-host. All bind 0.0.0.0:0 with the appropriate
  multicast / broadcast socket flag; no privileges required.
- `--dhcp-discover` broadcasts a DHCP DISCOVER (RFC 2131) and
  harvests every DHCP OFFER on the segment. Decodes server IP,
  offered IP, subnet mask, router, DNS servers, domain name,
  lease seconds. Multiple replies → **rogue DHCP server** signal.
- `--mdns-discover` sends a PTR query for
  `_services._dns-sd._udp.local` to 224.0.0.251:5353. Strict mDNS
  responders that ignore the unicast variant in `iot_discover`
  answer here. Parses DNS-compression pointers, builds a
  responder → service-types → instance-names map.
- `--llmnr-probe [--llmnr-probe-name NAME]` sends an LLMNR A
  query for a deliberately-unique name to 224.0.0.252:5355. Any
  host that volunteers an A-record for that name is poisoning-
  vulnerable (Responder / Inveigh surface).
- `--wsdd-probe` sends a SOAP-over-UDP WS-Discovery Probe to
  239.255.255.250:3702. Decodes ProbeMatches replies for
  `<wsa:Address>` + `<wsd:Types>` — covers Windows desktops,
  network printers, IP cameras, MFP scanners.
- `--nbt-broadcast` blasts an NBSTAT wildcard query to
  255.255.255.255:137. Reuses the parser from `netbios_ns.rs`
  via the new `parse_nbstat_for_broadcast` re-export.
- `--discover-wait SEC` controls how long each probe collects
  replies (default 3 seconds).
- 18 new tests cover DHCP packet layout + offer parser
  (yiaddr / server-id / mask / router / DNS / lease) +
  wrong-xid + missing-magic rejection; mDNS query layout +
  full reply round-trip + compression-pointer skip; LLMNR
  query layout + A-record extraction + wrong-xid + no-answers;
  WSDD probe canonical tags + namespaced/namespaceless tag
  extraction + missing-tag + whitespace trim; NBT broadcast
  layout + wildcard `*` → `CK` encoding. 342/342 pass.

## [0.58.0] - 2026-05-09
- **Fase 17 — Vulnerability NSE-equivalents.** Five protocol-level
  vuln checks ported from the `nse/vuln` category, plus a glue
  module that turns the existing NVD cache into a banner→CVE lookup.
- `--vuln-ms17-010 HOST` (port 445): SMBv1 NEGOTIATE → Session
  Setup → Tree Connect to `\\<ip>\IPC$` → TRANS2 SESSION_SETUP
  (subcommand 0x000E). NT_STATUS 0xC0000205 (INSUFF_SERVER_RESOURCES)
  → **VULNERABLE** to EternalBlue / EternalRomance / EternalSynergy
  / EternalChampion (CVE-2017-0143…0148). 0xC0000002 / 0xC000000D →
  patched. Read-only — exploit follow-up never sent.
- `--vuln-ssl-ccs HOST [--vuln-ssl-port N]` (CVE-2014-0224):
  hand-rolled TLS 1.0 ClientHello, drains the ServerHello flight,
  then injects an early ChangeCipherSpec record. Patched stacks
  reply with `alert level=fatal, desc=10`. Vulnerable openssl
  < 1.0.1h continues. Connection-tear-down counts as patched.
- `--vuln-ssl-dh HOST` (Logjam, CVE-2015-4000): two-stage probe.
  First ClientHello advertises only DHE_EXPORT cipher suites;
  acceptance → critical. Second ClientHello uses standard DHE
  suites; parses the ServerKeyExchange to extract the dh_p length
  and classifies < 1024 bits as critical, < 2048 as high.
- `--vuln-known-key HOST`: connects to the TLS endpoint, pulls the
  leaf cert, computes SHA-256 of the SubjectPublicKeyInfo, and
  looks it up against an embedded sentinel DB plus an optional
  user file `~/.cache/rustymap/known_keys.txt` (one SHA-256 hex
  digest per line). Designed for mirroring Debian's
  `openssl-blacklist` (CVE-2008-0166) and SSH-bad-keys datasets.
- `--cve-for BANNER`: wraps the existing `src/nvd.rs` lookup with
  a banner parser that accepts both `"openssh 7.4p1"` and
  `"nginx:1.18.0"` forms. Output is ranked by CVSS, KEV-flagged
  entries highlighted in red. Reuses the SQLite cache populated
  by `--update-cve-db`.
- 28 new tests cover SMB packet shapes + NT_STATUS extraction,
  TLS ClientHello byte layout, ServerKeyExchange dh_p extraction
  (512 / 2048 bits + no-SKE cases), Logjam severity bucketing
  across export / 768 / 1024 / 2048 / 4096 / no-DHE inputs,
  known-keys embedded sentinel + SHA-256 reference vector, banner
  parser slash / space / quoted / no-version cases. 324/324 pass.

## [0.57.0] - 2026-05-09
- **Fase 16 — Web deep enum.** Five web-specific probes that go
  beyond the existing `--http-enum` path-walker and analyse the
  *behaviour* of the target's HTTP server.
- `--cms-detect URL`: WordPress / Joomla / Drupal fingerprint.
  Multi-signal: homepage meta-generator tag (most reliable), CMS-
  specific paths (`/wp-login.php`, `/administrator/manifests/files/
  joomla.xml`, `/CHANGELOG.txt`, `/core/CHANGELOG.txt`), cookie
  patterns (`joomla_user_state`), response headers (`X-Drupal-Cache`,
  `X-Generator`). Pulls version when the install left it readable.
  Confidence-scored.
- `--http-methods URL`: OPTIONS request followed by direct probes of
  PUT / DELETE / MOVE / COPY / MKCOL / PROPFIND / TRACE / PATCH
  against a non-existent path (so 404/405 cleanly without touching
  real content). Classifies each as ACCEPTED / LISTED / REFUSED /
  UNKNOWN with severity bucket. PUT-accepted highlighted as
  critical (remote-write / RCE).
- `--shellshock URL` (CVE-2014-6271): exploit payload in User-Agent
  + Cookie + Referer simultaneously, fired against 10 common CGI
  prefixes (`/cgi-bin/`, `/cgi-sys/`, `/cgi-mod/`, `/scripts/`,
  `/cgi-bin/printenv`, …). Randomised token to bypass caches.
  Looks for token echo in response headers AND body.
- `--webdav-probe URL`: PROPFIND with minimal `<D:propfind>` body.
  207 Multi-Status or `DAV` response header → WebDAV enabled. Flags
  IIS 6.0 advertising WebDAV (CVE-2017-7269 PROPFIND auth-bypass /
  RCE) and any anonymous-writable Allow header listing PUT / MOVE /
  COPY / DELETE / MKCOL.
- `--csp-cors URL`: deep audit of `Content-Security-Policy` (and
  `-Report-Only` variant) for `'unsafe-inline'` / `'unsafe-eval'` /
  wildcard sources / missing default-src / missing frame-ancestors /
  missing-or-non-none object-src / `http:` under HTTPS pages. CORS
  side: Origin-reflection probe with a synthetic external origin,
  flags credential-theft patterns (Allow-Origin echo +
  Allow-Credentials: true, wildcard + creds, null + creds).
- 25 new tests cover meta-generator parser (case-insensitive),
  CMS readme/XML/CHANGELOG version extractors, HTTP-methods Allow
  parsing + severity buckets, Shellshock token format, CSP audit
  across 6 weakness patterns + clean-policy negative case, CORS
  audit across reflection/wildcard+creds/specific-origin cases.
  296/296 pass.

## [0.56.0] - 2026-05-09
- **Fase 15 — Deep service enumeration.** Five protocol probes that
  go beyond banner-grab and expose what each service is actually
  willing to tell a pre-auth caller. All hand-rolled — zero new
  deps for SNMP / LDAP / RPC / NetBIOS / SMB-deep.
- `--snmp-enum HOST [--snmp-community CSV]`: SNMP v1 enum with
  hand-rolled ASN.1 BER. Tries a curated community list (`public`,
  `private`, `community`, `cisco`, `manager`, `default`, `router`,
  `admin`, `switch`) plus user-supplied extras. On a hit, fetches
  MIB-2 `sysDescr` / `sysName` / `sysLocation` / `sysContact` /
  `sysUpTime` and prints a formatted view. Default community usage
  surfaces a red warning.
- `--nbt-enum HOST`: NetBIOS Name Service NBSTAT query on UDP/137.
  First-half/second-half nibble encoding of the wildcard `*` name,
  decodes the responder's name table + MAC address + role flags
  (Workstation / Workgroup / Domain Master Browser / File Server /
  …) + currently logged-on user (suffix 0x03).
- `--ldap-enum HOST [--ldap-port N]`: anonymous LDAP bind + rootDSE
  search. Hand-rolled BER for the LDAPv3 BindRequest +
  SearchRequest. Pulls `namingContexts`, `supportedSASLMechanisms`,
  `supportedLDAPVersion`, `defaultNamingContext`, `dnsHostName`,
  `serverName`, `domainFunctionality`. Detects Active Directory
  from DC-style naming contexts.
- `--sR HOST [--rpc-udp]`: ONC-RPC portmap DUMP procedure
  (program 100000 / version 2 / procedure 4) on TCP or UDP 111.
  Lists every registered RPC program with version + protocol +
  port. Known-program name table covers NFS / mountd / nlockmgr /
  status / cmsd / ttdbserver / showmount / autofs + Solaris / IRIX
  legacy programs. Yellow-highlights NFS exposure.
- `--smb-deep HOST`: SMB pre-auth deep enumeration via NTLMSSP
  CHALLENGE. Sends SMBv1 NEGOTIATE + Session Setup ANDX carrying
  an NTLMSSP NEGOTIATE (Type 1) blob; parses the server's Type 2
  CHALLENGE reply for NetBIOS computer / domain, DNS hostname /
  domain / forest, and Windows version major.minor.build. Useful
  for AD domain mapping without credentials.
- 28 new tests cover BER integer encoding (positive / negative /
  boundary cases), OID encoding against RFC reference vectors,
  multi-byte sub-identifiers, BER length short/long form, SNMP
  request layout, NetBIOS wildcard encoding, suffix classification,
  LDAP bind structure, RPC build_call layout + parse_dump_reply
  round-trip + wrong-xid rejection, NTLMSSP magic location with
  type-2 gate + type-1 refusal, UTF-16LE decode, AV-pair parser.
  271/271 pass.

## [0.55.0] - 2026-05-09
- **Fase 14 — Resumability & runtime UX.** Four ergonomic adds for
  longer-running scans and cross-session continuity.
- `--checkpoint FILE.state` writes a JSON state file at scan-end (and
  could in future be flushed periodically by the scanner inner loop)
  containing scan-type, ports, args, completed `HostResult`s, and
  pending targets. Atomic save via `tmp + rename` so a crashed flush
  doesn't corrupt the file.
- `--resume-from FILE.state` restarts a scan from where the previous
  one stopped — pending targets become the new positional list,
  completed results fold into the report output. Schema-versioned
  (refuses to load a future-schema file rather than mis-resume).
- `src/runtime_keys.rs` — runtime keypress handler:
  - `v` / `V` → bump verbosity (capped at 3)
  - `p` → toggle paused
  - `s` → print snapshot of current state
  - `?` / `h` → show help banner
  Disabled when stdin is not a TTY.
- `--stylesheet URL` for `--oX` output emits an
  `<?xml-stylesheet type="text/xsl" href="..."?>` PI at the top of
  the XML, so opening it in any browser renders the report through
  the supplied XSL (point at nmap's bundled `nmap.xsl` for instant
  browser-rendered output).
- `--iR N` generates N random public IPv4 targets, skipping every
  reserved range up through 2026 (RFC 1918 / 5735 / 6598 / 6890,
  TEST-NETs, multicast, link-local, CGNAT, benchmarking,
  documentation). Hard-gated behind `--internet-consent` — refuses
  to run without it.
- 16 new tests cover state save/load round-trip, schema-version
  refusal, RuntimeState verbosity-cap & pause-toggle behaviour,
  is_reserved across every excluded block, generate() consent gate
  + zero-N case + producing only public addresses. 243/243 pass.

## [0.54.0] - 2026-05-09
- **Fase 13 — IPv6 maturity.** Closes the lower-hanging IPv6 gaps;
  raw-socket IPv6 (SYN/SCTP/UDP raw) stays a separate roadmap item.
- `Target` struct gains a `zone: Option<String>` field. Spec parser
  in `target.rs` accepts `fe80::1%eth0` and `fe80::%eth0/64` syntax,
  splitting off the zone label and storing it alongside the IP.
- `Target::socket_addr_with_zone(port)` resolves the zone-ID to a
  numeric scope id via `if_nametoindex` on Unix and pnet's adapter
  enumeration on Windows. Numeric zones (`%2`) pass through.
- IPv6 CIDR safety cap: any IPv6 CIDR with prefix-length below /112
  is refused at parse time (would expand to >65k addresses). Use a
  smaller scope or an explicit address list.
- `src/os_fp_v6.rs`: best-effort IPv6 OS fingerprint via
  `--os-fp-v6 HOST [--os-fp-v6-port N]`. Coarse classification into
  Windows / Unix-like / network-gear / unknown buckets, confidence
  capped at 70% reflecting the limited signal set vs v4 stack-fp.
  Includes a hop-limit→initial-value estimator (64/128/255 family
  detection assuming ≤30 hops to target).
- High-level audits (ssh / smb / rdp / smtp / http / cloud / ICS /
  IoT / containers) already used `SocketAddr::new(ip, port)` and
  work transparently for global-scope IPv6. **Known limitation**:
  link-local IPv6 to those audits doesn't thread the zone-ID
  through; a future fase will refactor signatures to take `&Target`.
- 17 new tests: zone-ID split for bare/CIDR forms, iface-to-scope
  numeric passthrough + unknown-iface fallback, Target.display()
  zone formatting, IPv6 CIDR refusal at /64, IPv6 CIDR acceptance
  at /126, Target.zone preservation through expand_one,
  hop-limit estimator across stack defaults, OS-fp port
  classification across 22/3389/445/8080/9999. 227/227 pass.

## [0.53.0] - 2026-05-09
- **Fase 12 — Core scan-engine extensions.** Closes the last
  protocol-level gaps with nmap.
- `--sY` SCTP INIT scan: hand-rolled SCTP common header + INIT
  chunk with proper CRC32c (Castagnoli, RFC 4960 §6.8) checksum.
  INIT-ACK→open / ABORT→closed / no reply→filtered. Raw IP,
  requires root/CAP_NET_RAW or Npcap.
- `--sZ` SCTP COOKIE-ECHO scan: passes stateless firewalls that
  filter INIT but pass post-handshake chunks; ABORT→closed,
  silence→filtered/openish.
- `--PY [PORT]` SCTP INIT ping for host discovery (default port 80).
- `--PM` ICMP Address Mask ping (type 17/18). Useful when echo and
  timestamp are filtered on legacy gear.
- `--PO PROTO` IP-protocol ping. Sends a bare IP packet with the
  requested protocol number; any reply or ICMP proto-unreachable
  confirms the host. Common values: 1 (ICMP), 17 (UDP), 132 (SCTP),
  47 (GRE).
- `--ttl N` nmap-style alias for the existing `--ip-ttl` knob.
- 8 new tests cover SCTP INIT/COOKIE-ECHO byte layout, CRC32c
  determinism + payload-sensitivity, classify() across reply
  types, first-chunk-type extractor.
- Adds `crc32c = "0.6"` dep (~3 KB pure Rust).

## [0.52.0] - 2026-05-09
- **Fase 11 — Plugin metadata.** Final release of the 11-fase
  roadmap. Rhai scripts now carry structured metadata in their
  header comment block:
  ```
  // @name: log4shell-probe
  // @description: Detect Log4Shell on HTTP services
  // @category: web
  // @severity: critical
  // @tags: log4j, jndi, owasp-a06
  // @cve: CVE-2021-44228, CVE-2021-45046
  // @references: https://example/log4shell
  // @author: alice
  ```
  Scripts without metadata still load — they get default values.
- New `src/plugin_meta.rs` module: parser tolerant to unknown keys
  (forward-compatible), catalog builder that merges built-in + user
  scripts, composable filter (category × tag × severity × CVE).
- `--script-list` lists every script with name / source / category
  / severity / tags. Filters compose: `--script-list --script-tag
  jwt --script-severity high` returns the intersection.
- `--script-info NAME` prints the full metadata block for one
  script — description, category, severity, tags, CVE list,
  references, author.
- `--script-cve CVE-2021-44228` reverse-lookup: given a CVE you
  found in the NVD correlation, instantly see which scripts can
  verify it on the wire. The killer feature for chaining
  `--update-cve-db` → scan → script triage.
- `--script-catalog FILE` exports the full catalog to `.json` or
  `.md` (auto-detected by extension), suitable for shipping with
  a release or importing into other tools.
- Annotated 7 representative built-in scripts (jwt-alg-none,
  redis-no-auth, smb-exposed, docker-api-exposed, old-openssh,
  http-missing-security-headers, mongodb-no-auth, tls-deprecated)
  with full metadata blocks covering categories web / db / smb /
  container / ssh / tls. The other 34 ship with default metadata
  parsed from their first comment line — annotation is opt-in.
- 9 new tests cover metadata parsing for full and partial blocks,
  fallback-to-first-comment description, unknown-key tolerance,
  CVE case-insensitivity, multi-criterion filter intersection,
  Markdown export structure, and severity-alias parsing.
  202/202 pass.

## [0.51.0] - 2026-05-09
- **Fase 10 — Detection / polish.** Three angles on the same theme:
  understand what your scan looks like to the other side, smooth
  the mechanical edge off the timing, and onboard new users faster.
- `--detect-preview` is a pure-static analyzer: given the parsed
  CLI args (no traffic generated), it reports which IDS / WAF /
  EDR / SIEM rules will fire and what flag would suppress each.
  Covers Suricata stream-events / sfPortscan, Snort sfPortscan,
  EDR process telemetry (Sysmon ID 1, CrowdStrike, Defender),
  Wireshark/Zeek `tls.heartbeat` (when `--tls-grade` runs),
  WAF (OWASP CRS 941xxx XSS / 942xxx SQLi when `--owasp-scan`
  runs, generic admin-path rules when `--http-enum` runs),
  ICS-aware monitors (Claroty / Nozomi when `--ics-scan` runs),
  generic SIEM correlation when `-A` is set. Each entry has a
  one-line **mitigation** showing what flag would change the
  outcome — useful for both pentesters tuning a stealthy run and
  defenders validating their detection coverage.
- `--delay-jitter PCT` (0–100) randomises the configured `--scan-delay`
  by ±N% once per scan run, breaking the "constant interval"
  pattern simple correlators look for. No effect when
  `--scan-delay` is 0. Per-probe randomisation is on the roadmap;
  current behaviour is honest about its scope.
- `--explain ARGS` (or `--explain last` to reuse the most recent
  history entry) prints a plain-language Italian gloss of every
  flag in the supplied invocation. Curated glossary covers ~70
  flags and matches the in-app guide's phrasing — runbook handoffs
  no longer need a parallel cheat-sheet.
- 15 new tests cover detect_preview's flag-driven branching,
  timing_jitter's ±N% bounds and zero-base safety, explain's
  long-form `--flag=value` handling, and the unknown-flag
  fallback. 193/193 pass.

## [0.50.0] - 2026-05-09
- **Fase 9 — Specialized environments.** Three new modules cover
  the targets a generic TCP scan misses: industrial control,
  embedded IoT, and container/orchestrator surface.
- `--ics-scan HOST` runs read-only protocol probes against five
  ICS/SCADA flavours: Modbus/TCP (port 502, FC 43 MEI 14 Read
  Device Identification), Siemens S7 (102, TPKT/COTP CR + S7
  Setup Communication), DNP3 (20000, Request Link Status with
  hand-rolled CRC-16/DNP), EtherNet/IP (44818, List Identity
  command 0x63), BACnet/IP (47808 UDP, unconfirmed Who-Is). One
  well-formed request per protocol — no control function ever
  written.
- `--iot-discover HOST` performs unicast variants of the usual
  multicast IoT discovery protocols against a single target —
  works across routed networks without interface binding. Covers
  mDNS (`_services._dns-sd._udp.local` PTR query on 5353),
  SSDP/UPnP (M-SEARCH ssdp:all on 1900), CoAP
  (`GET /.well-known/core` on 5683).
- `--container-scan HOST` probes the documented endpoints of the
  container ecosystem — Docker remote API (2375 plain, 2376 TLS,
  `/info`), Kubernetes API (6443/8443, `/version`), Kubelet
  read-only (10255, `/pods`), Kubelet authenticated (10250,
  `/metrics`), etcd v2 (2379/2380, `/version`), Consul (8500,
  `/v1/agent/self`). Tags each finding **UNAUTHED / AUTHED /
  LOCKED** so the user can prioritise: an unauthed Docker socket
  on a routable address is full container takeover.
- 8 new tests cover the DNP3 CRC-16/DNP against the spec example
  vector, printable-string extraction from the Modbus / EnIP
  reply bodies, container exposure-tier serialization, and the
  CoAP CON/ACK header bit-layout. 178/178 pass.

## [0.49.0] - 2026-05-09
- **Fase 8 — Integrations.** Connect RustyMap into the rest of the
  security-ops stack — SIEM forwarders, ChatOps, ticketing,
  threat-intel platforms.
- `--siem-format FMT --siem-out FILE` writes scan results in
  CEF (ArcSight/Splunk CIM), LEEF v2 (QRadar), ECS JSON (Elastic),
  or RFC 5424 syslog. One line per event (open ports + finding-
  taxonomy entries from the v0.46 compliance pipeline). Pure
  string output — pair with filebeat / vector / rsyslog without
  any extra translation layer.
- `--notify` gains three schemes alongside the existing
  `ntfy://` / `slack://` / `https://`:
  - `discord://hook-url` — POST `{"content": "..."}` (1900-char cap).
  - `teams://hook-url` — POST MessageCard JSON, theme color
    flips to red when critical findings are present.
  - `jira://user:token@host/PROJECT[?type=Bug]` — POST issue
    creation to `/rest/api/2/issue` with HTTP Basic auth, default
    issue type "Task".
- `--threat-intel-misp URL --misp-api-key KEY` queries a MISP
  instance's `/events/restSearch` endpoint, classifies every
  Attribute into IPs / domains / hashes / URLs, caches the result
  at `~/.cache/rustymap/misp.json` with full provenance (event id +
  category per IoC). `--misp-days N` sets the lookback window
  (default 30).
- `--threat-intel-match` runs at scan-end: every scanned target
  (ip + hostname) is looked up against the cached IoCs; matches
  surface as a `threat_intel_match` finding the compliance
  evaluator treats as critical.
- 16 new tests cover all four SIEM emitters, jira:// spec parser
  edge cases, MISP attribute classification across types, and
  match_targets across ip + domain hits. 170/170 pass.

## [0.48.0] - 2026-05-09
- **Fase 7 — UX/Workflow.** Four ergonomic adds that smooth the
  on-ramp for first-time users and the daily loop for power users.
- `--wizard` walks through stdin prompts (target → scan type → ports
  → service/OS → audit add-ons → compliance → outputs) and either
  runs the assembled scan immediately or saves it to a profile file.
  Pure stdin/stdout, no TUI dep.
- `--recommend HOST` does a focused TCP-connect probe over ~30 well-
  known ports, then prints a curated set of follow-up flags
  (`--ssh-audit`, `--smb-audit`, `--rdp-audit`, `--smtp-audit`,
  `--http-enum`, `--ssl-enum`, `--tls-grade`, `--dns-security`) plus
  an explanatory note per suggestion. Sensitive DB/cache exposure
  surfaces as a warning rather than a flag.
- `--save-profile FILE.toml` serializes the *non-default* scan
  settings of the current invocation to a TOML the user can later
  reload with `--profile`. Pairs naturally with the wizard's
  "save?" prompt.
- `--history [N]` (default 20) prints recent scans recorded at
  `~/.config/rustymap/history.jsonl` (or `%APPDATA%\rustymap\` on
  Windows). Each successful scan auto-appends one JSON line with
  timestamp, targets, hosts up/total, open ports, elapsed seconds,
  and the full CLI args. `--history-clear` truncates.
- 10 new tests cover wizard helper boundaries, recommend's pure
  derivation function across SSH/HTTPS/DB/DNS/empty inputs, history
  JSON round-trip + append/load. 154/154 pass.

## [0.47.0] - 2026-05-09
- **Fase 6 — Reporting.** Four new modules push the post-scan
  workflow toward something handoff-ready.
- `--executive-summary`: pure-function distillation of a `[HostResult]`
  into hosts-up / hosts-total / open-port-total / top-5-services /
  most-exposed-host / sensitive-port list. Three render targets:
  terminal print, plain text, and Markdown. Sensitive-port table
  flags Telnet, RDP, MSSQL, MySQL, PostgreSQL, Redis, Mongo,
  Elasticsearch, Memcached, Docker-no-TLS, VNC, WinRM-HTTP.
- `--oP FILE.pdf`: native PDF report via `printpdf` (pure Rust, no
  Graphviz / pandoc / wkhtmltopdf). A4 portrait, Helvetica builtin
  font, naïve pagination — three sections: title + metadata, exec
  summary, per-host detail with services + OS guess.
- `--oSvg FILE.svg`: hub-and-spoke topology rendered as a
  self-contained SVG (no Graphviz dependency). Each up-host orbits
  the scanner node on a ring whose radius scales with host count;
  open ports surround each host as colour-coded chips (green = HTTP/
  SSH/SMTP/DNS, amber = SMB/RDP/LDAP/WinRM, red = DBs/cache/Docker/
  VNC).
- `--diff-against FILE.json`: file-based scan diff that reads any
  prior `--oJ` export and reports new hosts, gone hosts, newly-open
  ports, newly-closed ports, state transitions. Works without the
  SQLite db, so CI artefacts and ad-hoc baselines compare cleanly.
- 16 new tests, 144/144 pass. Adds `printpdf` dep (pure Rust).

## [0.46.0] - 2026-05-09
- **Fase 5 — Compliance.** New `compliance` module with built-in
  templates for PCI-DSS v4.0, HIPAA Security Rule, NIST SP 800-53
  Rev. 5, ISO/IEC 27001:2022 Annex A, and CIS Benchmarks. ~10
  controls per framework, each declaring trigger kinds (findings
  whose presence fails the control) and coverage areas (which scan
  family must have run for the control to be applicable).
- `--compliance FRAMEWORK` evaluates the post-scan finding stream
  against the chosen template. Three statuses per control:
  - **PASS** — the relevant audit ran and produced no failing
    findings.
  - **FAIL** — at least one finding triggers this control;
    evidence (kind, host, detail) listed inline.
  - **N/A** — no audit covered the area at all (e.g. an SMB
    control on a host where 445/139 weren't probed).
- `--compliance-report FILE.md` writes a Markdown report alongside
  the terminal print: control matrix + per-failed-control evidence
  blocks suitable for handoff to a GRC owner.
- Findings are populated automatically by the existing `--ssl-enum`,
  `--tls-grade`, `--ssh-audit`, `--smb-audit`, `--rdp-audit`,
  `--smtp-audit` blocks plus a port-state coverage marker per host.
  No new flags need to be added to existing audits — drop
  `--compliance pci-dss` onto any scan that already runs them.
- Stable finding-kind taxonomy: `tls_protocol_legacy`, `tls_no_modern`,
  `tls_weak_cipher`, `tls_classic_vuln`, `ssh_weak_kex/cipher/mac`,
  `smb_v1`, `smb_no_signing`, `rdp_no_nla`, `smtp_starttls_missing`,
  `smtp_clear_creds`, `port_open_unrestricted`, `cve_critical`, plus
  per-area `_evaluated` coverage markers.
- 6 new tests cover framework alias parsing, PASS/FAIL/N/A logic
  across coverage scenarios, summary count consistency, and the
  Markdown renderer content. 128/128 total pass.

## [0.45.0] - 2026-05-09
- **Fase 4 — Mobile.** Static analysis of Android APKs and iOS IPAs
  with no execution and no instrumentation — pure file reads on a
  zip archive.
- `--apk-scan FILE` opens the APK, parses `AndroidManifest.xml` via
  an inline AXML string-pool decoder (no extra dep — supports both
  UTF-8 and UTF-16 string pools), classifies every string into
  permissions / component class names / suspicious flag references
  (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`,
  `cleartextTrafficPermitted`, `exported`). Dangerous-permission
  list covers the runtime-prompt set (SMS / call-log / contacts /
  audio / camera / location / external storage / accessibility /
  device-admin / package-usage-stats / MANAGE_EXTERNAL_STORAGE /
  QUERY_ALL_PACKAGES). Detects SSL pinning via byte-search for
  `okhttp3/CertificatePinner`, TrustKit, Network Security Config,
  custom X509TrustManager, gRPC+OkHttp.
- `--ipa-scan FILE` opens the IPA, locates `Payload/*.app/Info.plist`
  (binary or XML — auto-detected via the `plist` crate), pulls
  bundle ID / display name / version / minimum iOS, enumerates
  `CFBundleURLSchemes`, audits `NSAppTransportSecurity` for
  `NSAllowsArbitraryLoads*`, per-domain `NSExceptionAllowsInsecureHTTPLoads`,
  `NSExceptionMinimumTLSVersion = TLSv1.0/1.1`, and PFS waiver.
  Detects pinning via `TrustKit` / `TSKConfiguration` /
  `NSPinnedDomains` / `SecTrustEvaluate` / custom
  `URLSession didReceiveChallenge` byte signatures.
- `mobile_secrets` shared module: regex sweep over every entry's
  bytes for AWS access-key-IDs, Google API keys, Slack tokens,
  GitHub PAT/OAuth, Stripe secrets, JWTs, PEM private-key blocks,
  Firebase URLs. Snippets sanitize non-printable bytes so terminal
  output stays safe even on Mach-O / .dex blobs.
- 14 new tests cover synthetic AXML round-trip, dangerous-permission
  classification, ATS exception detection across the three
  arbitrary-loads variants, plus secret-pattern matchers.

## [0.44.0] - 2026-05-09
- **Fase 3 — Cloud.** Three new modules covering the unauth-attack-
  surface a cloud-native target exposes via DNS, public storage, and
  the metadata service. SDK-level enumeration (boto3-equivalent IAM
  policy reads) stays gated behind the `cloud-sdk` feature for now —
  none of the code below requires it.
- `--cloud-buckets SEED` generates ~30 name permutations from a seed
  (apex domain or org name) — `acme`, `acme-backup`, `acme-prod`,
  `backup-acme`, `static-acme`, … — and probes each against
  `s3.amazonaws.com`, `storage.googleapis.com`, and
  `*.blob.core.windows.net`. Classifies hits as **PUBLIC_LIST**
  (XML listing readable, highest severity), **EXISTS** (ACL blocks
  listing but the name is taken — guess-the-key still possible), or
  silently skips NOT_FOUND. Counts visible objects when listable.
- `--cloud-metadata` probes the link-local IMDS at 169.254.169.254
  across AWS (IMDSv2 token first, IMDSv1 fallback flagged), GCP
  (Metadata-Flavor header), Azure (Metadata: true), and OpenStack
  (`/openstack/latest/meta_data.json`). Pulls instance-id, region/
  zone, IAM role. `--cloud-metadata-via URL_PREFIX` reroutes the
  same probes through a SSRF parameter on a remote target — the
  IMDS path is URL-encoded and appended.
- `--cloud-fingerprint DOMAIN` walks the CNAME chain (up to 8 hops)
  + reverse-DNS of the resolved A records, matches against ~50
  suffix rules covering AWS (CloudFront/S3/ELB/API Gateway/Beanstalk),
  GCP (Compute/AppEngine/Cloud Run/Firebase/Functions), Azure
  (CDN/Front Door/App Service/Blob/Traffic Manager), Cloudflare
  (CDN/Pages/Workers/Access), Akamai, Fastly, Vercel, Netlify,
  GitHub Pages, Linode, DigitalOcean, Vultr, Hetzner, OVH.
- 13 new tests cover bucket-name validation, S3 status classification,
  JSON field extraction in IMDS responses, URL building for the
  SSRF-via path, and CNAME / PTR rule deduplication → 107 total.

## [0.43.0] - 2026-05-08
- **Fase 2 — Authenticated/Web deep.** Six new modules cover
  protocol-level audits for the four most-targeted services and a
  full crawl + active-probe path for web apps.
- `--ssh-audit` speaks just enough SSH-2.0 transport (RFC 4253) to
  receive the server's KEXINIT and enumerate KEX, host-key, cipher,
  and MAC name-lists. Flags DH group1/group14-sha1, ssh-dss,
  ssh-rsa-only, 3des/RC4 ciphers, hmac-md5/sha1-truncated. No KEX
  completed, no auth attempted.
- `--smb-audit` sends the SMBv1 NEGOTIATE listing both SMB1 and
  SMB2 dialects, parses whichever response shape the server picks.
  Surfaces SMBv1-enabled (EternalBlue/MS17-010 indicator) and
  signing-not-required (NTLM-relay enabler).
- `--rdp-audit` runs an X.224 Connection Request with RDP_NEG_REQ
  asking for RDP+TLS+CredSSP+HybridEx. Server's RDP_NEG_RSP reveals
  what it'll actually accept; legacy PROTOCOL_RDP-only is flagged
  as BlueKeep-class (CVE-2019-0708).
- `--smtp-audit` covers 25/465/587 — banner + EHLO, optional
  STARTTLS upgrade, then re-EHLO inside TLS to compare cleartext
  vs encrypted capability sets. Flags missing STARTTLS, AUTH
  PLAIN/LOGIN before TLS, VRFY/EXPN open.
- `--auth-audit` is a shortcut for all four above.
- `--web-crawl URL` is a depth/URL-capped BFS crawler that respects
  robots.txt by default (override with `--no-robots`), preserves
  cookies (`--web-cookie`), and extracts links + forms + parameter
  names. Output is a flat endpoint inventory.
- `--owasp-scan URL` chains the crawl with active probes: reflected
  XSS (`<svg/onload>` + token detection), error-based SQLi (single
  quote + DB-error fingerprints for MySQL/PG/MSSQL/Oracle/SQLite),
  open-redirect (Location-header echo), and best-effort SSRF
  (loopback connection-error markers). `--owasp-checks` narrows the
  set.
- 22 new tests cover SSH/SMB/RDP classification, SMTP EHLO parsing,
  crawler link/form extraction, robots-txt rule matching, and SQL
  fingerprint case-insensitivity → 94/94 pass.

## [0.42.0] - 2026-05-08
- **Fase 1 — Vuln intel foundation.** Five new sub-systems land in
  one bundle, all read-only and locally cached:
- `--update-cve-db` syncs NVD JSON 2.0 (last 5 years, 2000/page,
  RFC-respected 7s/page back-off) to a SQLite cache at
  `~/.cache/rustymap/nvd.sqlite`. Replaces the old 25-entry regex
  table. Includes a canonical CVSS v3.1 formula (validated against
  Log4Shell → 10.0 and `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` → 4.3).
- `--update-exploit-refs` builds a CVE → exploit-source map from
  CISA KEV (in-the-wild flag), ExploitDB CSV, and Nuclei
  templates index. Cached at `~/.cache/rustymap/exploit_refs.json`,
  refreshed every 24h. Lets the scanner answer "is there public
  exploitation?" not just "is there a CVE?".
- `--takeover-check DOMAIN` — resolves CNAME and matches against 17
  dangling-provider fingerprints (S3, Heroku, GitHub Pages, Azure
  App Service / CDN, CloudFront, Bitbucket, ReadTheDocs, Surge,
  Fastly, Pantheon, Tumblr, Shopify, Unbounce, Desk, …). Confirms
  with a body-fingerprint HTTP request before flagging.
- `--origin-discovery DOMAIN` — finds origin IPs hidden behind a
  CDN/WAF using four techniques: MX records (mail rarely on CDN),
  SPF `ip4:` declarations, common forgotten subdomains
  (mail/dev/staging/admin/cpanel/…), and CDN-IP exclusion. Marks
  HIGH confidence when ≥2 sources agree.
- `--dns-security DOMAIN` — DNSSEC chain (DNSKEY+DS), CAA, DANE/TLSA
  on 443/25, DMARC policy + `pct=`, SPF qualifier (`+all` → bad,
  `~all`/`?all` → warn, `-all` → good) + 10-DNS-lookup limit, MX
  failover. Three severity levels: good/warn/bad.
- `--tls-grade` — composes with `--ssl-enum`. Adds SSLv2 (DROWN
  CVE-2016-0800) and SSLv3 (POODLE CVE-2014-3566) hand-crafted
  ClientHello probes, plus a Heartbleed (CVE-2014-0160) PoC that
  reads only the 5-byte response header — never reads leaked
  memory. Outputs A+/A/B/C/D/F grade with the deductions listed.
- 11 new tests cover CVSS canonical, exploit-ref aggregation, DNS
  audit accumulation, and TLS grade ordering → 72/72 pass.

## [0.41.0] - 2026-05-08
- **`--update` rewritten from scratch.** The previous integration
  used the `self_update` crate, which was an opaque box — when it
  failed, you got a generic IO error with no clue which step broke.
  New impl prints every step:
  ```
  [1/7] resolving latest release …
  [2/7] comparing versions: v0.40.0 → v0.41.0 …
  [3/7] picking asset for linux-x86_64 …
  [4/7] downloading rustymap-linux-x86_64.tar.gz (8.4 MiB) … [progress bar]
  [5/7] verifying SHA256 against SHA256SUMS.txt …
  [6/7] extracting binary …
  [7/7] swapping in new binary at /usr/local/bin/rustymap …
  ✓ Updated to v0.41.0
  ```
- New impl uses reqwest (already in tree) + flate2 + tar + zip + sha2.
  Drops self_update dep (and the reqwest 0.11 it pulled in alongside
  our 0.12 — single reqwest version now).
- SHA256 verification against SHA256SUMS.txt published in the same
  release — the previous self_update path skipped this.
- Windows: rename-self trick handles replacing the running .exe by
  moving the old one aside, then renaming the new one in. Restores
  the original on failure.
- Manual install fallback printed on every failure path.
- 2 new tests on version comparison + asset name mapping → 61/61.

## [0.40.0] - 2026-05-08
- `--notify URL`: webhook summary on scan completion. Three flavors:
  - `ntfy://topic` → POST to ntfy.sh (or `ntfy://host/topic` for
    self-hosted ntfy). Priority bumps to "high" when critical/high
    findings are present.
  - `slack://hook-url` → POST {"text": "..."} to Slack webhook.
  - `https://...` → generic webhook with full JSON body
    (hosts_up, open_ports, elapsed_secs, critical_findings).
  Pairs naturally with `--every 6h`: schedule scans, get notified
  only when something changes.
- `--progress`: real progress spinner via indicatif. Shows elapsed
  time + scan type + target/port count while the scan is running.
  Cleared at the end so summary output isn't mixed with the spinner.
- Total feature set: 110+ flags, 42 built-in scripts, 60+ unit tests.

## [0.39.0] - 2026-05-08
- **Active rhai scripts**: the script engine gains two network
  primitives, turning scripts from pure pattern-reasoners into NSE
  peers that can actually probe the target:
  - `tcp_send(host, port, payload, timeout_ms) -> String` — sync
    TCP send/receive (8 KiB cap on response)
  - `http_get(url, timeout_ms) -> Map { status, body, headers }` —
    blocking reqwest with rustls, accepts invalid certs, body capped
    at 8192 chars
- 4 new active scripts shipped built-in:
  - `active-anonymous-ftp`: tries `USER anonymous / PASS anonymous@`,
    flags HTTP 230 as **high**
  - `active-http-title`: GETs / on every HTTP-likely port, extracts
    `<title>` for quick recon
  - `active-redis-info`: sends `INFO\r\n` to Redis, leaks `redis_version:`
    line as **critical** when no auth
  - `active-elasticsearch-version`: GETs / on 9200, parses
    `cluster_name` + `version.number` when auth is missing
- Improvement vs nmap NSE: same model (probe → reason), but with
  rust-native engine (no Lua install), pre-loaded primitives, and
  scripts shipping inside the binary. Tradeoff: only TCP+HTTP for now;
  no UDP / raw socket / TLS handshake from inside scripts.
- Total built-in scripts: 42.

## [0.38.0] - 2026-04-28
- `--ssl-enum`: testssl-light. New `tls_enum` module probes each TLS
  protocol version separately:
  - TLS 1.2 / 1.3 via dedicated rustls configs (returns negotiated
    cipher suite)
  - TLS 1.0 / 1.1 via hand-crafted ClientHello + ServerHello version
    inspection (rustls refuses these by design — correctly so).
    Bug-aware: parses the ServerHello body's negotiated version, not
    the record-layer version (which is unreliable; many servers
    stamp 0x0301 there regardless).
  Output: `[ssl-enum] host:443 → 1.0 · 1.1 · 1.2(cipher) · 1.3(cipher)`
  with a "deprecated TLS supported" warning when 1.0 or 1.1 answer.
  Audit log records deprecated findings for `--every` runs.
- 3 new tests in `tls_enum` → 59/59.

## [0.37.0] - 2026-04-28
- `--dns-ct APEX`: subdomain enumeration via Certificate Transparency
  logs (crt.sh). Pure passive recon — no probes against the target.
  Typically returns 10-100x more names than the wordlist brute-force,
  with historical certs that often surface forgotten staging/dev
  hosts. Improvement vs nmap: nmap has no equivalent (passive CT
  recon usually means a separate `subfinder`/`crtsh` tool).
- `--http-enum`: gobuster-light. After the scan, GETs ~80 curated
  admin/config/leak paths against every open HTTP port, classifies
  by status. Improvements vs typical tools:
  1. Per-status priority (401 on /admin > 200 on /);
  2. Wall-detection — stops if 5 consecutive responses share the
     same shape (captive-portal / catch-all defense). No false-positive
     flood when a host returns the same page for everything.
- New rhai script `jwt-alg-none`: detects JWTs in HTTP banners with
  alg=none (critical) / HS256 (low — verify rotation) / general
  bearer-in-cleartext warning.
- New rhai script `cookie-flags-audit`: parses Set-Cookie headers
  and flags ≥2 missing of {Secure, HttpOnly, SameSite}.
- 38 built-in rhai scripts total.

## [0.36.1] - 2026-04-26
- `--update` diagnostics: pre-flight writability check on the
  binary's parent directory. The classic Kali/Debian failure
  ("rustymap installed in /usr/local/bin owned by root, user runs
  --update without sudo") now surfaces a clear error explaining
  the fix instead of self_update's opaque IO error.
- self_update error path now distinguishes IO / network / parse /
  release-not-found and prints a manual `curl + tar + install`
  one-liner pointing at the exact GitHub asset for the current
  platform, so the update path always has a fallback.

## [0.36.0] - 2026-04-26
- Active TCP/IP fingerprint probe — first cut of nmap's T1 probe.
  When `-O` is on, the host is up, and at least one TCP port is
  open on IPv4, RustyMap now sends one SYN with nmap's canonical
  T1 option set (MSS-1460, NOP, WindowScale-10, NOP, NOP,
  Timestamp, SACKOK) and captures the SYN/ACK reply. Extracted
  fields:
  - **W**indow size (distinguishes Linux 29200/65535 vs Windows
    8192/64240 vs BSD 65535 with high confidence)
  - **O**ptions ordering and values in nmap-os-db notation
    (`M5B4NW7L` = MSS-1460 + NOP + WindowScale-7 + EOL)
  - placeholder for TTL/DF (these need an IP-level channel which
    is a separate small task)
  - round-trip latency in micros
- Surfaced as a `tcp-fp: T1 W=0xffff O=M5B4NW7L TTL=0 DF=false`
  hint line on the OS guess. Confidence bumped by +10 when the
  probe succeeds, since the window+options tuple is a strong
  signal even before we wire up nmap-os-db pattern matching.
- Silent no-op when raw sockets aren't available (no admin /
  Npcap missing), no open port is found, or target is IPv6 — so
  enabling `-O` doesn't suddenly start failing on hosts where it
  worked before.
- 5 new tests on the option encoder → 56/56.

## [0.35.0] - 2026-04-26
- Built-in rhai script library grew from 21 to 36 (+15). New scripts
  patterned after the most-cited public NSE checks plus modern stack
  pitfalls:
  - `http-cors-wildcard` — flags ACAO=* with credentials=true (the
    classic CORS misconfig that turns "any origin can read" into
    "any origin can read your authenticated session")
  - `http-missing-security-headers` — counts missing HSTS/CSP/XFO/
    X-Content-Type-Options
  - `kibana-no-auth` — verify xpack.security
  - `rabbitmq-management` — guest:guest default
  - `kafka-no-auth` — SASL listener absent
  - `portainer-exposed` — first-visit-claims-admin race
  - `hashicorp-exposed` — Vault unsealed / Consul ACL bypass /
    Nomad raw-exec
  - `graphql-introspection` — schema leak default
  - `prometheus-no-auth` — node_exporter / pushgateway / cAdvisor
    leaks (process list, mounts, kernel)
  - `nfs-exposed` — `showmount -e` enumeration + no_root_squash
  - `rsync-exposed` — anonymous module enumeration
  - `smtp-open-relay` — open-relay test hint with detected MTA
  - `openldap-exposed` — anonymous bind test hint
  - `modern-auth-exposed` — Authelia/Authentik/Keycloak/ZITADEL
    operator pitfalls
  - `backup-exposed` — restic-server --no-auth, MinIO default creds

## [0.34.0] - 2026-04-26
- Service-probe SIGS grew from 50+ to 90+ rules. Added curated
  signatures for software actually deployed in 2025/26 networks
  (patterns cross-referenced against public nmap-service-probes
  PRs, HackTricks service-detection notes, and Wappalyzer
  fingerprints):
  - **NewSQL/modern DBs**: CockroachDB, TiDB, YugabyteDB, ClickHouse,
    ScyllaDB, Neo4j, InfluxDB
  - **Streaming/MQ**: Apache Kafka, Pulsar, RocketMQ
  - **Observability**: Grafana Loki, Tempo, Mimir, VictoriaMetrics,
    Thanos, OpenTelemetry Collector
  - **Identity/auth**: Authelia, Authentik, Keycloak, ZITADEL
  - **HashiCorp stack**: Vault, Consul, Nomad
  - **Modern proxies/runtimes**: Cloudflare Pingora, Bun, Deno
  - **Self-hosted dashboards**: Metabase, Superset, Airflow,
    Argo CD, Portainer, Pi-hole, Home Assistant, Nextcloud,
    Matrix Synapse, Mastodon
  - **Networking/mesh**: Tailscale DERP relay, Headscale
  - **Backup/storage**: restic-server
- Patterns improved over upstream nmap variants where Rust regex
  let us simplify (e.g. ClickHouse via X-ClickHouse-Server-Display-Name
  header is a single anchor; nmap chains 3 fallback regexes for the
  same).

## [0.33.0] - 2026-04-26
- IPv6 OS detection: `ping_ttl()` now auto-selects `ping -6` (Linux/
  Windows/macOS modern) and falls back to `ping6(1)` on older Linux.
  TTL_RE regex extended to also capture `hlim=`, `hop_limit=`, `hops=`
  formats emitted by the various ping(8) variants. The IPv4 family
  heuristic (TTL 64=*nix, 128=Windows, 255=network gear) maps 1-to-1
  to IPv6 hop-limit, so OS family guessing now works on both stacks.
- OS banner DB grew from 60+ to 100+ rules. Curated additions cover
  modern targets only — no Win 95/2000/XP, no Solaris ≤9, no IRIX:
  - Modern immutable Linux: Talos, Flatcar, Bottlerocket, Photon OS,
    NixOS
  - Pentest/desktop: Kali, Mint, Manjaro, Pop!_OS, EndeavourOS
  - Network/VPN appliances: VyOS, OpenVPN AS, WireGuard, Tailscale,
    Headscale, Sophos UTM, Amazon eero, OpenBMC, Vyatta
  - Container/k8s flavors: k3s, k0s, Rancher, OpenShift, Podman,
    CRI-O, containerd
  - Self-hosted services that define the host's role: Pi-hole,
    Home Assistant OS, Tasmota, ESPHome, OctoPrint, openHAB,
    Nextcloud, ownCloud, Vaultwarden, Bitwarden, Matrix Synapse,
    Mastodon, Forgejo, MinIO, Varnish, HAProxy, Linkerd, Wazuh,
    Graylog, Splunk

## [0.32.0] - 2026-04-26
- `--nmap-os-db FILE`: load nmap's nmap-os-db at runtime. Parser
  extracts `Fingerprint` / `Class` / `CPE` blocks (the binary
  TCP/IP probe data is skipped — implementing nmap's probe engine
  would be a project on its own). When a banner matches a curated
  fingerprint name, our family label is upgraded to nmap's exact
  string (e.g. "Linux 4.15 - 5.6") plus the CPE.
- `--nmap-service-probes FILE`: load nmap's nmap-service-probes.
  Parses `match` and `softmatch` lines as `Signature` rules.
  Rust regex handles ~80% of nmap's patterns out of the box; lines
  using Perl-only constructs (lookahead, named-group syntax) are
  silently skipped. Counter goes to stderr at startup.
- Both files stay on the user's disk — no GPLv2 contamination of
  the MIT source tree. Match rules append to our built-in SIGS, so
  user-loaded probes run only when our curated list missed.
- 4 new unit tests on the parsers → 51/51.

## [0.31.0] - 2026-04-26
- Built-in rhai script library grew from 6 to 21. The new scripts
  cover common NSE patterns most pentesters reach for first:
  - `anonymous-ftp` — FTP banner suggests anonymous login
  - `dns-zone-transfer-hint` — DNS port reachable, suggest AXFR test
  - `docker-api-exposed` — Docker daemon on 2375 (cleartext) / 2376
  - `elasticsearch-open` — ES/Kibana reachable without auth
  - `exposed-management` — flags 15 mgmt-plane ports (Vault, Consul,
    Nomad, WinRM, JBoss, GlassFish, ActiveMQ, Cockpit, Grafana, …)
  - `http-admin-paths` — HTTP banner exposes admin/login/manager
  - `ipmi-exposed` — IPMI 623, BMC console KVM-over-IP
  - `jenkins-anonymous` — Jenkins reachable, anyone-can-do-anything
    risk
  - `k8s-api-exposed` — k8s API/kubelet/etcd reachable
  - `mongodb-no-auth` — MongoDB without --auth
  - `mqtt-anonymous` — MQTT broker on 1883/8883/8083
  - `mssql-default` — MSSQL on 1433/1434
  - `redis-no-auth` — Redis without requirepass
  - `snmp-public` — SNMP exposed
  - `vnc-no-auth` — VNC RFB protocol weak by default
- All 15 new scripts run alongside the existing 6 — no flag needed.
  Disable with `--no-builtin-scripts`.

## [0.30.0] - 2026-04-26
- Built-in OS-fingerprint DB grew from 6 banner rules to 60+:
  Linux distros (Ubuntu/Debian/RHEL/Amazon/Alpine/Arch/Fedora/SUSE/
  Oracle/Rocky/Alma/OpenWrt/DD-WRT/Synology/QNAP/Raspbian), BSD
  family (FreeBSD/OpenBSD/NetBSD/DragonFly/pfSense/OPNsense), Windows
  variants (NT/2016/2019/2022/Exchange/IIS/HTTPAPI), Apple
  (macOS/Darwin/iOS), network gear (Cisco IOS/IOS-XE/IOS-XR/NX-OS/ASA/
  WLC, Juniper Junos, MikroTik RouterOS, Ubiquiti EdgeOS/UniFi,
  Fortinet FortiOS/FortiGate, Palo Alto PAN-OS/GlobalProtect,
  SonicWall, Citrix NetScaler, F5 BIG-IP, Check Point), hypervisors
  (ESXi/vSphere/vCenter/XenServer/Proxmox), commercial UNIX
  (Solaris/SmartOS/HP-UX/AIX/OS400/zOS), embedded RTOS
  (VxWorks/FreeRTOS/Contiki/RIOT), storage appliances (NetApp
  ONTAP/Dell Isilon/PowerStore).
- Port-pattern refinement gained 15+ new combos: Active Directory
  DC (88+389+445+636), Hyper-V host (2179), VMware mgmt (902/5480),
  MikroTik Winbox (8291), VPN endpoint (500+4500), L2TP/PPTP, ADB
  Android (5555), iOS lockdown (62078), Chromecast (8009/8008/8443),
  ICS protocols (S7/Modbus/DNP3/EtherNet-IP/BACnet), container
  runtimes (Docker 2375/76, Kubernetes 6443, kubelet 10250, etcd).
- Service-probe SIGS grew from 17 to 50+ rules: more web servers
  (OpenResty/Tengine/Tomcat/Jetty/Werkzeug/Gunicorn/Uvicorn/Hypercorn/
  Envoy/Traefik/Cowboy/Kestrel), caches/MQ (memcached/RabbitMQ/NATS/
  MQTT), DBs (PostgreSQL/MSSQL/CouchDB/Elasticsearch/Cassandra/
  ZooKeeper), container daemons (Docker/k8s API/etcd), monitoring
  (Prometheus/Grafana/Kibana), DevOps (Jenkins/GitLab/Gitea/Nexus/
  Artifactory), remote access (RDP/VNC/NoMachine), hypervisor mgmt
  (ESXi/Proxmox), ICS (Siemens/Modicon), embedded HTTP daemons.

Improvement vs nmap: nmap's nmap-os-db ships ~5000 fingerprints
under GPLv2 — incompatible with our MIT license. The expanded
built-in DBs are curated from public banner research and OUI lists.
For users who own a copy of nmap's DBs, --nmap-os-db FILE and
--nmap-service-probes FILE will arrive in a follow-up to load them
at runtime without source-tree contamination.

## [0.29.0] - 2026-04-26
- Web technology fingerprinting (Wappalyzer-style). New `web_fp`
  module re-examines the HTTP body+headers fetched by `vendor_probe`
  against ~30 detection rules covering:
  - **CMS**: WordPress, Drupal, Joomla, Magento, Shopify, Ghost
  - **Frameworks**: Next.js, Express, Django, Laravel, Rails, Spring
  - **JS libraries**: jQuery, React, Vue.js, Angular, Bootstrap (with
    version when extractable)
  - **CDN**: Cloudflare, Akamai, Fastly, AWS CloudFront
  - **Cloud / hosting**: AWS, Azure, Google Cloud
  - **Web servers**: Apache Tomcat, OpenResty, Caddy, Lighttpd
  - **Analytics**: Google Analytics, Matomo
  - **WAF**: ModSecurity, Sucuri
  Surfaces as a single `tech: …` line in `device.hints` so the
  console/HTML/JSON reports get a Wappalyzer-equivalent readout next
  to the cert and vendor info.
- 5 new web_fp tests → 47/47.

## [0.28.0] - 2026-04-25
Final nmap-parity batch — eight features:
- `--version-light` / `--version-all`: aliases for `--version-intensity 2`
  and `9` respectively.
- `--PP`: ICMP timestamp ping (type 13). Used as a fallback when `--PE`
  echo is filtered. Combine: `--PE --PP` tries echo then timestamp.
- `-e` / `--iface-scan`: bind scan to a specific NIC (used by `--PR` ARP
  and `--spoof-mac`).
- `--script-args-file FILE`: load `key=val` pairs from a file (one per
  line, `#` comments). Pairs append to anything from `--script-arg`.
- `--osscan-limit`: skip `-O` on hosts with no Open/Closed/Unfiltered
  ports — saves time on heavily-firewalled silent hosts.
- `--max-scan-delay MS`: clamps `--scan-delay` to a ceiling.
- `--proxies socks5://h:p,http://h:p,…`: tunnel every TCP-connect probe
  through a chain. New `proxy` module implements SOCKS5 (with SOCKS5h
  semantics — DNS resolution at the proxy, no leak from the scanner)
  and HTTP CONNECT. Hops walked in order; each tunnels to the next.
- `--spoof-mac MAC|VENDOR`: change the NIC's MAC before scanning. New
  `spoof_mac` module accepts a literal MAC, `random` (locally-administered),
  or a vendor alias (`vmware`/`vbox`/`qemu`/`apple`/`samsung`/`cisco`/
  `huawei`/`hp`/`intel`/`raspberry`) which generates a random MAC inside
  that vendor's OUI. Linux uses `ip link`, macOS uses `ifconfig`,
  Windows returns a clear error pointing at the registry workaround.

8 new unit tests (4 spoof_mac + 3 proxy + 1 retry path) → 42/42 green.

## [0.27.1] - 2026-04-25
- Clippy cleanup: drop redundant `unwrap()` after `is_some` guard in
  iflist; replace `None::<Regex>.unwrap_or_else(|| ...)` with the
  direct regex in vendor_probe (Foscam model rule); use VendorHint
  initializer instead of mutating after `Default::default()`; fix
  `print_literal` in -sL header.
- No behavior change. Build remains warning-free.

## [0.27.0] - 2026-04-25
- `-sO`: IP protocol scan. New `ip_proto_scan` module probes 15
  IANA-listed protocols (TCP/UDP/ICMP/IGMP/GRE/ESP/AH/OSPF/PIM/SCTP
  /L2TP/IPv6 etc.). Each result row includes the protocol name,
  RFC, and a one-line common-usage hint — turns a router scan into
  a quick reference.
- `-S IP` / `--source-ip`: source-address spoofing on raw scans.
  Improvement vs nmap: warns (does not error) when the spoofed IP
  is not in any local subnet — replies will go to that IP and
  never reach us, so it's only useful for blind probes / decoy
  padding.
- `--ip-options SPEC`: insert IPv4 options into the raw header.
  Accepts named forms (`record-route`, `timestamp`, `lsrr IP1,IP2`,
  `ssrr IP1,IP2`) plus raw hex. NOP-padded to a 4-byte boundary;
  IHL bumped automatically. EvasionConfig.is_active /
  needs_layer3 now also true when these are set.

## [0.26.0] - 2026-04-25
- `-d` / `--debug` (repeatable): tagged debug logging. Each line is
  prefixed with a category — `[net]`, `[probe]`, `[parse]`, `[scan]`,
  `[evasion]`, `[script]` — so you can filter with `2>&1 | rg '^\[probe\]'`.
- `--script-trace`: emit one JSON Line per script-host execution
  (start / done / parse_error / runtime_error). Pipeable into `jq`.
- `--append-output`: writers (`-oN`/`-oG`/`-oJ`/`-oH`/`-oMd`/`-oX`)
  append instead of truncating. Useful for cron-driven scans that
  build a single rolling artifact.
- `--max-retries N`: connect-scan retries filtered ports up to N times.
  Only reissues on Filtered (timeouts) — Open and Closed are terminal.

## [0.25.0] - 2026-04-25
- `-F` / `--fast`: alias for `--top-ports 100`. Trivial nmap-compat.
- `-r` / `--no-randomize-ports`: explicit override that disables port
  shuffling even when `--randomize-ports` is enabled by a profile.
- `--exclude-ports SPEC`: drop matching ports from the list. Accepts
  numeric ranges AND a small alias table covering pentester-friendly
  names: ssh, smb, rdp, web, http, https, mail, dns, ftp, ldap, vnc,
  telnet, vpn, db, ics. Improvement over nmap: nmap requires exact
  service names from /etc/services.
- `--version-intensity N` (0-9, default 5): probe aggressiveness.
  Below 7 the TLS deep-handshake is skipped — halving service-probe
  time on hosts with many TLS ports. Pass 7+ to bring it back.
- `--PR`: ARP discovery for LAN targets. New `arp_ping` module sends
  ARP requests via pnet datalink and listens for replies; on LAN this
  is dramatically faster than TCP/ICMP ping. Auto-detects when a
  target sits in the same /24 as a local interface.
- `--PS [PORTS]` / `--PA [PORTS]` / `--PU [PORTS]`: nmap-compatible
  ping aliases. Currently route through the existing TCP-ping
  discovery path (the port list is what differentiates them in
  practice; raw SYN/ACK/UDP probes for discovery are deferred).

## [0.24.0] - 2026-04-25
- `--sW` TCP Window scan: ACK probe; classifies open/closed by the RST
  reply's TCP window value (open ports return non-zero on most stacks).
- `--sM` TCP Maimon scan: FIN+ACK probe; BSD-derived stacks drop on
  open ports and RST on closed.
- `--sL` list scan: resolve targets with PTR + family annotation, no
  probe traffic at all. Improves on nmap's `-sL` by also showing the
  reverse-DNS line and IPv4/IPv6 family for each address.
- `--iflist [TARGET]`: list local network interfaces with a route-to-
  target arrow when a target is given. Better than nmap's flat list —
  shows which adapter would be used for a specific destination.
- `--script-help`: print the catalog of built-in (and user) rhai
  scripts with the description parsed from each script's first comment
  line.

## [0.23.0] - 2026-04-24
- `--guide` reorganization: prepended a TOC and grouped all 16
  sections under 8 visual categories (ESSENTIALS, SCAN, EVASION &
  STEALTH, OUTPUT & PERSISTENCE, DNS & NETWORK INSPECTION,
  AUTOMATION & TOOLING, EXTENSIONS, MAINTENANCE) so 50+ flags are
  easier to navigate.
- TOC also surfaces a "rustymap --examples" tip at the top.

## [0.22.0] - 2026-04-24
- `--ble-scan SECONDS`: discover nearby Bluetooth LE devices and report
  address / RSSI / inferred class (phone, wearable, HID, …) / advertised
  services. Cross-platform: bluez D-Bus on Linux, WinRT on Windows,
  Core Bluetooth on macOS. Catches phones, smart watches, fitness
  trackers, and BLE IoT gadgets that never appear on the IP layer.
- Mobile device detection on the IP layer: 24 mobile-vendor OUIs
  (Xiaomi, Huawei, Motorola, Google Pixel, OnePlus, Oppo, Vivo, Nokia,
  NVIDIA Shield) classify hosts as `MobileDevice` when no typical
  desktop/server ports are open.
- ADB on port 5555 is now flagged as Android debug port (high
  confidence MobileDevice class).

## [0.21.0] - 2026-04-24
- Linux --sS diagnostics: when the raw TCP scanner runs a full scan and
  the receiver loop saw zero packets, print a platform-specific hint
  about iptables/conntrack dropping unsolicited SYN-ACK as INVALID, the
  exact `iptables -I INPUT ...` rule to allow it, and the --sT fallback.
- `--trace-raw`: log every raw TCP send/receive to stderr. Useful for
  confirming whether packets leave the NIC and whether replies come
  back — answers "kernel or network" when --sS returns only filtered.
- Privilege hint rewritten per-platform: Linux now surfaces the
  `setcap cap_net_raw,cap_net_admin=eip` durable fix alongside sudo,
  macOS explains BPF device ownership, Windows mentions --syn-emulated.

## [0.20.0] - 2026-04-24
- Deep vendor/model/firmware probe: when --sV is on and an HTTP-ish
  port (80/8080/8000/8443/443/81/8081/8888) is open, does a short GET /
  and pattern-matches against 19 vendor rules — Hikvision, Dahua, Axis,
  Reolink, Foscam, HP, Brother, Canon, Epson, MikroTik, Ubiquiti,
  TP-Link, Netgear, ASUS, Synology, QNAP, Cisco, Fortinet, pfSense,
  OPNsense. Extracts title, Server header, vendor name, model number,
  firmware version.
- `DeviceGuess.firmware` field added; surfaced in console output,
  HTML/Markdown reports, and JSON schema.

## [0.19.0] - 2026-04-24
- `--completions SHELL`: generate shell completion scripts (bash, zsh,
  fish, powershell, elvish). Pipe into the matching rc file:
  `rustymap --completions bash > /etc/bash_completion.d/rustymap`.

## [0.18.0] - 2026-04-24
- Safety rail: target lists larger than 4096 hosts are rejected unless
  `--confirm-large` is passed. Prevents accidental `-p- /16` scans that
  would eat hours.
- Better DNS failure hints: distinguishes unreachable resolver,
  NXDOMAIN, and missing A/AAAA, and suggests the right fix.

## [0.17.0] - 2026-04-24
- `--examples`: new recipe book of 16 copy-paste starting points for
  common recon/pentest tasks.
- `-D` alias for `--decoys` (nmap-standard short form).
- CHANGELOG.md now shipped with the repo.

## [0.16.0] - 2026-04-24
- Embed `data/cves.json` and all six scripts from `scripts/` in the binary
  via `include_str!`, so a fresh release works stand-alone with useful
  defaults.
- CVE correlation and built-in scripts now run automatically when the
  user doesn't pass `--cve-db` / `--script`.
- Opt-out flags: `--no-builtin-cves`, `--no-builtin-scripts`.
- Drop the explicit `rustls-pki-types` dependency (re-exported by
  `rustls::pki_types`).

## [0.15.1] - 2026-04-24
- Migrate `trust-dns-resolver` → `hickory-resolver 0.24` — closes
  RUSTSEC-2024-0421 (idna Punycode advisory).
- Add 30 unit tests covering `parse_ports`, `top_ports::top`,
  `traceroute::parse_hop_line`, `xml_out::escape`, `output::reason_for`.
- Fix: port 5101 duplicated in `TOP_200` (caught by the new test).
- Clippy cleanup: `ScanMeta` type alias, suppress too-many-args on
  `run_syn_emulated`, drop redundant `&ref` binding, switch to
  `.is_multiple_of()`.

## [0.15.0] - 2026-04-23
- `--iL FILE`: read targets from a file (one per line, # comments ok).
- `--oX FILE`: nmap-compatible XML output (subset of xmloutputversion
  1.05 schema). `-oA` also writes `.xml`.
- `--decoy-random N`: append N random non-private decoy IPs.
- `--max-rate PPS`: approximate per-host packet cap via
  `scan_delay = 1000/PPS ms` when no explicit delay was set.

## [0.14.0] - 2026-04-23
- `--stats-every SEC`: periodic scan progress events.
- `--data-string STR` / `--data-hex HEX`: custom payload on raw probes
  (overrides random padding from `--data-length`).
- `--script-arg KEY=VAL`: repeatable arguments forwarded to Rhai scripts
  as the global `args` map.
- `--list-scans`: dump the SQLite scan history and exit.
- `--open`: filter output to open ports only, even with `-v`.

## [0.13.0] - 2026-04-23
Major nmap parity batch:
- `--exclude SPEC` / `--exclude-file FILE`: drop IPs/CIDRs from targets.
- `-A` / `--aggressive`: shortcut for `--sV -O --traceroute` and
  auto-loads `scripts/`.
- `--top-ports N`: scan the N most common TCP ports.
- `--reason`: per-port reason annotation (`syn-ack`, `rst`,
  `conn-refused`, `no-response`, `icmp-port-unreach`, `udp-response`).
- `--randomize-hosts`: shuffle target order.
- `--oA PREFIX`: write all output formats with one flag.
- `-R` / `--force-reverse-dns`: PTR every target IP.
- `--host-timeout SEC`: per-host deadline (TCP connect path).

## [0.12.0] - 2026-04-23
- Rework `web/index.html`: live filter on scans list, colour-coded
  status badges, per-scan summary stats, hosts sorted by # open ports,
  mobile-friendly layout, HTML escaping on user-controlled fields.

## [0.11.0] - 2026-04-23
- `--tui`: two-pane ratatui results browser (host list + per-host
  detail with ports, services, TLS info). Navigate with ↑↓/jk/PgUp/PgDn,
  `q` or Esc to exit.

## [0.10.0] - 2026-04-23
- Surface scan diff in HTML/Markdown reports (`newly open`, `no-longer
  open`, per-port state transitions). Custom Tera templates can read
  `host.diff.{new_open, closed_now, state_changes}`.

## [0.9.0] - 2026-04-23
- `--traceroute`: shell out to system `tracert`/`traceroute`, parse the
  hop table, print it inline.
- `--topology FILE`: render all trace paths as a Graphviz DOT graph.
- `--trace-hops N`: max TTL (default 20).

## [0.8.0] - 2026-04-23
- `DnsEnumReport.base_a` / `base_aaaa` split explicitly; AAAA shows up
  in `--dns-enum` even when system routing hides v6.
- `--ipv4-only` / `--ipv6-only`: filter resolved targets per family.
- Connect-scan, service probe, and TLS probe were already
  `IpAddr`-generic and work transparently over IPv6.

## [0.7.0] - 2026-04-23
- `data/cves.json`: 25 well-known CVEs with regex matching (Heartbleed,
  Shellshock, vsftpd 2.3.4 backdoor, EternalBlue, BlueKeep, Log4Shell,
  regreSSHion, Spring4Shell, ProxyLogon, FortiOS CVE-2024-21762, …).
- `scripts/`: six rhai scripts — `smb-exposed`, `tls-deprecated`,
  `tls-cert-issues`, `cleartext-protocols`, `default-cred-likely`,
  `old-openssh`.
- Rhai engine now exposes `service.tls.{negotiated, subject, issuer,
  not_after, self_signed, expired, key_bits, san}` for cert-aware
  scripts.

## [0.6.0] - 2026-04-23
- Real TLS handshake on TLS-likely ports (443, 465, 636, 853, 993, 995,
  5061, 8443, 9443) via rustls, cert parsing via x509-parser. Surfaces
  negotiated protocol version, subject DN, issuer, SANs, validity,
  key bits, self-signed/expired flags.
- SNI uses the target hostname when known so vhost-fronted servers
  return their real cert.

## [0.5.0] - 2026-04-22
- `--resume <ID|last>`: pick up an interrupted scan from SQLite. Saved
  scan-type/targets/ports are reapplied; hosts already persisted are
  skipped; new results land under the same scan id.
- DB additions: `scan_meta`, `completed_hosts`, `latest_incomplete`.

## [0.4.0] - 2026-04-22
- `--sS` driver-less fallback on Windows when Npcap is missing: uses
  SO_LINGER=0 so `close()` emits RST instead of FIN/ACK teardown.
- `--syn-emulated`: force the emulated path explicitly.

## [0.3.1] - 2026-04-22
- Clean up all 20 clippy warnings: type aliases in `db.rs`, while-let
  conversions in raw packet receiver loops, `.clamp()` over
  `.min().max()`, `Default` derive on `JitterMode`, allow attrs for
  legitimately many-arg scan entry points.

## [0.3.0] - 2026-04-18
- Built-in self-updater: `--update` fetches the latest GitHub release,
  verifies the archive, and replaces the current binary in place.
- `--check-update`: read-only version check against the GitHub API.

## [0.2.0] - 2026-04-18
- Device classification (auto-detect routers, IP cameras, printers,
  NAS, IoT) via MAC OUI + port patterns + banner heuristics.
- DNS enum improvements: wildcard detection, AXFR, reverse DNS, CT
  logs awareness.
- Firewall evasion: TCP timestamps, decoy pre-ping, TTL jitter, new
  `ghost` preset.

## [0.1.1] - pre-0.2
- Windows console fix: enable VT processing and UTF-8 codepage on
  startup so colour output and unicode box-drawing render correctly.

## [0.1.0] - initial
Initial release: TCP connect, SYN (raw), FIN/NULL/Xmas, ACK, UDP,
idle-scan, ICMP ping, service probes, OS fingerprinting, SQLite
persistence, HTML/Markdown/JSON output, rhai scripting engine, CVE
correlation framework, web dashboard, evasion preset system.
