# Stato del refactor scripting

Versione corrente: v0.132.0 · Fase in corso: 1 · Branch: `refactor/fase-0-baseline`
Ultimo aggiornamento: 2026-12-07 — **Fase 0 COMPLETA + GATE CHIUSO (PASS).** Lab Kali eseguito dall'utente (0.4 baseline + 0.5 corpus + 0.6 before/after), risultati in [`../../LAB_VALIDATION.md`](../../LAB_VALIDATION.md) sez. "Refactor scripting — Fase 0". **Gate PASS** (FP=0/6, TP=2/3) con **2 issue aperti non-regressivi**: (#1) P3 Grafana FN = bug runtime HTTP → candidato Fase 1.3a; (#2) N4 CVE-correlator sovrasta il backport di old-openssh → riconciliazione finding = Fase 4. Procedo in **Fase 1** (motore) come da "fai tutte le fasi".

## Avanzamento
- [x] 0.1 Test compilazione + lint metadati (baseline a cricchetto) — `all_builtin_scripts_parse` esisteva già (verificato: fallisce col nome dello script su errore di sintassi); aggiunto `meta_lint_ratchet` + `tests/data/meta_lint_baseline.txt` (253 violazioni iniziali, tutte `description` < 20 char; 0 violazioni name/severity/category)
- [x] 0.2 Statistiche di rete per script + flag `--script-stats` — thread-local col nome script (guard RAII) + contatori globali (http/tcp/byte/net_ms/tot_ms/err/to + per-porta), `record_net`/`record_total` nei 4 fn di rete, tabella a fine scansione. Test `script_stats_accounting`. JSON `script_stats` DIFFERITO a 1.7 (schema output). Misura reale su lab in 0.4.
- [x] 0.3 `cargo xtask script-audit` + workspace/xtask — creato il workspace (`[workspace] members=["xtask"] resolver="2"` + `.cargo/config.toml` alias + crate `xtask/`, dep regex/serde/serde_json). Lo strumento analizza staticamente `scripts/*.rhai`, ricalcola tutte le metriche sez.2, classifica i 5 schemi, scrive tabella Markdown + `docs/refactor/metrics/0.132.0.json` (baseline ufficiale) + `docs/refactor/SCHEMI.md`. Modalità `--check` per CI (confronta con l'ultimo JSON, fallisce se una metrica peggiora — verificato in entrambe le direzioni). `clippy -D warnings` verde su xtask; `cargo check -p rustymap` invariato (0 warning) col workspace.
- [x] 0.4 Baseline sul lab (`--script-stats` + JSON) — **FATTO su Kali (2026-12-07)**: MSF2+DVWA, 13.24s, 1126 richieste (80→1125, 3306→1), 18 finding, ~560 richieste/host-web vs stima 380 (1.5×, stesso ordine). **Accettazione PASS.** Dettaglio in `LAB_VALIDATION.md`.
- [x] 0.5 Corpus negativo+positivo — **FATTO su Kali (2026-12-07)**: 6 negativi (N1-N6) + 4 positivi (P1-P4). **FP = 0/6 (0%)**, **FN = 1/3 (Grafana P3)**. N4 parziale (CVE-correlator), P3 fail (bug runtime HTTP). **Accettazione PASS** (FP=0, TP≥2/3).
- [x] 0.6 Correzioni immediate — **codice fatto** (4 commit) + **before/after empirico Kali (2026-12-07)**: negativi 0 FP dopo, positivi P1/P4 restano, P3 FN preesistente (non regressione 0.6). 0.6a redis messaggio migliorato + N3 ora info; 0.6c neg-article pulito; 0.6d nginx banner ok.
  - 0.6a `redis-no-auth`: sonda attiva `INFO server` (read-only) → `redis_version:`=critical / `-NOAUTH`=nessun finding / `-DENIED`=info. (service-reasoner → tcp-probe)
  - 0.6b `old-openssh`: banner con suffisso `Ubuntu-/Debian-/FreeBSD-` nel range regreSSHion → **medium** (backport probabile) invece di critical. RHEL/CentOS senza suffisso → fix completo in 3.3.
  - 0.6c `http-grafana-login`: oltre a "grafana" serve un indizio di prodotto (`public/build/` nel body, o `/api/health` con `database`+`version`/`commit`).
  - 0.6d 6 banner (`http-{nginx,apache,openresty,caddy,lighttpd,iis}-banner`): da sola porta 80 all'elenco porte web `80,443,8080,8443,8000,8888` + `port: p.port`. **Limite noto:** 8081/9443 fuori elenco finché 1.1 non porta il nome-servizio per-porta.
  - Verifica dev-box: `all_builtin_scripts_parse` + `meta_lint_ratchet` verdi (nessuna descrizione toccata → baseline 0.1 invariata); metriche a cricchetto non peggiorano → baseline `0.132.0.json` ancora valida.

## Fase 1 — piano (2026-12-07, segue il documento senza deviazioni)

Branch: `refactor/fase-1-engine` (da `refactor/fase-0-baseline`@`9bac02d`; Fase 0 non ancora unita a `main`, quindi parto dalla punta della fase precedente — sez. 1.4).

**Ordine (come da doc):** 1.3a → 1.3b → 1.1 → 1.2 → 1.4 → 1.7 → 1.6. Commit piccoli e atomici, debug prima di ogni commit (fmt + clippy --all-targets ≤ baseline 8 + test).

**1.3b — cache HTTP per-scansione + single-flight: FATTO.** Cache globale (chiave = host-in-esame + metodo + URL + header-script + digest body + follow) con celle `Arc<OnceLock<Arc<HttpOutcome>>>` (single-flight, corretto anche quando 1.6 parallelizza); solo GET/HEAD/OPTIONS (POST no → read-only marker in Fase 4); errori/timeout/scope-deny in cache (porta morta non ri-sondata); tetto 256 MiB; `http_cache_clear()` a inizio fase nei due runner. `from_cache` ora reale. La liberazione **per-host** (invece che a fine fase) arriva col runner host-major in 1.6. +1 unit-test (GET ripetuta = 1 richiesta, POST no). **Chiave con host-in-esame** per evitare poisoning cross-host su URL con hostname.

**1.3a — trasporto, client HTTP condiviso, perimetro (con 1.5): CORE FATTO** (client OnceLock Policy::none + pool + DNS legato al perimetro; `scope_check` su HTTP/TCP/UDP; `http_request` GET/HEAD/OPTIONS/POST + `follow`; nuova risposta con `headers_map`/`raw_headers`/`title`/`location`/`redirects`/`final_url`/`truncated`/`elapsed_ms`/`from_cache`; `http.max_body` 256 KiB streaming; `--script-unsafe-scope`; 7 unit-test verdi). **1.3a COMPLETA:** aggiunti `favicon_hash(host,port)` (mmh3 Shodan via crate `murmur3` 0.5; pinned a `mmh3.hash("foo")==-156908512` dai doc PyPI + `base64.encodebytes` parità Python; fallback `<link rel=icon>` same-origin; 2 test) e fix script **P3 Grafana** (sonda nx `follow:false`). POST "safe+read-only" gating DIFFERITO a Fase 4 (manca il parse `@safety`); per ora `http_request` POST è scope-checked come l'esistente `http_post`. SDK list in `guide.rs` aggiornata (http_request/favicon_hash + campi nuovi http_get). **Dep nuova: `murmur3` 0.5** (sez. 3.6 lo consente esplicitamente).
- File: `src/scripting.rs` (client `OnceLock`, `scope_check`, redirect manuali, `http_request`, riscrittura interna `http_get`/`http_post`), `src/cli.rs` (`--script-unsafe-scope`), `src/guide.rs` (sync), `docs/refactor/DIFFERENZE_ATTESE.md`.
- Deps nuove: nessuna (reqwest/base64/once_cell già presenti; niente crate `url` → join redirect fatto a mano).
- **Compat forzata (sez. 3.2 batte la tabella 1.3a):** `http_get.headers` RESTA `String` ("k: v\r\n"); la mappa header minuscola è esposta come **campo nuovo `headers_map`** (+`raw_headers`), così nessun tipo cambia. Da far approvare al gate.
- Comportamenti nuovi (→ `DIFFERENZE_ATTESE.md`): redirect `Policy::none()` + follow manuale ≤5 **solo in-scope** (prima: default reqwest ≤10 ovunque); body 8192 char → `http.max_body` 256 KiB byte (streaming); perimetro blocca destinazioni fuori host (DNS/redirect/TCP). I 219 `==302` restano inattivi (http_get segue ancora i redirect) → nessuna regressione per gli script attuali che usano IP literal.
- Rischi: client `OnceLock` con UA/connect-timeout fissati al build (per-request timeout via `RequestBuilder::timeout`); risolutore DNS legato al perimetro (`reqwest::dns::Resolve`); stato globale (SCOPE/HTTP_CFG) finché 1.6 non introduce `ScanCtx` (D2) — i net-test serializzano con un `Mutex`.
- Misure: unit-test con `TcpListener` locale (riuso conn, redirect in/out-scope, header-map, troncamento body, Host via hostname di scope). Lab = NEEDS-KALI (richieste/porta prima/dopo con `http.follow=false`; P3 Grafana).

**P3 (Grafana FN) causa confermata:** nx-guard in `http-grafana-login.rhai:19` scambia il 302 della pagina-nonsense per 200 perché i redirect sono seguiti → la sonda nx va a `/login` (200, contiene "grafana") → `continue`. Fix: la sonda nx userà `http_request(#{follow:false})` (abilitato da 1.3a). Correzione script = commit dedicato dopo 1.3a, documentata in `DIFFERENZE_ATTESE.md`.

## Mappa del codice (ricognizione sez. 4, nomi/percorsi reali)

1. **Crate** — SOLO binario: **non esiste `src/lib.rs`**; ~160 `mod` dichiarati in `src/main.rs`. → **D0 si applica** (i test in `tests/` non possono importare `scripting`).
2. **Script integrati** — `scripting::builtin_scripts() -> Vec<(&'static str,&'static str)>` (`src/scripting.rs:172`): lista esplicita di `include_str!("../scripts/<name>.rhai")`, 607 voci. `build.rs` **non** c'entra (serve solo a linkare npcap su Windows). Le firme TOML useranno lo stesso meccanismo.
3. **Motore Rhai** — `rhai = "1.18"`, feature **`["sync"]`** (niente `metadata`, niente `serde`). `build_engine()` (`scripting.rs:889`, `Engine::new()`), **`set_max_operations(5_000_000)`** (`897`). ~30 fn native: `tcp_send`(903)/`udp_send`(932) blocking std→String, `http_get`(1065)/`http_post`(1110), `json_parse`(1212)/`to_json`, `is_private_ip`(1051), `dns_resolve`(1255), hash (md5/sha1/sha256/sha512/md4/hmac*/crc32), regex_*, base64/hex/url_*, rand_*, sleep_ms. **AST compilato per-script dentro il runner (non cachato)**. Runner: **`run_inline`**(1357, script integrati) e **`run_scripts`**(1423, path utente via `discover_scripts`) — **quasi duplicati; `run_scripts` NON ha `trace_event`**. Niente `on_progress`, `StaticModuleResolver`, moduli Rhai.
4. **Rete** — `http_get`/`http_post` costruiscono un **`reqwest::blocking::Client` NUOVO a ogni chiamata** (no pool, handshake TLS per richiesta); rustls; `danger_accept_invalid_certs(true)`; UA `"rustymap/script"`; timeout clamp 50..30000ms; **redirect = default reqwest (segue fino a 10 → il `== 302` non scatta mai)**; body = `resp.text()` (scarica tutto) poi `.chars().take(8192)` (**8192 caratteri**, non byte, applicato dopo il download); header come singola String `"k: v\r\n"`. Nessun async/`block_on`.
5. **Servizi** — `ServiceInfo` (`src/service_probe.rs:11`) = `{product, version, extra, banner, tls:Option<TlsInfo>}`. **Niente `name`, niente `tunnel`.** `host_to_map` (`scripting.rs:20`) espone: host `{ip,hostname,up,ports[],os{...}}`; per porta `{port,state,service{product,version,banner,tls{...}}}`. **NON espone `extra`.**
6. **Risultati** — `Finding` (`scripting.rs:11`) = `{script:String, host:String, port:Option<u16>, severity:String, message:String}` (Serialize/Deserialize). Console: `print_findings`(1497). In JSON/XML via la pipeline report (campi esatti per formato da verificare in 1.7).
7. **Moduli sovrapposti (esistono tutti)** — `cpe_match.rs`, `cve.rs`, `exploit_refs.rs`, `tls_probe.rs` (`TlsInfo`), `jarm.rs`, `ldap_enum.rs`, `brute_smb.rs`; `is_private_ip` esiste (fn Rhai @1051 + helper Rust). KEV: in `exploit_refs` + feed CISA (cfg. VALIDATION_*). Da ispezionare a fondo alle Fasi 1.7 / 3 / 6.
8. **CLI** — `--script`(cli.rs:743), `--script-arg`(949), `--script-trace`(568), `--script-args-file`(625), `--script-help`(1029), `--no-builtin-scripts`(987), `--no-builtin-cves`(983), `--script-list/info/category/tag/severity/cve/catalog`(1355–1382). **`SCRIPT_SWEEP_LIMIT=8`** (`main.rs:3549`), gate `count>8 && !args.force_scripts` (esiste `--force-scripts`). **Non esistono (nessuna collisione):** `--script-stats`, `--script-concurrency`, `--script-timeout`, `--script-record`, `--script-new`, `--script-test`, `--signatures`, `--script-unsafe-scope`.
9. **Test & CI** — solo `.github/workflows/release.yml` (release, bloccata da billing). **Nessun workflow di test CI.** `clippy -D warnings` VERDE su rustymap/rustycap/rustyping (lib+bin) da v0.131.0; `--all-targets` da misurare → **baseline clippy**. **MSRV non dichiarata** (no `rust-version`), edition 2021. Test: ~762 unit nel bin; **0 test sugli script .rhai** (conferma sez. 2).
10. **Lab** — `LAB_VALIDATION.md` è un **log di promozione tier**, non una guida "avvia-lab". Lab reale = /24 di casa + container Docker (MSF2 `172.17.0.2`, DVWA `172.17.0.3`) + Kali (`192.168.1.79`), **gestito a mano dall'utente**. → 0.4/0.5 e i fixture reali richiedono comandi da passare all'utente.

## Metriche (misurate in 0.3 — baseline `docs/refactor/metrics/0.132.0.json`)
| Metrica | Stima (sez.2) | v0.132 misurata |
|---|---|---|
| File `.rhai` | 607 | **607** ✓ |
| Porte fisse (`port !=`/`==` N) | 592 | **598** |
| http/https scelto dalla porta | 291 | **294** |
| Controlli `== 302` | 219 | **219** ✓ |
| Uso nome servizio (`.name` nel codice) | 1 | **0** (vedi Discrepanze) |
| Coppie duplicate (sorgente esatto, no commenti/spazi) | 27 | **7** (14 file, 7 gruppi) |
| "Dati-come-codice" (skeleton mascherato str+num) | 493/607 | **499** file in **9** gruppi |
| `@description` < 20 char o assente | 257 | **253** (= baseline 0.1) |
| `@cve` / `@references` | 7 / 9 | **7 / 9** ✓ |
| `json_parse` / `http_post` / `args` | 0 / 0 / 0 | **0 / 0 / 0** ✓ |
| Metadati mancanti (name/desc/cat/sev) | — | **0 / 0 / 0 / 0** |
| Test sugli script | 0 | **0** ✓ |
| Schemi A–E: http / udp / tcp / service-reasoner / port-state | "5 schemi, ~81%" | **320 / 3 / 14 / 185 / 85** = 607 (100%, 0 bespoke) |

## Decisioni
- (2026-12-06) **D0 → ripiego.** Crate solo-binario; split `lib.rs` su 160 moduli è invasivo → test come `#[cfg(test)]` dentro i moduli (es. in fondo a `scripting.rs`, possono chiamare `build_engine` privato); per ciò che `xtask` deve eseguire a runtime, sottocomandi nascosti del binario. (Segue il documento.)
- (2026-12-06) **Workflow override.** Questo documento sostituisce la regola di memoria "just ship (commit+tag+push, no pre-confirm)". Qui: branch per fase, commit piccoli/atomici, **niente push/tag/bump-versione senza ok esplicito**, STOP+report+conferma a fine fase.
- (2026-12-06) **Lab non-turnkey.** I passi 0.4/0.5 (e i fixture reali) li esegue l'utente su Kali con i comandi che fornisco io.
- (2026-12-06) **Repo non fmt-clean.** `cargo fmt --check` segnala diff in molti file pre-esistenti (benches, adaptive_timing, apk_scan, …). NON eseguo un `cargo fmt` globale (fuori scope, inquinerebbe i commit del refactor): formatto solo i file che tocco. Un fmt globale + `cargo fmt --check` in CI è lavoro della Fase 5 (o un commit separato su tua richiesta).
- (2026-12-07, **correzione**) **Nessun `rustfmt.toml` e nessun file rustfmt-default-clean.** `scripting.rs` alla punta fase-0 (`9bac02d`) ha **37 blocchi di diff** con `rustfmt` default → l'affermazione 2026-12-06 "scripting.rs è già pulito" era errata. Lo stile della codebase (firme multi-param su poche righe, catene lunghe su una riga) non coincide con i default di rustfmt e non c'è config che lo imponga. Quindi in Fase 1 **non lancio rustfmt** (riscriverebbe codice pre-esistente non mio): il codice nuovo segue a mano lo stile circostante; `clippy -D warnings` (lib+bin) resta il gate di qualità verde. Il `cargo fmt` globale + eventuale `rustfmt.toml` resta lavoro di Fase 5.
- (2026-12-06) **Baseline clippy `--all-targets` = 8 warning** (tutti pre-esistenti nei test-target; 0 in scripting.rs). Da formalizzare in 0.3; i miei commit non la devono superare.
- (2026-12-06) **"fai tutte le fasi"** (utente): avanzo in autonomia fase per fase senza fermarmi ai gate, come consente la sez. 1.2; mi fermo solo alle condizioni dure della sez. 1.3 (lab, cancellazione .rhai [2.4], dep non in 3.6, cambi di risultato oltre il previsto, test pre-esistente rotto). Niente push/tag senza ok.
- (2026-12-06) **Workspace (0.3).** Creato `[workspace] members=["xtask"] resolver="2"` nel `Cargo.toml` radice + `.cargo/config.toml` (alias `xtask = "run --package xtask --"`) + crate `xtask/` (dep `regex`/`serde`/`serde_json`, tutte già in albero → sez. 3.6 ok). `resolver="2"` riproduce la feature-resolution che il crate edition-2021 già usava da solo → nessun effetto sul binario principale (`cargo check -p rustymap` invariato, 0 warning). xtask non è mai spedito (bin di sviluppo).
- (2026-12-06) **Duplicati: due definizioni.** (a) *Sorgente esatto* (senza commenti/spazi/metadati, NO mascheramento letterali) = **7 coppie / 14 file** — è la definizione letterale della sez. 0.3. (b) *Mascherato* (string/template/numeri → placeholder) = **499 file in 9 gruppi** ≈ la stima "493/607 dati-come-codice". La stima "27 coppie" usava un mascheramento parziale non riprodotto; i due numeri misurati (7 e 499) la delimitano. Il convertitore `sig-migrate` della Fase 2 lavorerà sui **gruppi mascherati**.
- (2026-12-06) **5 schemi = classificazione per primitiva** (primo-match, partizione completa): `http-probe` / `udp-probe` / `tcp-probe` / `service-reasoner` / `port-state`. Copre 607/607 (0 bespoke). L'analisi originale aveva *contato* 5 schemi senza descriverli; `SCHEMI.md` ora li descrive (nome, struttura, riconoscitore, esempio, elenco file). Nota: il taglio "per primitiva" è più grossolano dei 9 skeleton mascherati — entrambe le viste sono nei dati.

## Discrepanze rispetto all'analisi
- I numeri di sez. 2 erano **stime**: dalla 0.3 valgono i misurati (tabella Metriche sopra). Confermati per lettura: `Finding`/`ServiceInfo` senza `name`; `extra` non esposto; http_get crea un Client per chiamata; redirect seguiti di default; body 8192 char; `run_scripts` senza trace; 0 test script.
- **`service_name_use` = 0 (stima 1).** Il riconoscitore cerca `.name` nel codice (escluse le righe `// @name:`). `ServiceInfo` non ha `name`, quindi nessuno script può usarlo: 0 è il valore corretto; la stima "1" era un conteggio spurio.
- **Porte fisse 598 vs 592 e http/https 294 vs 291:** misure leggermente superiori alle stime (le stime erano su campione). Direzione invariata (≈tutti gli script hanno porte fisse).
- **Coppie duplicate 7 vs 27:** vedi Decisioni → la 0.3 misura il *sorgente esatto* (7); il fenomeno "dati-come-codice" è catturato dalla metrica mascherata (499 file).

## Differenze di comportamento approvate
(nessuna ancora — vedi `DIFFERENZE_ATTESE.md` quando esisterà)

## Problemi aperti / domande per Salvatore
- ~~Workspace in 0.3?~~ **FATTO** (green-light da "fai tutte le fasi"): additivo, `cargo check -p rustymap` invariato.
- ~~Branch `refactor/fase-0-baseline` da `main`@v0.132.0?~~ **FATTO.**
- **0.4/0.5 (lab):** li lanci tu su Kali con i comandi che ti darò (vedi avanzamento). Condizione dura sez. 1.3.
