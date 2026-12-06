# Stato del refactor scripting

Versione corrente: v0.132.0 · Fase in corso: 0 · Branch previsto: `refactor/fase-0-baseline`
Ultimo aggiornamento: 2026-12-06 — ricognizione (sez. 4) completata, nessuna modifica al codice.

## Avanzamento
- [x] 0.1 Test compilazione + lint metadati (baseline a cricchetto) — `all_builtin_scripts_parse` esisteva già (verificato: fallisce col nome dello script su errore di sintassi); aggiunto `meta_lint_ratchet` + `tests/data/meta_lint_baseline.txt` (253 violazioni iniziali, tutte `description` < 20 char; 0 violazioni name/severity/category)
- [x] 0.2 Statistiche di rete per script + flag `--script-stats` — thread-local col nome script (guard RAII) + contatori globali (http/tcp/byte/net_ms/tot_ms/err/to + per-porta), `record_net`/`record_total` nei 4 fn di rete, tabella a fine scansione. Test `script_stats_accounting`. JSON `script_stats` DIFFERITO a 1.7 (schema output). Misura reale su lab in 0.4.
- [ ] 0.3 `cargo xtask script-audit` (ricalcolo metriche + SCHEMI.md) + workspace/xtask
- [ ] 0.4 Baseline sul lab (`--script-stats` + JSON) — richiede l'utente su Kali
- [ ] 0.5 Corpus negativo (bersagli anti-falso-positivo) — richiede l'utente su Kali
- [ ] 0.6 Correzioni immediate (redis-no-auth, old-openssh, http-grafana-login, banner porta-80)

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

## Metriche
| Metrica | Stima (sez.2) | v0.132 misurata | Ultima misura |
|---|---|---|---|
| File `.rhai` | 607 | **607** (confermato: 607 `include_str!`) | — |
| Test sugli script | 0 | **0** (confermato) | — |
| Tutte le altre (porte fisse, ==302, duplicati, http/https-da-porta, @cve, descrizioni corte, …) | vedi sez.2 | **da misurare in 0.3** | — |

## Decisioni
- (2026-12-06) **D0 → ripiego.** Crate solo-binario; split `lib.rs` su 160 moduli è invasivo → test come `#[cfg(test)]` dentro i moduli (es. in fondo a `scripting.rs`, possono chiamare `build_engine` privato); per ciò che `xtask` deve eseguire a runtime, sottocomandi nascosti del binario. (Segue il documento.)
- (2026-12-06) **Workflow override.** Questo documento sostituisce la regola di memoria "just ship (commit+tag+push, no pre-confirm)". Qui: branch per fase, commit piccoli/atomici, **niente push/tag/bump-versione senza ok esplicito**, STOP+report+conferma a fine fase.
- (2026-12-06) **Lab non-turnkey.** I passi 0.4/0.5 (e i fixture reali) li esegue l'utente su Kali con i comandi che fornisco io.
- (2026-12-06) **Repo non fmt-clean.** `cargo fmt --check` segnala diff in molti file pre-esistenti (benches, adaptive_timing, apk_scan, …). NON eseguo un `cargo fmt` globale (fuori scope, inquinerebbe i commit del refactor): formatto solo i file che tocco (scripting.rs è gia' pulito). Un fmt globale + `cargo fmt --check` in CI è lavoro della Fase 5 (o un commit separato su tua richiesta).
- (2026-12-06) **Baseline clippy `--all-targets` = 8 warning** (tutti pre-esistenti nei test-target; 0 in scripting.rs). Da formalizzare in 0.3; i miei commit non la devono superare.
- (2026-12-06) **"fai tutte le fasi"** (utente): avanzo in autonomia fase per fase senza fermarmi ai gate, come consente la sez. 1.2; mi fermo solo alle condizioni dure della sez. 1.3 (lab, cancellazione .rhai [2.4], dep non in 3.6, cambi di risultato oltre il previsto, test pre-esistente rotto). Niente push/tag senza ok.

## Discrepanze rispetto all'analisi
- I numeri di sez. 2 sono **stime**: valgono solo dopo 0.3. Confermati finora per lettura: `Finding`/`ServiceInfo` senza `name`; `extra` non esposto; http_get crea un Client per chiamata; redirect seguiti di default; body 8192 char; `run_scripts` senza trace; 0 test script.

## Differenze di comportamento approvate
(nessuna ancora — vedi `DIFFERENZE_ATTESE.md` quando esisterà)

## Problemi aperti / domande per Salvatore
- OK a creare un **workspace** (`[workspace] members=["xtask"]` + `.cargo/config.toml`) in 0.3? (additivo, non tocca il crate principale)
- OK a partire dal branch `refactor/fase-0-baseline` da `main`@v0.132.0?
- Conferma che i passi lab (0.4/0.5) li lanci tu su Kali con i comandi che ti darò.
