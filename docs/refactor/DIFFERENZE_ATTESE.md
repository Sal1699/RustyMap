# Differenze di comportamento approvate

Registro delle **correzioni volute** (sez. 3.1 del documento di refactor): ogni
modifica che può cambiare l'output degli script, con la sua motivazione. Le
regressioni NON vanno qui: vanno corrette. Il diff empirico prima/dopo sul lab
chiude ogni voce (NEEDS-KALI finché non arriva).

Convenzione: `v0.1xx` = versione in cui la differenza è introdotta; "misura" =
come si verifica (unit-test locale e/o lab).

---

## Fase 1 — 1.3a (trasporto, client condiviso, perimetro)

### D1a — Redirect: `Policy::none()` + follow manuale, solo in-scope
- **Prima:** il `Client` reqwest seguiva i redirect col default (fino a 10, verso
  qualsiasi host).
- **Dopo:** il client usa `redirect(Policy::none())`; il nostro livello segue i
  redirect a mano, **un hop alla volta, max 5, solo verso destinazioni dentro il
  perimetro**, registrando la catena (`redirects`) e l'URL finale (`final_url`).
  Un redirect fuori perimetro **non viene seguito**: lo script riceve la risposta
  3xx (con `location`) invece del contenuto finale.
- **Motivo:** decisione D1 + obiettivo di sicurezza 1.5 (nessun contatto fuori
  perimetro via redirect). Riduce anche i loop di redirect.
- **Compat:** `http_get(url)` **continua a seguire i redirect** (dentro il
  perimetro), quindi gli script attuali che usano IP-literal e restano
  sull'host non cambiano risultato. I 219 controlli `status == 302` restano
  **codice inattivo** (http_get segue ancora i 302) finché la Fase 2 non li
  migra a `follow:false`. Chi vuole vedere il 3xx usa `http_request(#{follow:false})`.
- **Misura:** unit-test redirect in-scope (seguito) e out-scope (bloccato +
  tracciato). Lab: `--script-args http.follow=false` per il diff "non seguire
  mai". NEEDS-KALI.

### D1b — Perimetro (`scope_check`) su ogni operazione di rete
- **Prima:** `http_get`/`http_post`/`tcp_send`/`udp_send` accettavano qualsiasi
  destinazione; un `--script` di terze parti poteva contattare host arbitrari
  (esfiltrazione).
- **Dopo:** ogni destinazione passa da `scope_check`. Consentite solo: l'IP
  dell'host in esame (thread-local) e gli hostname che risolvono a quell'IP
  secondo la tabella del perimetro (costruita dai target della scansione). Ogni
  altra destinazione è rifiutata, tracciata (`scope_denied`) e conteggiata.
  Il risolutore DNS del client è legato alla tabella: nessuna risoluzione esce
  dal perimetro. `--script-unsafe-scope` disattiva il controllo (con avviso).
- **Motivo:** sicurezza operativa 3.3 / 1.5. Nessun canale laterale (DNS,
  redirect, TCP) aggira il controllo.
- **Compat:** gli script integrati usano `host.ip` (= host in esame) → sempre
  in-scope. Nessun cambiamento atteso per loro.
- **Misura:** unit-test scope_check (IP self ok, IP altro negato, hostname in
  tabella ok, hostname ignoto negato, bypass unsafe).

### D1c — Limite del body: 8192 caratteri → `http.max_body` byte (default 256 KiB)
- **Prima:** il body era troncato a `.chars().take(8192)` (8192 caratteri) dopo
  aver scaricato tutto.
- **Dopo:** il body si legge in streaming fino a `http.max_body` byte (default
  **256 KiB**), con `truncated: true` se tagliato.
- **Motivo:** decisione 1.3a. Un marcatore oltre gli 8192 caratteri ora è
  visibile → più rilevazioni possibili (e `title` affidabile). Rischio teorico:
  qualche marcatore in più potrebbe aumentare i FP; da osservare sul lab.
- **Compat:** campo `body` invariato di nome/tipo (stringa). I campi vecchi di
  `http_get` (`status`, `body`, `headers`) restano identici.
- **Misura:** unit-test di troncamento. Diff FP/FN sul lab. NEEDS-KALI.

### D1d — Header come mappa: campo NUOVO `headers_map` (non `headers`)
- **Nota di compat (sez. 3.2 batte la tabella 1.3a):** la tabella della nuova
  risposta HTTP chiama `headers` la mappa a chiavi minuscole. Ma `http_get`
  restituiva già `headers` come **stringa** e la 3.2 impone di non cambiarne il
  tipo. Quindi: `headers` resta **stringa** (compat); la **mappa** a chiavi
  minuscole (header ripetuti uniti con `, `, `set-cookie` come array) è il campo
  **nuovo** `headers_map`; `raw_headers` espone gli header originali. Da far
  approvare al gate: è l'unica deviazione dalla tabella, forzata dalla compat.

### P3 — `http-grafana-login`: la sonda nx userà `follow:false` (dopo 1.3a)
- **Prima (bug, lab 0.5):** la guardia nx a `http-grafana-login.rhai:19` scambia
  il 302 della pagina-nonsense per un 200 (i redirect sono seguiti), conclude
  "il server risponde grafana a tutto" e salta la **vera** Grafana (FN su P3).
- **Dopo:** la sonda nx usa `http_request(#{follow:false})` → il 302 resta 302 →
  `nx200 = false` → la guardia non scatta → Grafana rilevata.
- **Motivo:** correzione del FN P3 (lab 2026-12-07). La guardia "risponde-a-tutto"
  è sempre stata pensata per un 200 reale, non per un 3xx seguito.
- **Misura:** lab P3 (pos-grafana su 8080) deve passare da 0 finding a 1
  finding `http-grafana-login`. NEEDS-KALI.

## Fase 1 — 1.3b (cache HTTP per-scansione + single-flight)

### D1e — Richieste sicure deduplicate nella scansione
- **Prima:** ogni `http_get`/`http_post` faceva una richiesta di rete; molti
  script ripetevano `GET /` e la stessa pagina-controllo (~380/porta web, 0.4).
- **Dopo:** le richieste **sicure** (GET/HEAD/OPTIONS) sono messe in cache per
  scansione con single-flight (chiave = host-in-esame + metodo + URL + header
  dello script + digest del body + flag follow). Una `GET /` ripetuta da N
  script costa **una** richiesta; le altre leggono dalla cache (`from_cache=true`).
  POST **non** è in cache (il marcatore read-only arriva con `@safety` in Fase 4).
- **Motivo:** obiettivo misurabile 0.4 (ridurre le richieste per porta web).
- **Compat:** due script che chiedono lo stesso URL ora ricevono la **stessa**
  risposta (quella in cache). Per sonde di sola lettura (detection) è corretto
  e deterministico. Nessuno script `safe` dipende dal ri-eseguire una GET per
  vedere un cambiamento.
- **Errori/timeout in cache:** anche uno `status:0` (porta morta, timeout,
  rifiuto di perimetro) va in cache → una porta morta non viene interrogata
  200 volte. In una scansione reale la tabella del perimetro è fissa per la
  fase, quindi un rifiuto resta un rifiuto (la chiave include l'host in esame).
- **Memoria:** tetto `cap` 256 MiB; oltre il tetto la cache smette di
  memorizzare nuove chiavi (serve ancora quelle presenti). La liberazione
  **per-host** (anziché a fine fase) arriva col runner host-major in 1.6.
- **Misura:** unit-test `http_cache_dedups_safe_requests` (GET ripetuta = 1 sola
  richiesta di rete; POST non deduplicata). Lab: `GET /` su una porta web deve
  scendere a 1 richiesta. NEEDS-KALI.

## Fase 1 — 1.1 (nome servizio + tunnel in ServiceInfo)

### D1f — `ServiceInfo` ha `name` e `tunnel` (additivo)
- **Prima:** `ServiceInfo` = {product, version, extra, banner, tls}. Nessun nome
  di servizio; lo schema http/https veniva dedotto dal numero di porta.
- **Dopo:** due campi nuovi, compilati dal probe che ha trovato la
  corrispondenza (`set_service_name` in `probe()`):
  - `name`: nome stile nmap-service-probes ("http", "ssh", "redis"…), da banner
    (`SSH-`, `HTTP/`), poi prodotto, poi default della porta; `None` se ignoto;
  - `tunnel`: `"ssl"` quando il servizio è dietro TLS. HTTP dietro TLS →
    name="http", tunnel="ssl" (così `base_url` in 1.2 produce `https://`).
- **Compat (3.2):** campi SOLO aggiunti. In `host_to_map` `name`/`tunnel`/`extra`
  stanno **dentro** `p.service` (`p.service.name`, `p.service.tunnel`,
  `p.service.extra`) → i campi esistenti `p.service.product/version/banner/tls`
  restano invariati. In JSON/XML i nuovi campi compaiono solo quando presenti
  (`skip_serializing_if = None`) → nessun output esistente cambia.
- **Nota interpretativa:** il doc dice "esponi p.service (il nome)"; per non
  rompere la compat (oggi `p.service` è la mappa del servizio) il nome è
  `p.service.name`. Deviazione minima, forzata dalla 3.2, da confermare al gate.
- **Follow-up 1.1-JSON (dopo lab Fase 1):** il lab ha notato che il campo JSON
  `service` veniva dal lookup per-porta (`service_name(p.port)`), non da
  `ServiceInfo.name`. Ora `json_out` preferisce il nome **rilevato**
  (`ServiceInfo.name`) e aggiunge `tunnel`, con fallback al lookup per-porta
  quando `-sV` non ha nominato il servizio. Il valore del campo `service` può
  quindi cambiare per le porte con servizio rilevato (es. 8080 "http-alt"→"http"):
  è l'intento di 1.1 (servizio, non numero di porta). Porte senza `-sV` =
  invariate. NEEDS-KALI (minore): ri-verifica `jq '.hosts[].ports[].service'`.
- **Misura:** unit-test `service_name_from_banner_product_and_port` +
  `https_sets_http_name_and_ssl_tunnel`. Lab: HTTP su 8081 → name="http";
  HTTPS su 9443 → name="http"+tunnel="ssl"; SSH su 2222 → name="ssh". NEEDS-KALI.

## Fase 1 — 1.4 (soft-404) — ADDITIVO

Nessuna differenza sugli script esistenti: 1.4 aggiunge solo `looks_like_404(resp)`
+ `http.soft404_threshold`. Il baseline per-porta è costruito con richieste
sicure (GET ai path random) che finiscono in cache (1.3b). Lo usano il motore di
firme in Fase 2 e gli script migrati; nessuno script `safe` attuale lo chiama.
Misura: unit-test (risponde-a-tutto, 404 reale, soft-404 custom). Sul lab, i
controlli `not_baseline` dovranno sopprimere i FP sui server "rispondi-a-tutto"
(N5/N6 del corpus 0.5). NEEDS-KALI quando la Fase 2 cabla `not_baseline`.

## Fase 1 — 1.7 (Finding v2)

### D1g — Deduplicazione dei finding per (host, port, title)
- **Prima:** ogni `findings.push(...)` di uno script diventava un finding
  distinto; due script che emettevano lo stesso identico finding (stesso
  host/porta/titolo) producevano due righe.
- **Dopo:** i finding con lo stesso `(host, port, title)` collassano in uno
  (severità e confidenza massime, elenco degli script che l'hanno prodotto,
  unione delle CVE). `title` di default = nome dello script → due script
  **diversi** restano separati (titoli diversi); si fondono solo i veri
  duplicati. **Console byte-identica** per gli script esistenti (title = nome
  script, stesso formato riga).
- **Motivo:** D4 / 1.7 (un solo formato di risultato + dedup).
- **Misura:** unit-test `dedup_merges_by_host_port_title`. Sul lab il conteggio
  finding può **calare** solo se c'erano duplicati esatti; i 18 della 0.4 non
  dovrebbero cambiare (titoli distinti per script). NEEDS-KALI.

### D1h — `evidence` passa da redact(); enum serializzati minuscoli
- I campi nuovi (`evidence`, `confidence`, `kind`, ecc.) compaiono solo quando
  valorizzati (`skip_serializing_if`). `evidence` è sempre mascherata da
  `redact()`. Nessun campo vecchio perso. Additivo.

### D1i — JSON `schema_version` 1 → 2 + sezione `script_findings` (1.7b)
- Il report JSON rinomina `schema` in `schema_version` e lo porta a **2**
  (evoluzione sancita da 3.2/1.7), e aggiunge l'array `script_findings`
  (Finding v2) — prima i finding degli script erano **solo console**. XML: i
  finding sono DIFFERITI (formato nmap-compat, rischio parser). Additivo lato
  dati host; il rename di `schema` è l'unico cambio di nome campo. NEEDS-KALI:
  verificare che `-oJ` resti jq-parseable e che `script_findings` compaia.

## Fase 1 — 1.6 (esecuzione)

### D1l — Ordine dei finding ora deterministico (ordinato)
- **Prima:** i finding erano in ordine di inserimento script-major (script1 tutti
  gli host, poi script2…).
- **Dopo:** con l'esecuzione parallela l'ordine di inserimento non è
  deterministico, quindi i finding vengono **ordinati** per `(host, port, title,
  script)` prima della dedup. Il **set** di finding è invariato; cambia solo
  l'ordine (ora stabile → diff più pulito). Il diff lab usa `jq -S` (ordine-
  indipendente) → nessun impatto sull'accettazione 3.1.
- **Motivo:** 1.6 parallelismo + determinismo.

### D1m — Timeout per-script reale (default 30s)
- **Prima:** `set_max_operations` limitava la CPU ma non l'attesa di rete (uno
  script con 6 porte × 2 richieste × 3s poteva bloccarsi ~36s).
- **Dopo:** `--script-timeout` (30s) impone una deadline wall-clock: `on_progress`
  termina gli script CPU-bound oltre la deadline, e le chiamate di rete clampano
  il timeout al tempo residuo. Uno script terminato lascia una voce `timeout`
  nel trace/stats, nessun panico. Normalmente nessuno script sfora 30s (il più
  lento in 0.4 era 6.1s) → nessun cambiamento atteso sugli script reali.
- **Isolamento:** un errore o un panico in uno script non ferma gli altri.
- **Misura:** unit-test (timeout, isolamento, parallelo==sequenziale). Lab: fase
  script più veloce della baseline 0.4 (quante volte) + nessuno script oltre
  deadline+1s. NEEDS-KALI.

## Fase 2 — 2.2 (convertitore script→firme)

Il convertitore cambia volutamente alcuni comportamenti (tabella sez. 2.2 del
doc). Per i 173 convertiti:

### D2a — Porta fissa → servizio/contenuto (banner-form)
- **Prima:** lo script banner filtrava su porta/e fisse (`p.port != N`) poi
  cercava la parola nel banner/product/version.
- **Dopo:** la firma banner usa `service = []` (qualsiasi servizio) +
  `source = "svc_text"` + `regex = (?i)WORD`; le porte vecchie restano come
  `ports_hint` (solo avviso, non filtro). La firma scatta quindi su QUALSIASI
  porta il cui `svc_text` contiene la parola — è l'intento "servizio/contenuto,
  non numero di porta". Può emettere su porte dove lo script vecchio non
  guardava (raro: il `svc_text` deve davvero contenere la parola, cioè `-sV`
  ha rilevato quel prodotto lì).

### D2b — Porta fissa → `service=["http"]` (http-form)
- Gli script http semplici convertiti filtravano su porte web fisse; la firma
  usa `service=["http"]` + `[sig.match]` (path/status/all_words), quindi scatta
  su qualsiasi servizio http rilevato (non solo le porte elencate), con
  `ports_hint` come avviso. Lo schema http/https viene dal servizio (`base_url`,
  1.2), non dal numero di porta.

### D2c — Messaggi statici; message dinamici persi
- I messaggi con template (`` `nginx: ${s.trim()}` ``) diventano statici
  (`@description` o la parte letterale del push). Il contenuto dinamico (la
  stringa runtime) non è più nel messaggio.

Parità vs script vecchio verificata dalla 2.3 (differenziale). Gli script
**non convertiti** (434) restano Rhai, invariati. NEEDS-KALI: diff finding
reali sul lab quando le firme saranno embeddate.

## Fase 1 — 1.2 (helper nativi + moduli) — ADDITIVO

Nessuna differenza di comportamento sugli script esistenti: 1.2 aggiunge solo
nuove funzioni native (`web_ports`, `base_url`, `svc_text`, `has_service`,
`port_is`) e un risolutore di moduli statici (`rm/util`, `rm/http`, `rm/banner`),
più `p.ip`/`p.hostname` su ogni porta. Gli script che non li usano non cambiano.
Il valore (schema http/https dal servizio e non dalla porta, fine delle porte
fisse) si realizza quando gli script migrano in Fase 2; l'uso corretto è
dimostrato dal test `example_script_using_helpers`.
