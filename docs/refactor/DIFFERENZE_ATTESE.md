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
