# Fase 0 — pacchetto lab (0.4 baseline + 0.5 corpus + 0.6 verifica)

Questi passi richiedono il lab reale (Kali + container Docker) e li lanci **tu**:
io non ho accesso di rete al lab. Build su Kali come sempre
(`cargo build --release`, 3 binari). I **risultati** vanno in `LAB_VALIDATION.md`
e l'output grezzo (già oscurato) in `docs/refactor/baseline/`.

Branch: `refactor/fase-0-baseline`. "Prima" = commit `5118ac6` (pre-0.6);
"Dopo" = `HEAD` (post-0.6).

---

## 0.4 — Baseline con `--script-stats`

Obiettivo: durata della fase script, richieste per porta web, risultati per
servizio/gravità. `--script-stats` stampa a fine scansione una tabella
per-script (http/tcp/udp, byte, net_ms, tot_ms, errori, timeout) + totali
per-porta. `-oJ` salva i finding in JSON.

```bash
mkdir -p docs/refactor/baseline
BIN=./target/release/rustymap

# Target Docker del lab (adatta gli IP). --force-scripts perché oltre 8 host
# gli script integrati sono disattivati (SCRIPT_SWEEP_LIMIT=8).
$BIN 172.17.0.2 172.17.0.3 -sV --script --script-stats --force-scripts \
    -oJ docs/refactor/baseline/fase0-findings.json \
    | tee docs/refactor/baseline/fase0-stats.txt

# (facoltativo) scansione più ampia del /24 di casa
$BIN 192.168.1.0/24 -sV --script --script-stats --force-scripts \
    -oJ docs/refactor/baseline/fase0-findings-24.json \
    | tee docs/refactor/baseline/fase0-stats-24.txt
```

Registra in `LAB_VALIDATION.md` (sezione nuova "Refactor scripting — Fase 0"):
- durata totale della fase script (riga finale `--script-stats`);
- le 5-10 righe per-script più lente (colonna `tot_ms`);
- i totali **per porta web** (sezione per-porta della tabella) — servono per
  confrontarli con la stima di ~380 richieste della sez. 2;
- conteggio finding per **gravità** e per **servizio** (dal JSON `-oJ`).

> Accettazione 0.4: i totali per porta web hanno lo stesso ordine di grandezza
> delle ~380 richieste stimate. Se no, annota la differenza e la causa.

---

## 0.5 — Corpus anti-falso-positivo (+ casi positivi)

Costruisci i bersagli con Docker. Porte host scelte per non collidere col lab.

### Negativi (NON devono produrre il finding)

```bash
mkdir -p corpus/www

# N1 — pagina statica che NOMINA prodotti senza esserli
cat > corpus/www/index.html <<'HTML'
<html><body>
<h1>Come siamo migrati da Grafana e Jenkins</h1>
<p>Articolo su Grafana, Jenkins, WordPress, Confluence e GitLab.</p>
</body></html>
HTML
docker run -d --name neg-article -p 8091:80 \
  -v "$PWD/corpus/www:/usr/share/nginx/html:ro" nginx:alpine

# N2 — Redis con password
docker run -d --name neg-redis-auth -p 6379:6379 \
  redis:7 redis-server --requirepass secret123

# N3 — Redis in protected mode (nessuna password, accesso da IP non-loopback)
docker run -d --name neg-redis-prot -p 6380:6379 \
  redis:7 redis-server --protected-mode yes

# N4 — OpenSSH Ubuntu aggiornato (banner con suffisso -Ubuntu, su porta 22)
docker run -d --name neg-ssh --hostname neg-ssh -p 22:22 ubuntu:22.04 \
  bash -c 'apt-get update && apt-get install -y openssh-server && \
           mkdir -p /run/sshd && /usr/sbin/sshd -D'

# N5 — server "rispondi a tutto" 200
printf 'server { listen 80; location / { return 200 "ok"; } }\n' > corpus/all200.conf
docker run -d --name neg-all200 -p 8092:80 \
  -v "$PWD/corpus/all200.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine

# N6 — soft-404 (pagina "not found" ma con status 200)
printf 'server { listen 80; location / { return 200 "<h1>Pagina non trovata</h1>"; } }\n' > corpus/soft404.conf
docker run -d --name neg-soft404 -p 8093:80 \
  -v "$PWD/corpus/soft404.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine
```

| # | Bersaglio | Atteso (dopo 0.6) |
|---|---|---|
| N1 | nginx:8091 che cita Grafana/Jenkins/WordPress | **nessun** finding grafana/jenkins/wordpress (0.6c: serve l'indizio di prodotto) |
| N2 | Redis:6379 con `requirepass` | **nessun** finding redis-no-auth (0.6a: `-NOAUTH`) |
| N3 | Redis:6380 protected mode | redis-no-auth = **info** (0.6a: `-DENIED`) |
| N4 | OpenSSH Ubuntu su :22 | old-openssh = **medium** (0.6b backport), **non** critical |
| N5 | nginx:8092 "tutto 200" | nessun finding da sonde a pagina-controllo inesistente (nx-guard) |
| N6 | nginx:8093 soft-404 | nessun finding da controlli `not_baseline` |

### Positivi (DEVONO produrre il finding — verificano le correzioni)

```bash
# P1 — nginx reale su porta non standard 8000 (in elenco 0.6d)
docker run -d --name pos-nginx8000 -p 8000:80 nginx:alpine
# P2 — nginx reale su 8081 (NON in elenco: limite noto, vedi sotto)
docker run -d --name pos-nginx8081 -p 8081:80 nginx:alpine
# P3 — Grafana vero
docker run -d --name pos-grafana -p 3000:3000 grafana/grafana:latest
# P4 — Redis aperto (senza password, raggiungibile)
docker run -d --name pos-redis-open -p 6381:6379 redis:7 \
  redis-server --protected-mode no
```

| # | Bersaglio | Atteso |
|---|---|---|
| P1 | nginx:8000 | http-nginx-banner = finding su 8000 (0.6d) |
| P2 | nginx:8081 | **nessun** finding — **limite noto**: 8081 non è nell'elenco porte web; risolto in 1.1 col nome-servizio |
| P3 | grafana:3000 | http-grafana-login = finding (ha `public/build/` + `/api/health`) — ma 3000 non è in elenco porte, vedi nota |
| P4 | redis:6381 | redis-no-auth = **critical** (0.6a: `redis_version:`) |

> **Limiti noti (by design in Fase 0):** gli elenchi di porte restano fissi
> finché il nome-servizio per-porta non arriva in **1.1**. Quindi 8081 e 9443
> non sono coperti, e SSH su 2222 non attiva old-openssh (porta 22 fissa).
> Grafana su 3000 richiede che 3000 sia tra le porte scansionate **e** tra
> quelle web dello script; se vuoi testare Grafana ora, mappala su una porta in
> elenco (`-p 8080:3000`). Questi casi misurano il **tasso di FN residuo**, non
> sono regressioni.

Per ogni bersaglio scrivi in `LAB_VALIDATION.md` l'atteso e il **misurato**, e
calcola il tasso di falsi positivi attuale.

---

## 0.6 — Confronto prima/dopo

```bash
# DOPO (HEAD attuale)
$BIN <ip-bersaglio> -sV --script --force-scripts -oJ dopo.json

# PRIMA (pre-0.6)
git stash   # se hai modifiche locali
git checkout 5118ac6 -- scripts/
cargo build --release
$BIN <ip-bersaglio> -sV --script --force-scripts -oJ prima.json
git checkout HEAD -- scripts/   # ripristina
cargo build --release

diff <(jq -S . prima.json) <(jq -S . dopo.json)
```

> Accettazione 0.6: sul corpus **negativo** i finding spariscono (N1-N4), sul
> **positivo** restano (P1, P3*, P4). *P3 con la porta rimappata in elenco.

---

## Dopo il lab

Incollami: la tabella `--script-stats`, i conteggi per gravità/servizio, e per
ogni riga del corpus l'atteso-vs-misurato + il tasso di FP. Con quei dati chiudo
il **gate della Fase 0** e li riporto qui e in `STATO.md`.
