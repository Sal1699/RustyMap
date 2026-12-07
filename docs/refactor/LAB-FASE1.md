# Fase 1 — pacchetto lab (gate del motore)

Richiede il lab reale (Kali + container Docker). Li lanci **tu**: io non ho
accesso di rete. Branch: `refactor/fase-1-engine`. "Prima" = `main`@v0.132.0
(la baseline 0.4 già misurata: 1126 richieste, 13.24s su MSF2+DVWA). "Dopo" =
questo branch.

Il gate della Fase 1 chiede: **richieste per porta web prima/dopo, tempi
(speedup), diff dei risultati (tutte spiegate in `DIFFERENZE_ATTESE.md`), nuovi
flag.** Le differenze volute sono D1a…D1m in `DIFFERENZE_ATTESE.md`.

## Blocco unico (incolla su Kali — ADATTA gli IP dei target)

```bash
set -e
cd ~/RustyMap                      # <-- ADATTA
git fetch origin && git checkout refactor/fase-1-engine && git pull --ff-only
cargo build --release
BIN="$PWD/target/release/rustymap"; OUT="$PWD/docs/refactor/fase1"; mkdir -p "$OUT"

# ---- 1) richieste/porta + tempi DOPO (confronta con 0.4: 1126 req, 13.24s) ----
"$BIN" 172.17.0.2 172.17.0.3 -sV --script --script-stats --force-scripts \
    -oJ "$OUT/fase1-findings.json" | tee "$OUT/fase1-stats.txt"
#   ATTESO: le richieste su :80 scendono molto (cache 1.3b: GET / = 1 richiesta);
#   fase script piu' veloce della baseline 0.4 (riporta il fattore).

# ---- 2) -oJ v2: schema_version 2 + script_findings ----
jq '.schema_version, (.script_findings|length)' "$OUT/fase1-findings.json"
#   ATTESO: 2  e  N>0 (i finding degli script ora sono anche in JSON).

# ---- 3) P3 Grafana (era FN in 0.5): ora deve trovarla ----
docker rm -f pos-grafana 2>/dev/null; docker run -d --name pos-grafana \
    -e GF_SERVER_HTTP_PORT=8080 grafana/grafana:latest; sleep 60
G=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' pos-grafana)
"$BIN" "$G" -sV --script --force-scripts -p 8080 | tee "$OUT/fase1-grafana.txt"
#   ATTESO: finding http-grafana-login (prima 0).

# ---- 4) nome-servizio su porte non standard (1.1) ----
docker rm -f svc-8081 svc-9443 svc-2222 2>/dev/null
docker run -d --name svc-8081 -p 18081:80  nginx:alpine
docker run -d --name svc-2222 -p 12222:22  linuxserver/openssh-server 2>/dev/null || true
# HTTPS su 9443: un nginx TLS o un target reale del lab; altrimenti salta.
"$BIN" <IP-nginx>  -sV -p 8081 -oJ "$OUT/svc-8081.json"   # ATTESO service.name="http"
"$BIN" <IP-ssh>    -sV -p 2222 -oJ "$OUT/svc-2222.json"   # ATTESO service.name="ssh"
"$BIN" <IP-https>  -sV -p 9443 -oJ "$OUT/svc-9443.json"   # ATTESO name="http" tunnel="ssl"
jq '.hosts[].ports[] | {port, name: .service.name, tunnel: .service.tunnel}' "$OUT"/svc-*.json

# ---- 5) nuovi flag: timeout + concorrenza + perimetro + http args ----
"$BIN" 172.17.0.2 -sV --script --force-scripts --script-concurrency 1  -oJ "$OUT/seq.json"
"$BIN" 172.17.0.2 -sV --script --force-scripts --script-concurrency 16 -oJ "$OUT/par.json"
diff <(jq -S '.script_findings' "$OUT/seq.json") <(jq -S '.script_findings' "$OUT/par.json") \
    && echo "OK: parallelo == sequenziale (stesso set di finding)"
"$BIN" 172.17.0.2 -sV --script --force-scripts --script-timeout 5 >/dev/null && echo "timeout flag ok"
"$BIN" 172.17.0.2 -sV --script --force-scripts --script-args http.follow=false >/dev/null && echo "http.follow ok"

# ---- 6) diff risultati prima/dopo (solo differenze VOLUTE di DIFFERENZE_ATTESE) ----
git stash -u 2>/dev/null || true
git checkout main && cargo build --release
"$BIN" 172.17.0.2 172.17.0.3 -sV --script --force-scripts -oJ "$OUT/prima.json" || true
git checkout refactor/fase-1-engine && cargo build --release
diff <(jq -S '.script_findings // []' "$OUT/prima.json") \
     <(jq -S '.script_findings' "$OUT/fase1-findings.json") | tee "$OUT/fase1-diff.txt"
#   NB: "prima" (main) non ha script_findings in JSON -> il diff mostra l'aggiunta.
#   Confronta i finding reali via console se serve.

echo; echo ">>> Incollami: fase1-stats.txt (richieste/porta + tempi), lo speedup vs 0.4,"
echo ">>> l'esito P3 Grafana, i name/tunnel di svc-*, e l'esito del diff seq/par."
```

## Accettazione del gate (sez. 6 del doc)
- [ ] richieste per porta web **scese** vs 0.4 (GET / → 1) e fase script più veloce (riporta ×)
- [ ] nessuno script oltre `--script-timeout` + 1s
- [ ] diff risultati = solo differenze volute (D1a…D1m)
- [ ] P3 Grafana: da 0 a 1 finding
- [ ] 8081→http, 2222→ssh, 9443→http+ssl
- [ ] `-oJ`: `schema_version` = 2, `script_findings` presente, jq-parseable

Con questi dati chiudo il gate, decido se alzare `SCRIPT_SWEEP_LIMIT` (≥256) in
base ai tempi, e (dopo tuo ok) bump a v0.134 + push.
