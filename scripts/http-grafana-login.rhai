// @name: http-grafana-login
// @description: Grafana detected
// @category: http
// @severity: info
// @tags: http, detect
// @author: rustymap
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 80 && p.port != 443 && p.port != 8080 && p.port != 8443 && p.port != 8000 && p.port != 8888 { continue; }
    let scheme = if p.port == 443 || p.port == 8443 { "https" } else { "http" };
    let base = `${scheme}://${host.ip}:${p.port}`;
    // nx-guard: probe a nonsense path WITHOUT following redirects (1.3a). A real
    // Grafana 302-redirects unknown paths to /login; following it would land on
    // the 200 login page (which contains "grafana") and wrongly trip the
    // answers-200-to-everything guard below, hiding the real Grafana (lab P3).
    let nx = http_request(#{ url: `${base}/rustymap_nx_9z8y7x7`, follow: false, timeout_ms: 2500 });
    let nx200 = type_of(nx.body) == "string" && nx.status == 200;
    let nxlo = if type_of(nx.body) == "string" { nx.body.to_lower() } else { "" };
    let resp = http_get(`${base}/login`, 3000);
    if type_of(resp.body) != "string" { continue; }
    let lo = resp.body.to_lower();
    if (resp.status == 200 || resp.status == 401 || resp.status == 302 || resp.status == 403) && lo.contains("grafana") {
        if resp.status == 200 && nx200 && nxlo.contains("grafana") { continue; }
        // The word "grafana" alone also appears on blog posts / docs that merely
        // mention it. Require a product-specific indicator (0.6): the Grafana
        // webpack asset path, or /api/health returning its {"database":...} JSON.
        let strong = lo.contains("public/build/");
        if !strong {
            let health = http_get(`${base}/api/health`, 2500);
            if type_of(health.body) == "string" {
                let hlo = health.body.to_lower();
                strong = hlo.contains("database") && (hlo.contains("version") || hlo.contains("commit"));
            }
        }
        if !strong { continue; }
        findings.push(#{ severity: "info", port: p.port, message: `Grafana detected (${base}/login)` });
    }
}
