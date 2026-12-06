// @name: http-iis-banner
// @description: Microsoft IIS
// @category: http
// @severity: info
// @tags: http, banner, version
// @author: rustymap
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 80 && p.port != 443 && p.port != 8080 && p.port != 8443
        && p.port != 8000 && p.port != 8888 { continue; }
    let svc = p.service;
    if type_of(svc) != "map" { continue; }
    let s = "";
    if type_of(svc.banner) == "string" { s += svc.banner.to_lower() + " "; }
    if type_of(svc.product) == "string" { s += svc.product.to_lower() + " "; }
    if type_of(svc.version) == "string" { s += svc.version.to_lower() + " "; }
    if s == "" { continue; }
    if s.contains("microsoft-iis") {
        findings.push(#{ severity: "info", port: p.port, message: `Microsoft IIS: ${s.trim()}` });
    }
}
