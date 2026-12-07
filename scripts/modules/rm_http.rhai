// rm/http — pure helpers over an http response map (no network). Import with:
//   import "rm/http" as http;
//   let r = http_get(url, 3000);
//   if http::ok(r) && http::body_has(r, "grafana") { ... }

// 2xx success.
fn ok(resp) { resp.status >= 200 && resp.status < 300 }

// The request was redirected at least once (manual-redirect chain, D1).
fn redirected(resp) { resp.redirects.len() > 0 }

// Case-insensitive substring test on the response body (guards non-strings).
fn body_has(resp, needle) {
    type_of(resp.body) == "string" && resp.body.to_lower().contains(needle.to_lower())
}
