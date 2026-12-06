// @name: redis-no-auth
// @description: Flag Redis instances that accept commands without authentication
// @category: db
// @severity: critical
// @tags: redis, no-auth, owasp-a01
// @references: https://redis.io/docs/manual/security/
//
// Active read-only probe (0.6): send "INFO server" and read the reply, instead
// of guessing from the passively-collected banner.
//   bulk reply containing "redis_version:" -> no password set  -> critical
//   "-NOAUTH ..."                           -> password required -> no finding
//   "-DENIED ..."                           -> protected mode    -> info
//   anything else / no reply                -> no finding
// INFO is read-only; it never changes server state.
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 6379 && p.port != 6380 { continue; }
    let resp = tcp_send(host.ip, p.port, "INFO server\r\n", 2500);
    if type_of(resp) != "string" || resp == "" { continue; }
    if resp.contains("redis_version:") {
        findings.push(#{
            severity: "critical",
            port: p.port,
            message: "Redis accepts commands without authentication (INFO returned server info) — set requirepass or bind to localhost"
        });
    } else if resp.contains("-NOAUTH") {
        // password required — reachable but authenticated, not an exposure
    } else if resp.contains("-DENIED") {
        findings.push(#{
            severity: "info",
            port: p.port,
            message: "Redis in protected mode (INFO denied) — not exposed to anonymous commands, but port is reachable"
        });
    }
}
