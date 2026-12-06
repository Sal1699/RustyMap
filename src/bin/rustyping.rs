//! rustyping — RustyMap's native `nping`-style probe / latency tool.
//!
//! A lightweight, cross-platform, *unprivileged* packet-prober: it does not
//! need raw sockets (so it works the same on Windows and Linux without root).
//! Two modes today — TCP connect-probe (nping's `--tcp-connect` equivalent)
//! and UDP probe — each reporting per-probe state + RTT and an aggregate
//! loss / min-avg-max summary, like `ping`/`hping3 -S`/`tcping`.
//!
//! Raw packet crafting (custom TCP flags, ICMP, ARP) is a deliberate
//! follow-up: it needs root + per-OS raw-socket handling, which belongs in
//! the main `rustymap` raw engine, not this portable utility.

use clap::Parser;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(
    name = "rustyping",
    version,
    about = "RustyMap companion: unprivileged TCP/UDP probe + latency (nping-style)"
)]
struct Cli {
    /// Target host or IP
    host: String,

    /// TCP connect-probe (default)
    #[arg(long, group = "mode")]
    tcp: bool,

    /// UDP probe (send a datagram, wait for a reply)
    #[arg(long, group = "mode")]
    udp: bool,

    /// Destination port(s): single, comma list, or range — e.g. `80`,
    /// `22,80,443`, `8000-8010` (ranges capped at 1024 ports)
    #[arg(short = 'p', long, default_value = "80")]
    port: String,

    /// Probes to send per port (0 = run continuously until Ctrl-C)
    #[arg(short = 'c', long, default_value_t = 5)]
    count: u32,

    /// Delay between probes, milliseconds
    #[arg(long, default_value_t = 1000)]
    delay: u64,

    /// Per-probe timeout, milliseconds
    #[arg(long, default_value_t = 2000)]
    timeout: u64,

    /// UDP payload to send (string; empty = zero-length datagram)
    #[arg(long, default_value = "")]
    data: String,

    /// Force IPv4 when the host resolves to both A and AAAA records.
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    ipv4: bool,

    /// Force IPv6 when the host resolves to both A and AAAA records.
    #[arg(short = '6', long = "ipv6")]
    ipv6: bool,

    /// Emit one JSON object (probes + stats) instead of the human-readable
    /// lines — for `jq`/pipelines. Printed once at the end (on Ctrl-C in `-c 0`).
    #[arg(long = "json")]
    json: bool,
}

/// Outcome of a single probe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Reachable/answered, with the round-trip time.
    Up(Duration),
    /// Actively refused (TCP RST / ICMP port-unreachable), with RTT.
    Refused(Duration),
    /// No response within the timeout.
    Timeout,
}

impl Outcome {
    fn rtt(self) -> Option<Duration> {
        match self {
            Outcome::Up(d) | Outcome::Refused(d) => Some(d),
            Outcome::Timeout => None,
        }
    }
    /// A probe "counts as received" when we got any answer (up or refused) —
    /// both prove the host is reachable, like nping/ping reply accounting.
    fn received(self) -> bool {
        !matches!(self, Outcome::Timeout)
    }
    fn label(self) -> &'static str {
        match self {
            Outcome::Up(_) => "open/reply",
            Outcome::Refused(_) => "refused",
            Outcome::Timeout => "no-response",
        }
    }
}

fn tcp_probe(addr: SocketAddr, timeout: Duration) -> Outcome {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => Outcome::Up(start.elapsed()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Outcome::Refused(start.elapsed())
        }
        Err(_) => Outcome::Timeout,
    }
}

fn udp_probe(addr: SocketAddr, payload: &[u8], timeout: Duration) -> Outcome {
    use std::io::ErrorKind;
    let bind: &str = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = match UdpSocket::bind(bind) {
        Ok(s) => s,
        Err(_) => return Outcome::Timeout,
    };
    // Connect the socket so the kernel delivers an ICMP port-unreachable for a
    // closed port back to us (on an *unconnected* socket those ICMP errors are
    // dropped, so a closed port would be indistinguishable from filtered).
    if sock.connect(addr).is_err() {
        return Outcome::Timeout;
    }
    let _ = sock.set_read_timeout(Some(timeout));
    let start = Instant::now();
    if let Err(e) = sock.send(payload) {
        // A pending ICMP unreachable can surface on send for a connected socket.
        return if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset) {
            Outcome::Refused(start.elapsed())
        } else {
            Outcome::Timeout
        };
    }
    let mut buf = [0u8; 2048];
    match sock.recv(&mut buf) {
        Ok(_) => Outcome::Up(start.elapsed()),
        // Linux surfaces the ICMP port-unreachable as ConnectionRefused;
        // Windows as ConnectionReset. Either way the port is closed.
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset) => {
            Outcome::Refused(start.elapsed())
        }
        Err(_) => Outcome::Timeout,
    }
}

/// min / avg / max over the RTTs we actually recorded. `None` if empty.
fn rtt_stats(rtts: &[Duration]) -> Option<(Duration, Duration, Duration)> {
    if rtts.is_empty() {
        return None;
    }
    let min = *rtts.iter().min().unwrap();
    let max = *rtts.iter().max().unwrap();
    let sum: Duration = rtts.iter().sum();
    let avg = sum / (rtts.len() as u32);
    Some((min, avg, max))
}

/// Population standard deviation of the RTTs (ping's "mdev"). `None` if empty.
fn rtt_mdev(rtts: &[Duration]) -> Option<Duration> {
    if rtts.is_empty() {
        return None;
    }
    let n = rtts.len() as f64;
    let mean = rtts.iter().map(|d| d.as_secs_f64()).sum::<f64>() / n;
    let var = rtts
        .iter()
        .map(|d| {
            let diff = d.as_secs_f64() - mean;
            diff * diff
        })
        .sum::<f64>()
        / n;
    Some(Duration::from_secs_f64(var.sqrt()))
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Parse a port spec into an ordered, de-duplicated list. Accepts a single
/// port, a comma list, and `A-B` ranges (reversed ranges are tolerated).
/// Ranges are capped so a typo like `1-65535` can't explode the probe plan.
fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    const MAX_RANGE: u32 = 1024;
    let mut out: Vec<u16> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for tok in spec.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((a, b)) = tok.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid port '{}'", a.trim()))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid port '{}'", b.trim()))?;
            let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
            if (hi as u32 - lo as u32) + 1 > MAX_RANGE {
                return Err(format!("port range '{tok}' too large (max {MAX_RANGE})"));
            }
            for p in lo..=hi {
                if seen.insert(p) {
                    out.push(p);
                }
            }
        } else {
            let p: u16 = tok
                .parse()
                .map_err(|_| format!("invalid port '{tok}'"))?;
            if seen.insert(p) {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        return Err("no ports specified".to_string());
    }
    Ok(out)
}

/// Sleep up to `ms` milliseconds but wake early (in <=100ms steps) if the run
/// flag is cleared, so Ctrl-C during a long `--delay` feels immediate.
fn interruptible_sleep(ms: u64, running: &AtomicBool) {
    let mut left = ms;
    while left > 0 && running.load(Ordering::SeqCst) {
        let chunk = left.min(100);
        std::thread::sleep(Duration::from_millis(chunk));
        left -= chunk;
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let proto = if cli.udp { "udp" } else { "tcp" };

    let ports = match parse_ports(&cli.port) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rustyping: {e}");
            return ExitCode::from(2);
        }
    };

    // Resolve the host once (using the first port) and reuse the IP for every
    // port, so a multi-port run does a single DNS lookup. `-4`/`-6` pick the
    // address family when the host has both A and AAAA records.
    let ip = match (cli.host.as_str(), ports[0]).to_socket_addrs() {
        Ok(it) => {
            let pick = it.into_iter().find(|a| {
                (cli.ipv4 && a.is_ipv4()) || (cli.ipv6 && a.is_ipv6()) || (!cli.ipv4 && !cli.ipv6)
            });
            match pick {
                Some(a) => a.ip(),
                None => {
                    let fam = if cli.ipv4 { "IPv4" } else { "IPv6" };
                    eprintln!("rustyping: no {fam} address for {}", cli.host);
                    return ExitCode::from(2);
                }
            }
        }
        Err(e) => {
            eprintln!("rustyping: {}: {}", cli.host, e);
            return ExitCode::from(2);
        }
    };

    // Best-effort reverse-DNS (PTR) of the resolved IP, for display. Dropped
    // when it is just the numeric IP back (no real PTR record).
    let ptr: Option<String> = dns_lookup::lookup_addr(&ip)
        .ok()
        .filter(|p| !p.is_empty() && *p != ip.to_string());

    let continuous = cli.count == 0;
    if !cli.json {
        let count_label = if continuous {
            "continuous (Ctrl-C to stop)".to_string()
        } else {
            format!("{} probe(s)/port", cli.count)
        };
        let ip_disp = match &ptr {
            Some(p) => format!("{ip} [{p}]"),
            None => ip.to_string(),
        };
        println!(
            "rustyping {} {} ({}) — port(s) [{}] — {}",
            proto, cli.host, ip_disp, cli.port, count_label
        );
    }

    // Ctrl-C flips the flag so the loop stops cleanly and still prints a summary.
    let running = Arc::new(AtomicBool::new(true));
    {
        let r = running.clone();
        let _ = ctrlc::set_handler(move || r.store(false, Ordering::SeqCst));
    }

    let timeout = Duration::from_millis(cli.timeout.max(1));
    let mut rtts: Vec<Duration> = Vec::new();
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut probes: Vec<serde_json::Value> = Vec::new(); // only filled when --json

    let mut seq = 1u64;
    'outer: loop {
        if !running.load(Ordering::SeqCst) {
            break;
        }
        if !continuous && seq > cli.count as u64 {
            break;
        }
        for &port in &ports {
            if !running.load(Ordering::SeqCst) {
                break 'outer;
            }
            let addr = SocketAddr::new(ip, port);
            let outcome = if cli.udp {
                udp_probe(addr, cli.data.as_bytes(), timeout)
            } else {
                tcp_probe(addr, timeout)
            };
            sent += 1;
            if outcome.received() {
                received += 1;
            }
            let rtt_opt = outcome.rtt();
            if let Some(r) = rtt_opt {
                rtts.push(r);
            }
            if cli.json {
                probes.push(serde_json::json!({
                    "proto": proto,
                    "ip": ip.to_string(),
                    "port": port,
                    "seq": seq,
                    "state": outcome.label(),
                    "rtt_ms": rtt_opt.map(ms),
                }));
            } else if let Some(r) = rtt_opt {
                println!(
                    "probe {} {}:{} seq={} {} rtt={:.2}ms",
                    proto, ip, port, seq, outcome.label(), ms(r)
                );
            } else {
                println!(
                    "probe {} {}:{} seq={} {}",
                    proto, ip, port, seq, outcome.label()
                );
            }
        }
        // Delay before the next round (never after the final bounded round).
        let more = continuous || seq < cli.count as u64;
        if more && running.load(Ordering::SeqCst) {
            interruptible_sleep(cli.delay, &running);
        }
        seq += 1;
    }

    let loss = if sent > 0 {
        100.0 * (sent - received) as f64 / sent as f64
    } else {
        0.0
    };
    if cli.json {
        let rtt_ms = match rtt_stats(&rtts) {
            Some((mn, av, mx)) => serde_json::json!({
                "min": ms(mn),
                "avg": ms(av),
                "max": ms(mx),
                "mdev": ms(rtt_mdev(&rtts).unwrap_or_default()),
            }),
            None => serde_json::Value::Null,
        };
        let out = serde_json::json!({
            "proto": proto,
            "host": cli.host,
            "ip": ip.to_string(),
            "ptr": ptr,
            "ports": ports,
            "sent": sent,
            "received": received,
            "loss_pct": loss,
            "rtt_ms": rtt_ms,
            "probes": probes,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("\n--- {} rustyping statistics ---", cli.host);
        print!("{} probes sent, {} received, {:.0}% loss", sent, received, loss);
        if let Some((mn, av, mx)) = rtt_stats(&rtts) {
            let mdev = rtt_mdev(&rtts).unwrap_or_default();
            println!(
                " | rtt min/avg/max/mdev = {:.2}/{:.2}/{:.2}/{:.2} ms",
                ms(mn),
                ms(av),
                ms(mx),
                ms(mdev)
            );
        } else {
            println!();
        }
    }

    // Exit 0 if the host answered at least once, else 1 (ping convention).
    if received > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_empty_is_none() {
        assert!(rtt_stats(&[]).is_none());
    }

    #[test]
    fn stats_min_avg_max() {
        let v = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(30),
        ];
        let (mn, av, mx) = rtt_stats(&v).unwrap();
        assert_eq!(mn, Duration::from_millis(10));
        assert_eq!(av, Duration::from_millis(20));
        assert_eq!(mx, Duration::from_millis(30));
    }

    #[test]
    fn mdev_empty_is_none() {
        assert!(rtt_mdev(&[]).is_none());
    }

    #[test]
    fn mdev_single_sample_is_zero() {
        assert_eq!(rtt_mdev(&[Duration::from_millis(7)]).unwrap(), Duration::ZERO);
    }

    #[test]
    fn mdev_matches_population_stddev() {
        // [10,20,30] ms: mean 20, variance 200/3, stddev ~8.1650 ms.
        let v = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(30),
        ];
        let mdev_ms = ms(rtt_mdev(&v).unwrap());
        assert!(
            (mdev_ms - 8.1650).abs() < 0.01,
            "mdev was {mdev_ms} ms, expected ~8.165"
        );
    }

    #[test]
    fn outcome_accounting() {
        assert!(Outcome::Up(Duration::from_millis(1)).received());
        assert!(Outcome::Refused(Duration::from_millis(1)).received());
        assert!(!Outcome::Timeout.received());
        assert!(Outcome::Timeout.rtt().is_none());
    }

    #[test]
    fn cli_defaults_tcp_port_80() {
        let c = Cli::try_parse_from(["rustyping", "example.com"]).unwrap();
        assert_eq!(c.port, "80");
        assert_eq!(c.count, 5);
        assert!(!c.udp);
    }

    #[test]
    fn cli_udp_and_count() {
        let c = Cli::try_parse_from(["rustyping", "--udp", "-p", "53", "-c", "3", "h"]).unwrap();
        assert!(c.udp);
        assert_eq!(c.port, "53");
        assert_eq!(c.count, 3);
    }

    #[test]
    fn cli_parses_json_flag() {
        let c = Cli::try_parse_from(["rustyping", "--json", "h"]).unwrap();
        assert!(c.json);
        let d = Cli::try_parse_from(["rustyping", "h"]).unwrap();
        assert!(!d.json);
    }

    #[test]
    fn cli_family_flags_parse_and_conflict() {
        let c = Cli::try_parse_from(["rustyping", "-6", "h"]).unwrap();
        assert!(c.ipv6);
        assert!(!c.ipv4);
        let d = Cli::try_parse_from(["rustyping", "-4", "h"]).unwrap();
        assert!(d.ipv4);
        // -4 and -6 are mutually exclusive.
        assert!(Cli::try_parse_from(["rustyping", "-4", "-6", "h"]).is_err());
    }

    #[test]
    fn cli_count_zero_is_continuous() {
        let c = Cli::try_parse_from(["rustyping", "-c", "0", "h"]).unwrap();
        assert_eq!(c.count, 0);
    }

    #[test]
    fn cli_multiport_and_range_parse() {
        let c =
            Cli::try_parse_from(["rustyping", "-p", "22,80,443,8000-8002", "h"]).unwrap();
        assert_eq!(c.port, "22,80,443,8000-8002");
    }

    #[test]
    fn parse_ports_single() {
        assert_eq!(parse_ports("80").unwrap(), vec![80]);
    }

    #[test]
    fn parse_ports_list_keeps_order_and_dedupes() {
        assert_eq!(parse_ports("443,80,443,22").unwrap(), vec![443, 80, 22]);
    }

    #[test]
    fn parse_ports_range_inclusive() {
        assert_eq!(parse_ports("8000-8003").unwrap(), vec![8000, 8001, 8002, 8003]);
    }

    #[test]
    fn parse_ports_reversed_range_tolerated() {
        assert_eq!(parse_ports("25-22").unwrap(), vec![22, 23, 24, 25]);
    }

    #[test]
    fn parse_ports_mixed_dedupes_across_tokens() {
        // 80 appears both standalone and inside the range: kept once, in order.
        assert_eq!(parse_ports("80,79-81").unwrap(), vec![80, 79, 81]);
    }

    #[test]
    fn parse_ports_skips_empty_tokens() {
        // Empty tokens between commas are skipped, not an error.
        assert_eq!(parse_ports("22,,80").unwrap(), vec![22, 80]);
    }

    #[test]
    fn parse_ports_rejects_garbage_and_empty() {
        assert!(parse_ports("notaport").is_err());
        assert!(parse_ports("").is_err());
        assert!(parse_ports(",,").is_err()); // only empties -> nothing specified
        assert!(parse_ports("1-").is_err());
        assert!(parse_ports("-5").is_err());
        assert!(parse_ports("70000").is_err()); // > u16::MAX
    }

    #[test]
    fn parse_ports_caps_huge_range() {
        assert!(parse_ports("1-65535").is_err());
        // exactly at the cap (1024 ports) is allowed
        assert_eq!(parse_ports("1-1024").unwrap().len(), 1024);
    }
}
