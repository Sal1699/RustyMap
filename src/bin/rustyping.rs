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

    /// Destination port
    #[arg(short = 'p', long, default_value_t = 80)]
    port: u16,

    /// Number of probes to send (0 = until interrupted is NOT supported; use a count)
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

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let proto = if cli.udp { "udp" } else { "tcp" };

    let addr: SocketAddr = match (cli.host.as_str(), cli.port).to_socket_addrs() {
        Ok(mut it) => match it.next() {
            Some(a) => a,
            None => {
                eprintln!("rustyping: could not resolve {}", cli.host);
                return ExitCode::from(2);
            }
        },
        Err(e) => {
            eprintln!("rustyping: {}: {}", cli.host, e);
            return ExitCode::from(2);
        }
    };

    println!(
        "rustyping {} {} ({}:{}) — {} probe(s)",
        proto, cli.host, addr.ip(), cli.port, cli.count
    );

    let timeout = Duration::from_millis(cli.timeout.max(1));
    let mut rtts: Vec<Duration> = Vec::new();
    let mut received = 0u32;

    for seq in 1..=cli.count {
        let outcome = if cli.udp {
            udp_probe(addr, cli.data.as_bytes(), timeout)
        } else {
            tcp_probe(addr, timeout)
        };
        if outcome.received() {
            received += 1;
        }
        if let Some(r) = outcome.rtt() {
            rtts.push(r);
            println!(
                "probe {} {}:{} seq={} {} rtt={:.2}ms",
                proto, addr.ip(), cli.port, seq, outcome.label(), ms(r)
            );
        } else {
            println!(
                "probe {} {}:{} seq={} {}",
                proto, addr.ip(), cli.port, seq, outcome.label()
            );
        }
        if seq < cli.count {
            std::thread::sleep(Duration::from_millis(cli.delay));
        }
    }

    let sent = cli.count;
    let loss = if sent > 0 {
        100.0 * (sent - received) as f64 / sent as f64
    } else {
        0.0
    };
    println!("\n--- {} rustyping statistics ---", cli.host);
    print!(
        "{} probes sent, {} received, {:.0}% loss",
        sent, received, loss
    );
    if let Some((mn, av, mx)) = rtt_stats(&rtts) {
        println!(
            " | rtt min/avg/max = {:.2}/{:.2}/{:.2} ms",
            ms(mn), ms(av), ms(mx)
        );
    } else {
        println!();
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
    fn outcome_accounting() {
        assert!(Outcome::Up(Duration::from_millis(1)).received());
        assert!(Outcome::Refused(Duration::from_millis(1)).received());
        assert!(!Outcome::Timeout.received());
        assert!(Outcome::Timeout.rtt().is_none());
    }

    #[test]
    fn cli_defaults_tcp_port_80() {
        let c = Cli::try_parse_from(["rustyping", "example.com"]).unwrap();
        assert_eq!(c.port, 80);
        assert_eq!(c.count, 5);
        assert!(!c.udp);
    }

    #[test]
    fn cli_udp_and_count() {
        let c = Cli::try_parse_from(["rustyping", "--udp", "-p", "53", "-c", "3", "h"]).unwrap();
        assert!(c.udp);
        assert_eq!(c.port, 53);
        assert_eq!(c.count, 3);
    }
}
