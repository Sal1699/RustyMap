//! rustycap — RustyMap's native `ncat`-style data relay.
//!
//! The portable core of netcat/ncat: open a TCP or UDP channel (connect or
//! listen) and pipe it to stdin/stdout. Useful for banner-grabbing, quick
//! listeners, and moving bytes during an engagement.
//!
//! MVP scope: TCP connect/listen, UDP connect/listen, verbose notices, and a
//! `--hex` dump of received data. Deliberate follow-ups (noted, not faked):
//! `--ssl` (rustls TLS wrap) and `--exec`/`--sh-exec` (command relay) — the
//! latter is a backdoor primitive, so it ships only once asked for explicitly.

use clap::Parser;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::thread;

#[derive(Parser, Debug)]
#[command(
    name = "rustycap",
    version,
    about = "RustyMap companion: TCP/UDP connect & listen data relay (ncat-style)"
)]
struct Cli {
    /// Listen for an inbound connection instead of connecting out
    #[arg(short = 'l', long)]
    listen: bool,

    /// Use UDP instead of TCP
    #[arg(short = 'u', long)]
    udp: bool,

    /// Print connection notices to stderr
    #[arg(short = 'v', long)]
    verbose: bool,

    /// Hex-dump received data (offset / hex / ASCII) instead of raw bytes
    #[arg(long)]
    hex: bool,

    /// Port (alternative to the positional port; handy for `-l -p PORT`)
    #[arg(short = 'p', long = "port")]
    port_opt: Option<u16>,

    /// Connect: target host. Listen: optional bind address (default 0.0.0.0).
    a: Option<String>,

    /// Port (connect: target port; listen: bind port)
    b: Option<u16>,
}

/// Where we're pointing, after reconciling the mode with the positionals.
#[derive(Debug, PartialEq, Eq)]
enum Endpoint {
    Connect { host: String, port: u16 },
    Listen { host: String, port: u16 },
}

/// Reconcile `-l`, `-p`, and the two positionals into a concrete endpoint.
/// Mirrors ncat's shapes: `rustycap host port`, `rustycap -l port`,
/// `rustycap -l host port`, `rustycap -l -p port`.
fn resolve(
    listen: bool,
    port_opt: Option<u16>,
    a: Option<String>,
    b: Option<u16>,
) -> Result<Endpoint, String> {
    if listen {
        if let Some(port) = b.or(port_opt) {
            Ok(Endpoint::Listen {
                host: a.unwrap_or_else(|| "0.0.0.0".to_string()),
                port,
            })
        } else if let Some(astr) = a {
            // Single positional in listen mode is the port.
            let port = astr
                .parse::<u16>()
                .map_err(|_| format!("listen: '{astr}' is not a valid port"))?;
            Ok(Endpoint::Listen {
                host: "0.0.0.0".to_string(),
                port,
            })
        } else {
            Err("listen mode needs a port (e.g. `rustycap -l 1234`)".to_string())
        }
    } else {
        let host = a.ok_or_else(|| "connect mode needs a host and port".to_string())?;
        let port = b
            .or(port_opt)
            .ok_or_else(|| "connect mode needs a port (e.g. `rustycap host 80`)".to_string())?;
        Ok(Endpoint::Connect { host, port })
    }
}

/// Classic 16-byte hex+ASCII dump, one line per 16 bytes.
fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let mut hex = String::new();
        let mut ascii = String::new();
        for (j, b) in chunk.iter().enumerate() {
            hex.push_str(&format!("{:02x} ", b));
            if j == 7 {
                hex.push(' ');
            }
            ascii.push(if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            });
        }
        out.push_str(&format!("{:08x}  {:<49} |{}|\n", i * 16, hex, ascii));
    }
    out
}

/// Bidirectional copy between stdin/stdout and a TCP stream. Returns when the
/// peer closes its side (the detached stdin reader dies with the process).
fn pipe_tcp(stream: TcpStream, hexmode: bool) {
    let mut reader = match stream.try_clone() {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut writer = stream;
    thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = writer.shutdown(Shutdown::Write);
                    break;
                }
                Ok(n) => {
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut stdout = std::io::stdout();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = if hexmode {
                    stdout.write_all(hexdump(&buf[..n]).as_bytes())
                } else {
                    stdout.write_all(&buf[..n])
                };
                let _ = stdout.flush();
            }
            Err(_) => break,
        }
    }
}

/// UDP relay. In connect mode the peer is fixed; in listen mode we learn the
/// peer from the first datagram, then stream both ways.
fn run_udp(sock: UdpSocket, hexmode: bool) {
    let send_sock = match sock.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    // stdin -> datagrams (socket must already be `connect`ed to the peer).
    thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if send_sock.send(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut stdout = std::io::stdout();
    let mut buf = [0u8; 65536];
    loop {
        match sock.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = if hexmode {
                    stdout.write_all(hexdump(&buf[..n]).as_bytes())
                } else {
                    stdout.write_all(&buf[..n])
                };
                let _ = stdout.flush();
            }
            Err(_) => break,
        }
    }
}

fn vnote(verbose: bool, msg: &str) {
    if verbose {
        eprintln!("rustycap: {msg}");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let endpoint = match resolve(cli.listen, cli.port_opt, cli.a.clone(), cli.b) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("rustycap: {e}");
            return ExitCode::from(2);
        }
    };

    match endpoint {
        Endpoint::Connect { host, port } => {
            if cli.udp {
                let sock = match UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                    s.connect((host.as_str(), port))?;
                    Ok(s)
                }) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("rustycap: udp connect {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("udp channel to {host}:{port}"));
                run_udp(sock, cli.hex);
            } else {
                let addr = match (host.as_str(), port).to_socket_addrs().ok().and_then(|mut i| i.next()) {
                    Some(a) => a,
                    None => {
                        eprintln!("rustycap: cannot resolve {host}:{port}");
                        return ExitCode::from(2);
                    }
                };
                let stream = match TcpStream::connect(addr) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("rustycap: connect {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("connected to {}:{}", addr.ip(), port));
                pipe_tcp(stream, cli.hex);
            }
        }
        Endpoint::Listen { host, port } => {
            if cli.udp {
                let sock = match UdpSocket::bind((host.as_str(), port)) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("rustycap: udp bind {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("listening (udp) on {host}:{port}"));
                // Learn the peer from the first datagram, print it, then stream.
                let mut buf = [0u8; 65536];
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        vnote(cli.verbose, &format!("peer {peer}"));
                        let mut stdout = std::io::stdout();
                        let _ = if cli.hex {
                            stdout.write_all(hexdump(&buf[..n]).as_bytes())
                        } else {
                            stdout.write_all(&buf[..n])
                        };
                        let _ = stdout.flush();
                        if sock.connect(peer).is_ok() {
                            run_udp(sock, cli.hex);
                        }
                    }
                    Err(e) => {
                        eprintln!("rustycap: udp recv: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                let listener = match TcpListener::bind((host.as_str(), port)) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("rustycap: bind {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("listening on {host}:{port}"));
                match listener.accept() {
                    Ok((stream, peer)) => {
                        vnote(cli.verbose, &format!("connection from {peer}"));
                        pipe_tcp(stream, cli.hex);
                    }
                    Err(e) => {
                        eprintln!("rustycap: accept: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_connect_host_port() {
        assert_eq!(
            resolve(false, None, Some("host".into()), Some(80)).unwrap(),
            Endpoint::Connect { host: "host".into(), port: 80 }
        );
    }

    #[test]
    fn resolve_connect_port_via_flag() {
        assert_eq!(
            resolve(false, Some(443), Some("host".into()), None).unwrap(),
            Endpoint::Connect { host: "host".into(), port: 443 }
        );
    }

    #[test]
    fn resolve_connect_needs_host_and_port() {
        assert!(resolve(false, None, None, None).is_err());
        assert!(resolve(false, None, Some("host".into()), None).is_err());
    }

    #[test]
    fn resolve_listen_single_positional_is_port() {
        assert_eq!(
            resolve(true, None, Some("1234".into()), None).unwrap(),
            Endpoint::Listen { host: "0.0.0.0".into(), port: 1234 }
        );
    }

    #[test]
    fn resolve_listen_host_and_port() {
        assert_eq!(
            resolve(true, None, Some("127.0.0.1".into()), Some(9000)).unwrap(),
            Endpoint::Listen { host: "127.0.0.1".into(), port: 9000 }
        );
    }

    #[test]
    fn resolve_listen_port_flag() {
        assert_eq!(
            resolve(true, Some(1234), None, None).unwrap(),
            Endpoint::Listen { host: "0.0.0.0".into(), port: 1234 }
        );
    }

    #[test]
    fn resolve_listen_needs_a_port() {
        assert!(resolve(true, None, None, None).is_err());
        assert!(resolve(true, None, Some("notaport".into()), None).is_err());
    }

    #[test]
    fn hexdump_shapes_a_line() {
        let d = hexdump(b"ABC");
        assert!(d.contains("41 42 43"));
        assert!(d.contains("|ABC|"));
        assert!(d.starts_with("00000000"));
    }

    #[test]
    fn hexdump_nonprintable_becomes_dot() {
        let d = hexdump(&[0x00, 0x41, 0x7f]);
        assert!(d.contains("|.A.|"));
    }

    #[test]
    fn hexdump_never_panics_on_arbitrary_bytes() {
        // Phase 3: the only formatter in the tools runs on relayed bytes from a
        // (possibly hostile) peer. It must never panic on any input.
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);
        for _ in 0..3000 {
            let len = rng.gen_range(0..2048);
            let bytes: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();
            let out = hexdump(&bytes);
            if bytes.is_empty() {
                assert!(out.is_empty());
            }
        }
        let _ = hexdump(&vec![0u8; 100_000]);
    }
}
