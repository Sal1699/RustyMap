//! rustycap — RustyMap's native `ncat`-style data relay.
//!
//! The portable core of netcat/ncat: open a TCP or UDP channel (connect or
//! listen) and pipe it to stdin/stdout. Useful for banner-grabbing, quick
//! listeners, and moving bytes during an engagement.
//!
//! MVP scope: TCP connect/listen, UDP connect/listen, verbose notices, a
//! `--hex` dump of received data, and `--ssl` client TLS (connect-only,
//! request/response). Deliberate follow-ups (noted, not faked): full-duplex
//! interactive TLS and `--ssl` listen (needs a server cert), plus
//! `--exec`/`--sh-exec` (command relay) — a backdoor primitive, so it ships
//! only once asked for explicitly.

use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    StreamOwned,
};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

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

    /// Wrap the connection in TLS (rustls; certificate verification DISABLED,
    /// like `ncat --ssl` — this is a recon tool). Connect-only and
    /// request/response: pipe your request on stdin, then the response is
    /// written to stdout (empty stdin just reads the server's TLS greeting,
    /// e.g. an IMAPS/SMTPS banner).
    #[arg(long)]
    ssl: bool,

    /// Close the channel after this many seconds with no data (idle timeout).
    #[arg(short = 'w', long = "wait", value_name = "SECS")]
    wait: Option<u64>,

    /// Listen mode: keep accepting connections instead of exiting after the
    /// first (best for logging inbound connections to stdout).
    #[arg(short = 'k', long = "keep-open")]
    keep_open: bool,

    /// Translate outbound LF to CRLF (handy for manual SMTP/HTTP sessions).
    #[arg(long = "crlf")]
    crlf: bool,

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

/// Translate bare LF to CRLF (existing CRLF is left intact). For `--crlf`.
fn crlf_translate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// Bidirectional copy between stdin/stdout and a TCP stream. Returns when the
/// peer closes its side (the detached stdin reader dies with the process). An
/// idle `wait` applies a read timeout so a quiet connection closes; `crlf`
/// translates outbound LF→CRLF.
fn pipe_tcp(stream: TcpStream, hexmode: bool, crlf: bool, wait: Option<u64>) {
    let mut reader = match stream.try_clone() {
        Ok(r) => r,
        Err(_) => return,
    };
    if let Some(w) = wait {
        let _ = reader.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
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
                    let data = if crlf {
                        crlf_translate(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if writer.write_all(&data).is_err() {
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
fn run_udp(sock: UdpSocket, hexmode: bool, crlf: bool, wait: Option<u64>) {
    if let Some(w) = wait {
        let _ = sock.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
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
                    let data = if crlf {
                        crlf_translate(&buf[..n])
                    } else {
                        buf[..n].to_vec()
                    };
                    if send_sock.send(&data).is_err() {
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

/// Recon TLS: accept any server certificate (we're probing, not consuming).
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn tls_client_config() -> Arc<ClientConfig> {
    let provider = rustls::crypto::ring::default_provider();
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    Arc::new(cfg)
}

fn server_name_for(host: &str) -> ServerName<'static> {
    // Accepts an IP or a DNS name; falls back to a placeholder (verification is
    // off, so the SNI value only steers the server's vhost selection).
    ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).unwrap())
}

/// `--ssl` is connect-only and TCP-only for now.
fn ssl_precheck(ssl: bool, udp: bool, listen: bool) -> Result<(), &'static str> {
    if ssl && udp {
        return Err("--ssl cannot be combined with --udp (no DTLS)");
    }
    if ssl && listen {
        return Err("--ssl is connect-only for now (TLS listen needs a server certificate)");
    }
    Ok(())
}

/// TLS client over an already-connected TCP stream, request/response style:
/// send all of stdin (empty is fine), then relay the response to stdout.
fn run_tls_connect(
    stream: TcpStream,
    host: &str,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
) -> std::io::Result<()> {
    if let Some(w) = wait {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
    let conn = ClientConnection::new(tls_client_config(), server_name_for(host))
        .map_err(std::io::Error::other)?;
    let mut tls = StreamOwned::new(conn, stream);

    let mut req = Vec::new();
    std::io::stdin().read_to_end(&mut req)?;
    if crlf {
        req = crlf_translate(&req);
    }
    if !req.is_empty() {
        tls.write_all(&req)?;
        tls.flush()?;
    }

    let mut stdout = std::io::stdout();
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = if hexmode {
                    stdout.write_all(hexdump(&buf[..n]).as_bytes())
                } else {
                    stdout.write_all(&buf[..n])
                };
                let _ = stdout.flush();
            }
            // A peer that closes without a TLS close_notify surfaces as
            // UnexpectedEof; an idle timeout (-w) as WouldBlock/TimedOut. All
            // are a normal end of stream here, not an error.
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn vnote(verbose: bool, msg: &str) {
    if verbose {
        eprintln!("rustycap: {msg}");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Err(e) = ssl_precheck(cli.ssl, cli.udp, cli.listen) {
        eprintln!("rustycap: {e}");
        return ExitCode::from(2);
    }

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
                run_udp(sock, cli.hex, cli.crlf, cli.wait);
            } else {
                let addr = match (host.as_str(), port).to_socket_addrs().ok().and_then(|mut i| i.next()) {
                    Some(a) => a,
                    None => {
                        eprintln!("rustycap: cannot resolve {host}:{port}");
                        return ExitCode::from(2);
                    }
                };
                // `-w` doubles as a connect timeout (ncat does the same), so a
                // filtered port fails fast instead of hanging on the SYN.
                let connect_res = match cli.wait {
                    Some(w) => TcpStream::connect_timeout(&addr, Duration::from_secs(w.max(1))),
                    None => TcpStream::connect(addr),
                };
                let stream = match connect_res {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("rustycap: connect {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("connected to {}:{}", addr.ip(), port));
                if cli.ssl {
                    vnote(cli.verbose, "starting TLS (cert verification disabled)");
                    if let Err(e) = run_tls_connect(stream, &host, cli.hex, cli.crlf, cli.wait) {
                        eprintln!("rustycap: tls {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                } else {
                    pipe_tcp(stream, cli.hex, cli.crlf, cli.wait);
                }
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
                            run_udp(sock, cli.hex, cli.crlf, cli.wait);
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
                // `-k` keeps accepting after the first peer hangs up (handy for
                // logging successive inbound connections to stdout). Each peer is
                // served to completion before the next is accepted; stdin is
                // attached to the connection currently being served.
                loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            vnote(cli.verbose, &format!("connection from {peer}"));
                            pipe_tcp(stream, cli.hex, cli.crlf, cli.wait);
                        }
                        Err(e) => {
                            eprintln!("rustycap: accept: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                    if !cli.keep_open {
                        break;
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

    #[test]
    fn ssl_precheck_connect_tcp_only() {
        assert!(ssl_precheck(true, false, false).is_ok()); // --ssl connect TCP
        assert!(ssl_precheck(true, true, false).is_err()); // --ssl + --udp
        assert!(ssl_precheck(true, false, true).is_err()); // --ssl + --listen
        assert!(ssl_precheck(false, true, true).is_ok()); // no --ssl → unaffected
    }

    #[test]
    fn cli_parses_ssl_flag() {
        let c = Cli::try_parse_from(["rustycap", "--ssl", "host", "443"]).unwrap();
        assert!(c.ssl);
        let d = Cli::try_parse_from(["rustycap", "host", "80"]).unwrap();
        assert!(!d.ssl);
    }

    #[test]
    fn server_name_accepts_host_and_ip() {
        // Both a DNS name and an IP must produce a ServerName (no panic/fallback
        // loop); an empty string falls back to the placeholder.
        let _ = server_name_for("example.com");
        let _ = server_name_for("10.0.0.1");
        let _ = server_name_for("");
    }

    #[test]
    fn crlf_translate_adds_cr_before_bare_lf() {
        assert_eq!(crlf_translate(b"a\nb"), b"a\r\nb");
        assert_eq!(crlf_translate(b"EHLO\n"), b"EHLO\r\n");
    }

    #[test]
    fn crlf_translate_leaves_existing_crlf_intact() {
        // Must not double up an LF that is already preceded by CR.
        assert_eq!(crlf_translate(b"a\r\nb"), b"a\r\nb");
        assert_eq!(crlf_translate(b"GET /\r\n\r\n"), b"GET /\r\n\r\n");
    }

    #[test]
    fn crlf_translate_passes_through_no_newline_and_lone_cr() {
        assert_eq!(crlf_translate(b"plain"), b"plain");
        assert_eq!(crlf_translate(b""), b"");
        // A lone CR (no following LF) is left as-is.
        assert_eq!(crlf_translate(b"a\rb"), b"a\rb");
    }

    #[test]
    fn crlf_translate_never_panics_on_arbitrary_bytes() {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(0x0D0A_0D0A);
        for _ in 0..3000 {
            let len = rng.gen_range(0..1024);
            let bytes: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();
            let out = crlf_translate(&bytes);
            // Output is never shorter than input (we only ever insert bytes).
            assert!(out.len() >= bytes.len());
        }
    }

    #[test]
    fn read_timeout_ends_an_idle_connection() {
        // The mechanism `-w` relies on inside pipe_tcp/run_tls_connect: a read
        // timeout on a (cloned) TCP handle must return an Err promptly on a
        // silent-but-open peer, rather than block forever. Verified on the real
        // platform, deterministically (no shell pipes/fifos).
        use std::net::{TcpListener, TcpStream};
        use std::time::Instant;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Peer: accept, then hold the connection open and silent for 1s.
        let h = thread::spawn(move || {
            if let Ok((sock, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(1));
                drop(sock);
            }
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut reader = stream.try_clone().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let start = Instant::now();
        let mut buf = [0u8; 64];
        let r = reader.read(&mut buf);
        let elapsed = start.elapsed();
        assert!(r.is_err(), "idle read should time out, got {r:?}");
        assert!(
            elapsed < Duration::from_millis(900),
            "read-timeout did not fire promptly: {elapsed:?}"
        );
        drop(stream);
        let _ = h.join();
    }

    #[test]
    fn cli_parses_wait_keepopen_crlf() {
        let c =
            Cli::try_parse_from(["rustycap", "-w", "5", "-k", "--crlf", "host", "80"]).unwrap();
        assert_eq!(c.wait, Some(5));
        assert!(c.keep_open);
        assert!(c.crlf);
        let d = Cli::try_parse_from(["rustycap", "host", "80"]).unwrap();
        assert_eq!(d.wait, None);
        assert!(!d.keep_open);
        assert!(!d.crlf);
    }
}
