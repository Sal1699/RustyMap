//! rustycap — RustyMap's native `ncat`-style data relay.
//!
//! The portable core of netcat/ncat: open a TCP or UDP channel (connect or
//! listen) and pipe it to stdin/stdout. Useful for banner-grabbing, quick
//! listeners, and moving bytes during an engagement.
//!
//! Scope: TCP connect/listen, UDP connect/listen, verbose notices, a `--hex`
//! dump of received data, and `--ssl` TLS — **full-duplex** on both connect
//! (client) and listen (server). On listen, `--ssl` serves an ephemeral
//! self-signed certificate generated per run (like `ncat --ssl -l`), so it is
//! zero-config; certificate verification is disabled on the client side, like
//! `ncat --ssl`, because this is a recon tool.
//!
//! The one deliberate non-feature: `--exec`/`--sh-exec` (command relay) is a
//! backdoor primitive and is intentionally NOT implemented.

use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, Error as RustlsError,
    ServerConfig, ServerConnection, SignatureScheme,
};
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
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

    /// Wrap the connection in TLS, full-duplex. On connect: client TLS with
    /// certificate verification DISABLED (like `ncat --ssl` — this is a recon
    /// tool). On listen (`-l`): TLS server using an ephemeral self-signed
    /// certificate generated for this run (like `ncat --ssl -l`). Not valid
    /// with --udp (no DTLS).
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

/// `--ssl` is TCP-only (connect or listen); UDP has no DTLS here.
fn ssl_precheck(ssl: bool, udp: bool, _listen: bool) -> Result<(), &'static str> {
    if ssl && udp {
        return Err("--ssl cannot be combined with --udp (no DTLS)");
    }
    Ok(())
}

/// Build a server TLS config from an ephemeral self-signed certificate,
/// generated fresh per run (like `ncat --ssl -l`). No cert files needed; a
/// verifying client will of course reject it, which is expected for recon.
fn tls_server_config() -> std::io::Result<Arc<ServerConfig>> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| std::io::Error::other(format!("self-signed cert: {e}")))?;
    let cert_chain = vec![ck.cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
    let provider = rustls::crypto::ring::default_provider();
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("rustls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| std::io::Error::other(format!("rustls server cert: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Process all bytes already fed into `conn` and write any decrypted plaintext
/// to `out` (hex-dumped when asked). Shared by the handshake drain and the
/// read loop.
fn emit_decrypted(
    conn: &mut Connection,
    out: &mut impl Write,
    hexmode: bool,
) -> std::io::Result<()> {
    let io = conn
        .process_new_packets()
        .map_err(|e| std::io::Error::other(format!("tls: {e}")))?;
    let want = io.plaintext_bytes_to_read();
    if want > 0 {
        let mut plain = vec![0u8; want];
        conn.reader().read_exact(&mut plain)?;
        if hexmode {
            out.write_all(hexdump(&plain).as_bytes())?;
        } else {
            out.write_all(&plain)?;
        }
        out.flush()?;
    }
    Ok(())
}

/// Full-duplex relay over a rustls `Connection` (client or server): completes
/// the handshake, then runs stdin->peer in a detached thread and peer->stdout
/// in this thread, concurrently. The TLS state machine is shared behind a
/// mutex, but every blocking socket/stdin read happens WITHOUT the lock held,
/// so the two directions never deadlock.
fn run_tls_duplex(
    mut conn: Connection,
    stream: TcpStream,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
) -> std::io::Result<()> {
    // 1. Handshake (blocking). `-w`, if given, also bounds a stalled handshake.
    let mut hs = stream.try_clone()?;
    if let Some(w) = wait {
        let _ = hs.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
    while conn.is_handshaking() {
        conn.complete_io(&mut hs)?;
    }
    while conn.wants_write() {
        conn.write_tls(&mut hs)?;
    }

    // 2. Emit any application data the peer already sent during the handshake.
    let mut out = std::io::stdout();
    emit_decrypted(&mut conn, &mut out, hexmode)?;

    // 3. Full-duplex. stdin->peer thread; peer->stdout in this thread.
    let conn = Arc::new(Mutex::new(conn));
    {
        let conn_w = Arc::clone(&conn);
        let mut sock_w = stream.try_clone()?;
        thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 16384];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        if let Ok(mut c) = conn_w.lock() {
                            c.send_close_notify();
                            let _ = c.write_tls(&mut sock_w);
                        }
                        let _ = sock_w.shutdown(Shutdown::Write);
                        break;
                    }
                    Ok(n) => {
                        let data = if crlf {
                            crlf_translate(&buf[..n])
                        } else {
                            buf[..n].to_vec()
                        };
                        let Ok(mut c) = conn_w.lock() else { break };
                        if c.writer().write_all(&data).is_err() {
                            break;
                        }
                        let mut failed = false;
                        while c.wants_write() {
                            if c.write_tls(&mut sock_w).is_err() {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }

    let mut sock_r = stream.try_clone()?;
    if let Some(w) = wait {
        let _ = sock_r.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
    let mut sock_flush = stream.try_clone()?;
    let mut raw = [0u8; 16384];
    loop {
        let n = match sock_r.read(&mut raw) {
            Ok(0) => break,
            Ok(n) => n,
            // peer FIN without close_notify, or an idle `-w` timeout: a normal
            // end of stream, not an error.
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
        };
        let mut c = conn
            .lock()
            .map_err(|_| std::io::Error::other("tls mutex poisoned"))?;
        let mut cur = Cursor::new(&raw[..n]);
        while (cur.position() as usize) < n {
            if c.read_tls(&mut cur)? == 0 {
                break;
            }
            emit_decrypted(&mut c, &mut out, hexmode)?;
        }
        // Processing may owe the peer bytes (key update, close_notify ack).
        while c.wants_write() {
            c.write_tls(&mut sock_flush)?;
        }
    }
    Ok(())
}

/// TLS client over an already-connected TCP stream (full-duplex).
fn run_tls_connect(
    stream: TcpStream,
    host: &str,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
) -> std::io::Result<()> {
    let conn = ClientConnection::new(tls_client_config(), server_name_for(host))
        .map_err(std::io::Error::other)?;
    run_tls_duplex(Connection::from(conn), stream, hexmode, crlf, wait)
}

/// TLS server over an accepted TCP stream (full-duplex), using a shared config.
fn run_tls_server(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
) -> std::io::Result<()> {
    let conn = ServerConnection::new(cfg).map_err(std::io::Error::other)?;
    run_tls_duplex(Connection::from(conn), stream, hexmode, crlf, wait)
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
                // With `--ssl`, build one server config (one fresh self-signed
                // cert) up front and reuse it for every accepted connection.
                let tls_cfg = if cli.ssl {
                    match tls_server_config() {
                        Ok(c) => Some(c),
                        Err(e) => {
                            eprintln!("rustycap: tls setup: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    None
                };
                // `-k` keeps accepting after the first peer hangs up (handy for
                // logging successive inbound connections to stdout). Each peer is
                // served to completion before the next is accepted; stdin is
                // attached to the connection currently being served.
                loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            vnote(cli.verbose, &format!("connection from {peer}"));
                            if let Some(cfg) = tls_cfg.clone() {
                                vnote(cli.verbose, "starting TLS server (self-signed)");
                                if let Err(e) =
                                    run_tls_server(stream, cfg, cli.hex, cli.crlf, cli.wait)
                                {
                                    eprintln!("rustycap: tls {peer}: {e}");
                                    // One bad TLS client must not end a -k listener.
                                    if !cli.keep_open {
                                        return ExitCode::FAILURE;
                                    }
                                }
                            } else {
                                pipe_tcp(stream, cli.hex, cli.crlf, cli.wait);
                            }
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
    fn ssl_precheck_rejects_only_udp() {
        assert!(ssl_precheck(true, false, false).is_ok()); // --ssl connect TCP
        assert!(ssl_precheck(true, false, true).is_ok()); // --ssl listen TCP (now ok)
        assert!(ssl_precheck(true, true, false).is_err()); // --ssl + --udp
        assert!(ssl_precheck(true, true, true).is_err()); // --ssl + --udp (listen irrelevant)
        assert!(ssl_precheck(false, true, true).is_ok()); // no --ssl → unaffected
    }

    #[test]
    fn tls_server_config_builds_from_self_signed() {
        // Cert generation + ServerConfig assembly must succeed (rcgen + rustls).
        assert!(tls_server_config().is_ok());
    }

    #[test]
    fn self_signed_server_and_noverify_client_handshake_and_exchange() {
        // End-to-end of the TLS stack this release relies on, in memory (no
        // sockets): the auto self-signed server config and the accept-any
        // client config must complete a handshake and move application data
        // both ways.
        let scfg = tls_server_config().unwrap();
        let mut server = ServerConnection::new(scfg).unwrap();
        let mut client =
            ClientConnection::new(tls_client_config(), server_name_for("localhost")).unwrap();

        // Pump the handshake over in-memory buffers.
        for _ in 0..16 {
            let mut c2s = Vec::new();
            client.write_tls(&mut c2s).unwrap();
            if !c2s.is_empty() {
                server.read_tls(&mut c2s.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut s2c = Vec::new();
            server.write_tls(&mut s2c).unwrap();
            if !s2c.is_empty() {
                client.read_tls(&mut s2c.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking(), "client handshake stuck");
        assert!(!server.is_handshaking(), "server handshake stuck");

        // client -> server
        client.writer().write_all(b"ping").unwrap();
        let mut c2s = Vec::new();
        client.write_tls(&mut c2s).unwrap();
        server.read_tls(&mut c2s.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        let mut got = [0u8; 4];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        // server -> client
        server.writer().write_all(b"pong").unwrap();
        let mut s2c = Vec::new();
        server.write_tls(&mut s2c).unwrap();
        client.read_tls(&mut s2c.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        let mut got2 = [0u8; 4];
        client.reader().read_exact(&mut got2).unwrap();
        assert_eq!(&got2, b"pong");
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
