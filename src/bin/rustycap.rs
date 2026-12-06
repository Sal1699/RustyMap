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
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use x509_parser::prelude::*;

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

    /// Only receive: never read stdin / send to the peer (ideal with `-k` to
    /// log inbound connections; also avoids per-connection stdin threads).
    #[arg(long = "recv-only", conflicts_with = "send_only")]
    recv_only: bool,

    /// Only send: relay stdin to the peer and ignore anything it sends back.
    #[arg(long = "send-only")]
    send_only: bool,

    /// Force IPv4 when the host resolves to both A and AAAA records.
    #[arg(short = '4', long = "ipv4", conflicts_with = "ipv6")]
    ipv4: bool,

    /// Force IPv6 when the host resolves to both A and AAAA records.
    #[arg(short = '6', long = "ipv6")]
    ipv6: bool,

    /// Zero-I/O: only test whether the port is reachable (completing a TLS
    /// handshake too, with --ssl), relay nothing, and exit 0 if open else 1.
    #[arg(short = 'z', long = "zero-io")]
    zero_io: bool,

    /// Bind the outbound connection to this source address (connect mode).
    #[arg(short = 's', long = "source", value_name = "IP")]
    source: Option<String>,

    /// Bind the outbound connection to this source port (connect mode).
    #[arg(short = 'g', long = "source-port", value_name = "PORT")]
    source_port: Option<u16>,

    /// TLS listen (`--ssl -l`): serve this PEM certificate chain instead of the
    /// auto-generated ephemeral self-signed one. Requires --ssl-key.
    #[arg(long = "ssl-cert", value_name = "PEM", requires = "ssl_key")]
    ssl_cert: Option<String>,

    /// TLS listen: the PEM private key paired with --ssl-cert.
    #[arg(long = "ssl-key", value_name = "PEM", requires = "ssl_cert")]
    ssl_key: Option<String>,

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

/// Resolve `host:port` to one socket address, honouring `-4`/`-6` when the host
/// has both A and AAAA records (`want4`/`want6` are mutually exclusive). With
/// neither set, takes the first address the resolver returns.
fn resolve_addr(
    host: &str,
    port: u16,
    want4: bool,
    want6: bool,
) -> std::io::Result<SocketAddr> {
    let addrs = (host, port).to_socket_addrs()?;
    let pick = addrs.into_iter().find(|a| {
        (want4 && a.is_ipv4()) || (want6 && a.is_ipv6()) || (!want4 && !want6)
    });
    pick.ok_or_else(|| {
        let fam = if want4 { "IPv4" } else { "IPv6" };
        std::io::Error::other(format!("no {fam} address for {host}:{port}"))
    })
}

/// Build the local bind address for `-s`/`-g`. An unset source IP becomes the
/// wildcard of the target's family; an unset source port becomes 0 (ephemeral).
fn source_bind_addr(
    source: Option<&str>,
    source_port: Option<u16>,
    v6: bool,
) -> Result<SocketAddr, String> {
    let ip: IpAddr = match source {
        Some(s) => s
            .parse()
            .map_err(|_| format!("invalid source address '{s}'"))?,
        None if v6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    Ok(SocketAddr::new(ip, source_port.unwrap_or(0)))
}

/// Connect a TCP stream to `target`, optionally bound to a specific source
/// address/port (`-s`/`-g`). With no source binding this is a plain std
/// connect (preserving the `-w` connect timeout); with a source it goes through
/// socket2 to bind before connecting.
fn connect_tcp(
    target: SocketAddr,
    source: Option<&str>,
    source_port: Option<u16>,
    wait: Option<u64>,
) -> std::io::Result<TcpStream> {
    if source.is_none() && source_port.is_none() {
        return match wait {
            Some(w) => TcpStream::connect_timeout(&target, Duration::from_secs(w.max(1))),
            None => TcpStream::connect(target),
        };
    }
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    let src = source_bind_addr(source, source_port, target.is_ipv6()).map_err(std::io::Error::other)?;
    sock.set_reuse_address(true)?;
    sock.bind(&src.into())?;
    match wait {
        Some(w) => sock.connect_timeout(&target.into(), Duration::from_secs(w.max(1)))?,
        None => sock.connect(&target.into())?,
    }
    Ok(sock.into())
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

/// stdin → TCP writer pump (shared by full-duplex and `--send-only`). Half-
/// closes the write side on stdin EOF. `crlf` translates outbound LF→CRLF.
fn stdin_to_tcp(writer: &mut TcpStream, crlf: bool) {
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
}

/// Copy between stdin/stdout and a TCP stream. Default is full-duplex (stdin→
/// peer in a detached thread, peer→stdout here). `recv_only` skips the stdin
/// pump entirely (no per-connection thread); `send_only` runs only the stdin
/// pump and never reads the peer. An idle `wait` applies a read timeout.
fn pipe_tcp(
    stream: TcpStream,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
    recv_only: bool,
    send_only: bool,
) {
    let mut reader = match stream.try_clone() {
        Ok(r) => r,
        Err(_) => return,
    };
    if let Some(w) = wait {
        let _ = reader.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
    let mut writer = stream;

    if send_only {
        stdin_to_tcp(&mut writer, crlf);
        return;
    }
    if !recv_only {
        thread::spawn(move || {
            let mut w = writer;
            stdin_to_tcp(&mut w, crlf);
        });
    }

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

/// stdin → UDP send pump (socket must already be `connect`ed to the peer).
fn stdin_to_udp(sock: &UdpSocket, crlf: bool) {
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
                if sock.send(&data).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// UDP relay. In connect mode the peer is fixed; in listen mode we learn the
/// peer from the first datagram, then stream both ways. Honours
/// `recv_only`/`send_only` like the TCP path.
fn run_udp(
    sock: UdpSocket,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
    recv_only: bool,
    send_only: bool,
) {
    if let Some(w) = wait {
        let _ = sock.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }

    if send_only {
        stdin_to_udp(&sock, crlf);
        return;
    }
    if !recv_only {
        let send_sock = match sock.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        thread::spawn(move || stdin_to_udp(&send_sock, crlf));
    }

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

/// Load a PEM certificate chain from a file.
fn load_certs_pem(path: &str) -> std::io::Result<Vec<CertificateDer<'static>>> {
    let data = std::fs::read(path)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &data[..])
        .collect::<Result<_, _>>()
        .map_err(|e| std::io::Error::other(format!("cert PEM {path}: {e}")))?;
    if certs.is_empty() {
        return Err(std::io::Error::other(format!("no certificates in {path}")));
    }
    Ok(certs)
}

/// Load the first PEM private key (PKCS#8 / PKCS#1 / SEC1) from a file.
fn load_key_pem(path: &str) -> std::io::Result<PrivateKeyDer<'static>> {
    let data = std::fs::read(path)?;
    rustls_pemfile::private_key(&mut &data[..])
        .map_err(|e| std::io::Error::other(format!("key PEM {path}: {e}")))?
        .ok_or_else(|| std::io::Error::other(format!("no private key in {path}")))
}

/// Build a server TLS config. With `cert_path`+`key_path` it serves a
/// user-supplied PEM cert/key; otherwise it generates an ephemeral self-signed
/// certificate fresh per run (like `ncat --ssl -l`) — zero-config for recon.
fn tls_server_config(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> std::io::Result<Arc<ServerConfig>> {
    let (cert_chain, key) = match (cert_path, key_path) {
        (Some(cp), Some(kp)) => (load_certs_pem(cp)?, load_key_pem(kp)?),
        _ => {
            let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .map_err(|e| std::io::Error::other(format!("self-signed cert: {e}")))?;
            (
                vec![ck.cert.der().clone()],
                PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into()),
            )
        }
    };
    let provider = rustls::crypto::ring::default_provider();
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(format!("rustls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| std::io::Error::other(format!("rustls server cert: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Lowercase hex SHA-256 of some bytes (used for the peer cert fingerprint).
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Print a short TLS/certificate summary to stderr (the `-v` recon payoff of
/// `--ssl`): negotiated version + cipher, and — on connect — the peer (server)
/// certificate's subject/issuer/self-signed?/validity/SANs/SHA-256. Best
/// effort: anything that fails to parse is simply skipped.
fn tls_recon_summary(conn: &Connection) {
    if let Some(v) = conn.protocol_version() {
        eprintln!("rustycap: tls version {v:?}");
    }
    if let Some(cs) = conn.negotiated_cipher_suite() {
        eprintln!("rustycap: tls cipher {:?}", cs.suite());
    }
    let Some(certs) = conn.peer_certificates() else {
        return;
    };
    let Some(leaf) = certs.first() else {
        return;
    };
    eprintln!("rustycap: peer cert sha256 {}", sha256_hex(leaf.as_ref()));
    eprintln!("rustycap: peer cert chain length {}", certs.len());
    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(leaf.as_ref()) {
        eprintln!("rustycap: peer subject {}", cert.subject());
        eprintln!("rustycap: peer issuer  {}", cert.issuer());
        eprintln!(
            "rustycap: peer self-signed {}",
            cert.subject() == cert.issuer()
        );
        eprintln!(
            "rustycap: peer validity {} .. {}",
            cert.validity().not_before,
            cert.validity().not_after
        );
        for ext in cert.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                let names: Vec<String> = san
                    .general_names
                    .iter()
                    .map(|g| match g {
                        GeneralName::DNSName(d) => format!("DNS:{d}"),
                        GeneralName::IPAddress(ip) => format!("IP:{ip:?}"),
                        other => format!("{other:?}"),
                    })
                    .collect();
                if !names.is_empty() {
                    eprintln!("rustycap: peer SAN {}", names.join(", "));
                }
            }
        }
    }
}

/// stdin → TLS writer pump (shared by full-duplex thread body and `--send-only`
/// inline path). On stdin EOF sends TLS close_notify and half-closes the write
/// side. `crlf` translates outbound LF→CRLF.
fn stdin_to_tls(conn: &Mutex<Connection>, sock_w: &mut TcpStream, crlf: bool) {
    let mut stdin = std::io::stdin();
    let mut buf = [0u8; 16384];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => {
                if let Ok(mut c) = conn.lock() {
                    c.send_close_notify();
                    let _ = c.write_tls(sock_w);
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
                let Ok(mut c) = conn.lock() else { break };
                if c.writer().write_all(&data).is_err() {
                    break;
                }
                let mut failed = false;
                while c.wants_write() {
                    if c.write_tls(sock_w).is_err() {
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
#[allow(clippy::too_many_arguments)]
fn run_tls_duplex(
    mut conn: Connection,
    stream: TcpStream,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
    verbose: bool,
    recv_only: bool,
    send_only: bool,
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

    // Optional `-v` recon summary (negotiated version/cipher + peer cert).
    if verbose {
        tls_recon_summary(&conn);
    }

    // 2. Emit any application data the peer already sent during the handshake
    //    (skipped when we're only sending).
    let mut out = std::io::stdout();
    if !send_only {
        emit_decrypted(&mut conn, &mut out, hexmode)?;
    }

    // 3. Shared state machine behind a mutex; blocking reads happen off-lock.
    let conn = Arc::new(Mutex::new(conn));

    // --send-only: run the stdin pump inline and never read the peer.
    if send_only {
        let mut sock_w = stream.try_clone()?;
        stdin_to_tls(&conn, &mut sock_w, crlf);
        return Ok(());
    }

    // Full-duplex default: stdin->peer in a detached thread (skipped when
    // --recv-only, which also avoids a lingering per-connection stdin thread).
    if !recv_only {
        let conn_w = Arc::clone(&conn);
        let mut sock_w = stream.try_clone()?;
        thread::spawn(move || stdin_to_tls(&conn_w, &mut sock_w, crlf));
    }

    // peer->stdout in this thread.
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
#[allow(clippy::too_many_arguments)]
fn run_tls_connect(
    stream: TcpStream,
    host: &str,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
    verbose: bool,
    recv_only: bool,
    send_only: bool,
) -> std::io::Result<()> {
    let conn = ClientConnection::new(tls_client_config(), server_name_for(host))
        .map_err(std::io::Error::other)?;
    run_tls_duplex(
        Connection::from(conn),
        stream,
        hexmode,
        crlf,
        wait,
        verbose,
        recv_only,
        send_only,
    )
}

/// For `-z --ssl`: complete a TLS handshake and return — a liveness probe of
/// the TLS service, relaying no application data. Prints the `-v` recon summary.
fn tls_handshake_check(
    stream: TcpStream,
    host: &str,
    wait: Option<u64>,
    verbose: bool,
) -> std::io::Result<()> {
    let conn = ClientConnection::new(tls_client_config(), server_name_for(host))
        .map_err(std::io::Error::other)?;
    let mut conn = Connection::from(conn);
    let mut hs = stream.try_clone()?;
    if let Some(w) = wait {
        let _ = hs.set_read_timeout(Some(Duration::from_secs(w.max(1))));
    }
    while conn.is_handshaking() {
        conn.complete_io(&mut hs)?;
    }
    if verbose {
        tls_recon_summary(&conn);
    }
    Ok(())
}

/// TLS server over an accepted TCP stream (full-duplex), using a shared config.
#[allow(clippy::too_many_arguments)]
fn run_tls_server(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    hexmode: bool,
    crlf: bool,
    wait: Option<u64>,
    verbose: bool,
    recv_only: bool,
    send_only: bool,
) -> std::io::Result<()> {
    let conn = ServerConnection::new(cfg).map_err(std::io::Error::other)?;
    run_tls_duplex(
        Connection::from(conn),
        stream,
        hexmode,
        crlf,
        wait,
        verbose,
        recv_only,
        send_only,
    )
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
    if cli.zero_io && cli.udp {
        eprintln!("rustycap: -z (zero-I/O) is TCP connect-only; use rustyping for UDP reachability");
        return ExitCode::from(2);
    }
    if cli.zero_io && cli.listen {
        eprintln!("rustycap: -z (zero-I/O) is connect-only, not valid with -l");
        return ExitCode::from(2);
    }
    if cli.ssl_cert.is_some() && (!cli.ssl || !cli.listen) {
        eprintln!("rustycap: --ssl-cert/--ssl-key apply to TLS listen only (need --ssl and -l)");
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
            let target = match resolve_addr(&host, port, cli.ipv4, cli.ipv6) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("rustycap: resolve {host}:{port}: {e}");
                    return ExitCode::from(2);
                }
            };
            if cli.udp {
                let bind = match source_bind_addr(
                    cli.source.as_deref(),
                    cli.source_port,
                    target.is_ipv6(),
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("rustycap: {e}");
                        return ExitCode::from(2);
                    }
                };
                let sock = match UdpSocket::bind(bind).and_then(|s| {
                    s.connect(target)?;
                    Ok(s)
                }) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("rustycap: udp connect {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                vnote(cli.verbose, &format!("udp channel to {}:{}", target.ip(), port));
                run_udp(sock, cli.hex, cli.crlf, cli.wait, cli.recv_only, cli.send_only);
            } else {
                // `-w` doubles as a connect timeout (ncat does the same), so a
                // filtered port fails fast instead of hanging on the SYN.
                let stream =
                    match connect_tcp(target, cli.source.as_deref(), cli.source_port, cli.wait) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("rustycap: connect {host}:{port}: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                vnote(cli.verbose, &format!("connected to {}:{}", target.ip(), port));
                if cli.zero_io {
                    // Reachability probe only: no data relay. With --ssl, also
                    // complete the TLS handshake so it reflects TLS liveness.
                    if cli.ssl {
                        if let Err(e) = tls_handshake_check(stream, &host, cli.wait, cli.verbose) {
                            eprintln!("rustycap: tls {host}:{port}: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                    vnote(cli.verbose, &format!("{}:{} open", target.ip(), port));
                } else if cli.ssl {
                    vnote(cli.verbose, "starting TLS (cert verification disabled)");
                    if let Err(e) = run_tls_connect(
                        stream,
                        &host,
                        cli.hex,
                        cli.crlf,
                        cli.wait,
                        cli.verbose,
                        cli.recv_only,
                        cli.send_only,
                    ) {
                        eprintln!("rustycap: tls {host}:{port}: {e}");
                        return ExitCode::FAILURE;
                    }
                } else {
                    pipe_tcp(
                        stream,
                        cli.hex,
                        cli.crlf,
                        cli.wait,
                        cli.recv_only,
                        cli.send_only,
                    );
                }
            }
        }
        Endpoint::Listen { host, port } => {
            // Default bind host is 0.0.0.0 (IPv4); `-6` flips the default to ::.
            let host = if cli.ipv6 && host == "0.0.0.0" {
                "::".to_string()
            } else {
                host
            };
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
                            run_udp(
                                sock,
                                cli.hex,
                                cli.crlf,
                                cli.wait,
                                cli.recv_only,
                                cli.send_only,
                            );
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
                    match tls_server_config(cli.ssl_cert.as_deref(), cli.ssl_key.as_deref()) {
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
                                if let Err(e) = run_tls_server(
                                    stream,
                                    cfg,
                                    cli.hex,
                                    cli.crlf,
                                    cli.wait,
                                    cli.verbose,
                                    cli.recv_only,
                                    cli.send_only,
                                ) {
                                    eprintln!("rustycap: tls {peer}: {e}");
                                    // One bad TLS client must not end a -k listener.
                                    if !cli.keep_open {
                                        return ExitCode::FAILURE;
                                    }
                                }
                            } else {
                                pipe_tcp(
                                    stream,
                                    cli.hex,
                                    cli.crlf,
                                    cli.wait,
                                    cli.recv_only,
                                    cli.send_only,
                                );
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
        assert!(tls_server_config(None, None).is_ok());
    }

    #[test]
    fn tls_server_config_loads_user_pem() {
        // Generate a cert+key with rcgen, serialize to PEM, write to temp files,
        // then load them back through the user-cert path into a ServerConfig.
        let ck = rcgen::generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let cp = dir.join(format!("rustycap_t_cert_{pid}.pem"));
        let kp = dir.join(format!("rustycap_t_key_{pid}.pem"));
        std::fs::write(&cp, ck.cert.pem()).unwrap();
        std::fs::write(&kp, ck.key_pair.serialize_pem()).unwrap();
        let r = tls_server_config(Some(cp.to_str().unwrap()), Some(kp.to_str().unwrap()));
        let _ = std::fs::remove_file(&cp);
        let _ = std::fs::remove_file(&kp);
        assert!(r.is_ok(), "user PEM load failed: {:?}", r.err());
        // A missing file is a clean error, not a panic.
        assert!(tls_server_config(Some("/no/such/cert.pem"), Some("/no/such/key.pem")).is_err());
    }

    #[test]
    fn cli_ssl_cert_requires_key_and_vice_versa() {
        // clap `requires`: one without the other is rejected.
        assert!(Cli::try_parse_from(["rustycap", "--ssl", "-l", "--ssl-cert", "c.pem", "9000"]).is_err());
        assert!(Cli::try_parse_from(["rustycap", "--ssl", "-l", "--ssl-key", "k.pem", "9000"]).is_err());
        assert!(Cli::try_parse_from(
            ["rustycap", "--ssl", "-l", "--ssl-cert", "c.pem", "--ssl-key", "k.pem", "9000"]
        )
        .is_ok());
    }

    #[test]
    fn self_signed_server_and_noverify_client_handshake_and_exchange() {
        // End-to-end of the TLS stack this release relies on, in memory (no
        // sockets): the auto self-signed server config and the accept-any
        // client config must complete a handshake and move application data
        // both ways.
        let scfg = tls_server_config(None, None).unwrap();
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
    fn sha256_hex_known_vector() {
        // NIST test vector for "abc".
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_hex(b"").len(), 64);
    }

    #[test]
    fn resolve_addr_respects_family() {
        use std::net::IpAddr;
        // No preference -> first address returned (a literal resolves to itself).
        let a = resolve_addr("127.0.0.1", 80, false, false).unwrap();
        assert!(a.ip().is_ipv4());
        // -4 on a v4 literal is fine; -6 on it has no match -> error.
        assert!(resolve_addr("127.0.0.1", 80, true, false).is_ok());
        assert!(resolve_addr("127.0.0.1", 80, false, true).is_err());
        // -6 on a v6 literal is fine; -4 on it has no match -> error.
        let v6 = resolve_addr("::1", 80, false, true).unwrap();
        assert_eq!(v6.ip(), IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(resolve_addr("::1", 80, true, false).is_err());
    }

    #[test]
    fn cli_parses_recv_send_only_and_family() {
        let c = Cli::try_parse_from(["rustycap", "--recv-only", "-6", "host", "80"]).unwrap();
        assert!(c.recv_only);
        assert!(!c.send_only);
        assert!(c.ipv6);
        assert!(!c.ipv4);
        let d = Cli::try_parse_from(["rustycap", "--send-only", "-4", "host", "80"]).unwrap();
        assert!(d.send_only);
        assert!(d.ipv4);
    }

    #[test]
    fn cli_rejects_conflicting_pairs() {
        // --recv-only + --send-only and -4 + -6 are mutually exclusive.
        assert!(Cli::try_parse_from(["rustycap", "--recv-only", "--send-only", "h", "80"]).is_err());
        assert!(Cli::try_parse_from(["rustycap", "-4", "-6", "h", "80"]).is_err());
    }

    #[test]
    fn cli_parses_zero_io_and_source() {
        let c = Cli::try_parse_from(["rustycap", "-z", "-s", "10.0.0.1", "-g", "1234", "host", "80"])
            .unwrap();
        assert!(c.zero_io);
        assert_eq!(c.source.as_deref(), Some("10.0.0.1"));
        assert_eq!(c.source_port, Some(1234));
    }

    #[test]
    fn source_bind_addr_defaults_and_parse() {
        assert_eq!(
            source_bind_addr(None, None, false).unwrap(),
            "0.0.0.0:0".parse().unwrap()
        );
        assert_eq!(
            source_bind_addr(None, None, true).unwrap(),
            "[::]:0".parse().unwrap()
        );
        assert_eq!(
            source_bind_addr(Some("10.0.0.5"), Some(5353), false).unwrap(),
            "10.0.0.5:5353".parse().unwrap()
        );
        assert!(source_bind_addr(Some("not-an-ip"), None, false).is_err());
    }

    #[test]
    fn connect_tcp_binds_requested_source() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let _ = listener.accept();
        });
        // socket2 source-bind path: bind 127.0.0.1:<ephemeral>, connect loopback.
        let s = connect_tcp(addr, Some("127.0.0.1"), None, Some(2)).unwrap();
        assert!(s.local_addr().unwrap().ip().is_ipv4());
        assert_eq!(s.peer_addr().unwrap(), addr);
        drop(s);
        let _ = h.join();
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
