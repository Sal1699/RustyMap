//! PostgreSQL bruteforce — cleartext, md5, and SCRAM-SHA-256.
//!
//! Flow (Postgres frontend/backend protocol v3.0):
//!
//!   1. Client sends StartupMessage with `user` + `database` (and
//!      we set `database = postgres` as the default fallback).
//!   2. Server replies with an AuthenticationRequest. We handle:
//!        - `R 0`  = AuthenticationOk (rare — no auth required)
//!        - `R 3`  = AuthenticationCleartextPassword
//!        - `R 5 + 4-byte salt`  = AuthenticationMD5Password
//!        - `R 10 …` = AuthenticationSASL → SCRAM-SHA-256 (the default
//!                    on PostgreSQL 10+, and the only mechanism on a
//!                    modern `password_encryption = scram-sha-256`
//!                    server). Implemented per RFC 5802 / RFC 7677.
//!   3. Client sends PasswordMessage / SASL messages with:
//!        - cleartext: raw password
//!        - md5: `"md5" + md5_hex(md5_hex(password + user) + salt)`
//!        - scram: client-first → server-first → client-final (proof)
//!   4. Server replies AuthenticationOk (success) or ErrorResponse
//!      (failure). We read just enough to distinguish.

use crate::brute::{BruteAdapter, BruteConfig};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::RngCore as _;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

type HmacSha256 = Hmac<Sha256>;

pub struct PostgresAdapter {
    pub database: String,
}

impl Default for PostgresAdapter {
    fn default() -> Self {
        Self { database: "postgres".into() }
    }
}

#[async_trait]
impl BruteAdapter for PostgresAdapter {
    fn protocol(&self) -> &'static str { "postgres" }
    async fn try_one(&self, cfg: &BruteConfig, user: &str, pass: &str) -> Result<bool> {
        let mut s = timeout(cfg.timeout, TcpStream::connect(cfg.target)).await??;

        // 1) StartupMessage
        let startup = build_startup(user, &self.database);
        timeout(cfg.timeout, s.write_all(&startup)).await??;

        // 2) Read AuthenticationRequest (type 'R' = 0x52)
        let (msg_type, body) = read_message(&mut s, cfg.timeout).await?;
        if msg_type != b'R' || body.len() < 4 {
            return Ok(false);
        }
        let auth_type = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        match auth_type {
            0 => return Ok(true), // AuthenticationOk — no password needed
            3 => {
                // Cleartext password
                let pkt = build_password_msg(pass.as_bytes());
                timeout(cfg.timeout, s.write_all(&pkt)).await??;
            }
            5 => {
                // MD5 with 4-byte salt
                if body.len() < 8 {
                    return Ok(false);
                }
                let salt = &body[4..8];
                let hash_hex = md5_pg_response(user, pass, salt);
                let pkt = build_password_msg(hash_hex.as_bytes());
                timeout(cfg.timeout, s.write_all(&pkt)).await??;
            }
            10 => {
                // AuthenticationSASL → run the SCRAM-SHA-256 exchange.
                // `body[4..]` is the NUL-separated mechanism list.
                return scram_sha256_auth(&mut s, cfg, pass, &body[4..]).await;
            }
            _ => return Ok(false),
        }

        // 3) Read next message — 'R 0' (AuthenticationOk) = success.
        let (msg_type, body) = read_message(&mut s, cfg.timeout).await?;
        if msg_type == b'R' && body.len() >= 4 {
            let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            return Ok(code == 0);
        }
        Ok(false)
    }
}

/// Build a v3.0 StartupMessage. Length-prefixed (4B big-endian),
/// version 196608 (= 3.0 << 16), then null-terminated key/value
/// pairs, terminated by an extra NUL.
pub fn build_startup(user: &str, database: &str) -> Vec<u8> {
    let mut params: Vec<u8> = Vec::new();
    for (k, v) in &[("user", user), ("database", database), ("application_name", "rustymap")] {
        params.extend_from_slice(k.as_bytes());
        params.push(0);
        params.extend_from_slice(v.as_bytes());
        params.push(0);
    }
    params.push(0); // final terminator

    let total = 4 + 4 + params.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&(total as u32).to_be_bytes());
    pkt.extend_from_slice(&196608u32.to_be_bytes()); // protocol v3.0
    pkt.extend_from_slice(&params);
    pkt
}

/// Build a PasswordMessage ('p'). The body is the password bytes
/// followed by a NUL terminator.
pub fn build_password_msg(password: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(password.len() + 1);
    body.extend_from_slice(password);
    body.push(0);
    let mut pkt = Vec::with_capacity(1 + 4 + body.len());
    pkt.push(b'p');
    pkt.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

/// MD5 challenge response per PG docs §55.2.4:
///   `"md5" + md5_hex( md5_hex(password + user) + salt )`
pub fn md5_pg_response(user: &str, pass: &str, salt: &[u8]) -> String {
    let mut h1 = Md5::new();
    h1.update(pass.as_bytes());
    h1.update(user.as_bytes());
    let inner_hex = format!("{:x}", h1.finalize());

    let mut h2 = Md5::new();
    h2.update(inner_hex.as_bytes());
    h2.update(salt);
    format!("md5{:x}", h2.finalize())
}

/// Read one Postgres message: type byte + 4-byte length (includes
/// the length field itself, not the type byte) + body.
async fn read_message(s: &mut TcpStream, dur: std::time::Duration) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    timeout(dur, s.read_exact(&mut hdr)).await??;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if !(4..=65536).contains(&len) {
        return Err(anyhow::anyhow!("bogus PG message length {}", len));
    }
    let mut body = vec![0u8; len - 4];
    timeout(dur, s.read_exact(&mut body)).await??;
    Ok((hdr[0], body))
}

/// Frame a tagged frontend message: type byte + Int32 length (self-
/// inclusive, excludes the type byte) + body.
fn tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + body.len());
    pkt.push(tag);
    pkt.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    pkt.extend_from_slice(body);
    pkt
}

/// SHA-256 of `data`. (`Digest` is already in scope via the md5 import —
/// both crates re-export the same `digest::Digest` trait.)
fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA-256(key, data). The key may be any length (HMAC pads/hashes it).
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// SCRAM `Hi(str, salt, i)` = PBKDF2-HMAC-SHA-256 with dkLen = 32.
pub fn scram_hi(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    // U1 = HMAC(password, salt || INT(1))
    let mut u = {
        let mut mac = HmacSha256::new_from_slice(password).expect("HMAC key");
        mac.update(salt);
        mac.update(&1u32.to_be_bytes());
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        out
    };
    let mut result = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (r, x) in result.iter_mut().zip(u.iter()) {
            *r ^= *x;
        }
    }
    result
}

/// Compute the base64 ClientProof for a SCRAM-SHA-256 exchange.
/// `auth_message` = client-first-bare + "," + server-first + "," +
/// client-final-without-proof (RFC 5802 §3).
pub fn scram_client_proof(password: &str, salt: &[u8], iterations: u32, auth_message: &str) -> String {
    let salted = scram_hi(password.as_bytes(), salt, iterations);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256(&client_key);
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut proof = client_key;
    for (p, s) in proof.iter_mut().zip(client_sig.iter()) {
        *p ^= *s;
    }
    STANDARD.encode(proof)
}

/// Parse a SCRAM server-first-message `r=<nonce>,s=<b64 salt>,i=<iters>`.
fn parse_server_first(msg: &str) -> Result<(String, Vec<u8>, u32)> {
    let (mut nonce, mut salt_b64, mut iters) = (None, None, None);
    for part in msg.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            nonce = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse::<u32>().ok();
        }
    }
    let nonce = nonce.ok_or_else(|| anyhow!("SCRAM server-first missing r="))?;
    let salt = STANDARD
        .decode(salt_b64.ok_or_else(|| anyhow!("SCRAM server-first missing s="))?)
        .map_err(|_| anyhow!("SCRAM salt not valid base64"))?;
    let iters = iters.ok_or_else(|| anyhow!("SCRAM server-first missing/invalid i="))?;
    // A hostile/broken server could demand an absurd PBKDF2 round count to
    // stall us; PG uses 4096. Cap it well above any legitimate value.
    if iters == 0 || iters > 1_000_000 {
        return Err(anyhow!("SCRAM iteration count {iters} out of range"));
    }
    Ok((nonce, salt, iters))
}

/// A fresh client nonce: 18 random bytes, base64-encoded. base64's alphabet
/// contains no ',' so the result is a valid SCRAM printable nonce.
fn scram_nonce() -> String {
    let mut raw = [0u8; 18];
    rand::thread_rng().fill_bytes(&mut raw);
    STANDARD.encode(raw)
}

/// Run a SCRAM-SHA-256 exchange on an already-started connection (we have just
/// read AuthenticationSASL). Returns Ok(true) on AuthenticationOk, Ok(false) on
/// an auth failure / unsupported mechanism.
async fn scram_sha256_auth(
    s: &mut TcpStream,
    cfg: &BruteConfig,
    pass: &str,
    mech_list: &[u8],
) -> Result<bool> {
    // The server advertises mechanisms as NUL-terminated strings. We only do
    // SCRAM-SHA-256 (not the -PLUS channel-binding variant).
    let mechs = String::from_utf8_lossy(mech_list);
    if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
        return Ok(false);
    }

    // client-first
    let cnonce = scram_nonce();
    let client_first_bare = format!("n=,r={cnonce}");
    let client_first = format!("n,,{client_first_bare}");
    let mut init = Vec::new();
    init.extend_from_slice(b"SCRAM-SHA-256\0");
    init.extend_from_slice(&(client_first.len() as u32).to_be_bytes());
    init.extend_from_slice(client_first.as_bytes());
    timeout(cfg.timeout, s.write_all(&tagged(b'p', &init))).await??;

    // server-first (AuthenticationSASLContinue, R code 11)
    let (t, body) = read_message(s, cfg.timeout).await?;
    if t != b'R' || body.len() < 4 || u32::from_be_bytes([body[0], body[1], body[2], body[3]]) != 11 {
        return Ok(false);
    }
    let server_first = String::from_utf8_lossy(&body[4..]).to_string();
    let (snonce, salt, iters) = parse_server_first(&server_first)?;
    // The server nonce must extend ours (RFC 5802 §5.1) — otherwise it's not
    // answering our challenge.
    if !snonce.starts_with(&cnonce) {
        return Ok(false);
    }

    // client-final
    let client_final_bare = format!("c=biws,r={snonce}");
    let auth_message = format!("{client_first_bare},{server_first},{client_final_bare}");
    let proof = scram_client_proof(pass, &salt, iters, &auth_message);
    let client_final = format!("{client_final_bare},p={proof}");
    timeout(cfg.timeout, s.write_all(&tagged(b'p', client_final.as_bytes()))).await??;

    // Expect AuthenticationSASLFinal (R 12) then AuthenticationOk (R 0); a wrong
    // password yields an ErrorResponse ('E'). Read a few messages to decide.
    for _ in 0..4 {
        let (t, body) = read_message(s, cfg.timeout).await?;
        match t {
            b'R' if body.len() >= 4 => {
                match u32::from_be_bytes([body[0], body[1], body[2], body[3]]) {
                    0 => return Ok(true),  // AuthenticationOk
                    12 => continue,        // SASLFinal — the next message decides
                    _ => return Ok(false),
                }
            }
            b'E' => return Ok(false), // ErrorResponse = auth failed
            _ => return Ok(false),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_startup_layout() {
        let pkt = build_startup("alice", "postgres");
        // Length field comes first (big-endian)
        let len = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
        assert_eq!(len, pkt.len());
        // Protocol version 3.0 = 196608
        assert_eq!(&pkt[4..8], &196608u32.to_be_bytes());
        // Must contain "user", "alice", "database", "postgres"
        let s = String::from_utf8_lossy(&pkt);
        assert!(s.contains("user"));
        assert!(s.contains("alice"));
        assert!(s.contains("database"));
        assert!(s.contains("postgres"));
        // Must end in NUL terminator
        assert_eq!(*pkt.last().unwrap(), 0);
    }

    #[test]
    fn build_password_msg_has_p_prefix() {
        let pkt = build_password_msg(b"secret");
        assert_eq!(pkt[0], b'p');
        let len = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]) as usize;
        // 4 (length itself) + 6 (secret) + 1 (NUL)
        assert_eq!(len, 11);
        // Body ends with NUL
        assert_eq!(*pkt.last().unwrap(), 0);
    }

    #[test]
    fn md5_pg_response_matches_known_vector() {
        // Reference vector — compute md5("md5" + md5(md5("password" + "alice") + salt))
        // We re-derive here to make the test self-consistent rather
        // than depending on an external golden value.
        let user = "alice";
        let pass = "password";
        let salt: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

        let inner = {
            let mut h = Md5::new();
            h.update(pass.as_bytes());
            h.update(user.as_bytes());
            format!("{:x}", h.finalize())
        };
        let expected = {
            let mut h = Md5::new();
            h.update(inner.as_bytes());
            h.update(salt);
            format!("md5{:x}", h.finalize())
        };
        assert_eq!(md5_pg_response(user, pass, &salt), expected);
    }

    #[test]
    fn md5_pg_response_differs_per_password() {
        let salt = b"\x01\x02\x03\x04";
        let a = md5_pg_response("alice", "p1", salt);
        let b = md5_pg_response("alice", "p2", salt);
        assert_ne!(a, b);
        assert!(a.starts_with("md5"));
        assert!(b.starts_with("md5"));
    }

    #[test]
    fn md5_pg_response_differs_per_salt() {
        let a = md5_pg_response("alice", "p1", b"\x01\x02\x03\x04");
        let b = md5_pg_response("alice", "p1", b"\x05\x06\x07\x08");
        assert_ne!(a, b);
    }

    #[test]
    fn scram_client_proof_matches_rfc7677_vector() {
        // RFC 7677 §3 worked example (SCRAM-SHA-256), username "user",
        // password "pencil". We reconstruct the exact AuthMessage from the RFC
        // strings and check the ClientProof base64 matches the published value.
        let client_first_bare = "n=user,r=rOprNGfwEbeRWgbNEkqO";
        let server_first =
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final_bare =
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let salt = STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let auth_message = format!("{client_first_bare},{server_first},{client_final_bare}");
        let proof = scram_client_proof("pencil", &salt, 4096, &auth_message);
        assert_eq!(proof, "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    }

    #[test]
    fn scram_hi_is_deterministic_and_salt_sensitive() {
        let a = scram_hi(b"pencil", b"salt-one", 4096);
        let b = scram_hi(b"pencil", b"salt-one", 4096);
        let c = scram_hi(b"pencil", b"salt-two", 4096);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn parse_server_first_extracts_fields() {
        let (nonce, salt, iters) =
            parse_server_first("r=abc123def,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
        assert_eq!(nonce, "abc123def");
        assert_eq!(iters, 4096);
        assert_eq!(salt, STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap());
    }

    #[test]
    fn parse_server_first_rejects_bad_input() {
        assert!(parse_server_first("r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==").is_err()); // no i=
        assert!(parse_server_first("r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0").is_err()); // i=0
        assert!(parse_server_first("r=abc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=99999999").is_err()); // too big
        assert!(parse_server_first("r=abc,s=not!base64!,i=4096").is_err()); // bad salt
    }

    #[test]
    fn scram_nonce_is_fresh_and_comma_free() {
        let a = scram_nonce();
        let b = scram_nonce();
        assert_ne!(a, b, "nonces must differ");
        assert!(!a.contains(','), "SCRAM nonce must not contain ','");
    }
}
