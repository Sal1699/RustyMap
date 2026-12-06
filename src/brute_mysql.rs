//! MySQL bruteforce — `mysql_native_password` and `caching_sha2_password`.
//!
//! Protocol summary:
//!
//!   1. Server sends a v10 Handshake packet:
//!      `proto-ver=10 | server-version\0 | thread-id(4) | salt1(8) |
//!       filler\0 | capability-lower(2) | charset(1) | status(2) |
//!       capability-upper(2) | auth-data-length(1) | reserved(10) |
//!       salt2(N) | auth-plugin-name\0`
//!      We extract the 20-byte salt (salt1 || salt2 without NULs) and the
//!      advertised auth plugin.
//!   2. Client sends HandshakeResponse41 with the auth-data for the plugin
//!      the server asked for.
//!   3. The server then drives an auth state machine: OK (0x00) / ERR (0xff) /
//!      AuthSwitchRequest (0xfe, new plugin + nonce) / AuthMoreData (0x01).
//!
//! Auth-data per plugin:
//!   - `mysql_native_password`: `SHA1(pw) XOR SHA1(salt || SHA1(SHA1(pw)))`
//!   - `caching_sha2_password` (MySQL 8.0 default): the fast-auth token
//!     `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) || nonce)`. On a cache miss
//!     the server asks for full authentication (AuthMoreData 0x04); over a
//!     plaintext socket we fetch the server's RSA public key (request 0x02),
//!     then send `RSA-OAEP(SHA-1)` of `(pw||0x00) XOR repeat(nonce)`. Without
//!     this, brute-forcing a modern (8.0 default) MySQL always false-negatives.

use crate::brute::{BruteAdapter, BruteConfig};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;

pub struct MysqlAdapter;

#[async_trait]
impl BruteAdapter for MysqlAdapter {
    fn protocol(&self) -> &'static str { "mysql" }
    async fn try_one(&self, cfg: &BruteConfig, user: &str, pass: &str) -> Result<bool> {
        let mut s = timeout(cfg.timeout, TcpStream::connect(cfg.target)).await??;

        // 1) Read Handshake v10
        let (seq, body) = read_packet(&mut s, cfg.timeout).await?;
        if body.is_empty() || body[0] != 10 {
            return Err(anyhow!("not a MySQL v10 handshake"));
        }
        let salt = extract_salt(&body)?;
        let plugin = extract_plugin(&body);

        // 2) Send HandshakeResponse41 for whichever plugin the server asked for.
        let (auth, client_plugin): (Vec<u8>, &str) = if plugin == "caching_sha2_password" {
            (caching_sha2_scramble(pass.as_bytes(), &salt), "caching_sha2_password")
        } else {
            // Default/native: an empty password uses a ZERO-LENGTH auth response
            // (auth-data-length 0), NOT a 20-byte zero scramble — otherwise the
            // server reads it as a wrong non-empty password (lab v0.100.3 BRUTE-2:
            // MySQL 5.0.51a with a blank root password, which hydra authenticates
            // and we did not).
            let a = if pass.is_empty() {
                Vec::new()
            } else {
                mysql_native_scramble(pass.as_bytes(), &salt).to_vec()
            };
            (a, "mysql_native_password")
        };
        let resp = build_handshake_response_plugin(user, &auth, client_plugin);
        write_packet(&mut s, seq.wrapping_add(1), &resp, cfg.timeout).await?;

        // 3) Drive the auth state machine: OK / ERR / auth-switch / full-auth.
        drive_auth(&mut s, cfg, pass, salt.to_vec()).await
    }
}

/// Extract the advertised `auth-plugin-name` from a v10 handshake body. It is
/// the trailing NUL-terminated string, so take everything after the last
/// interior NUL (the salt2 terminator). Empty/garbage for pre-4.1 servers,
/// which just means we fall through to native auth.
fn extract_plugin(body: &[u8]) -> String {
    let s = if body.last() == Some(&0) {
        &body[..body.len() - 1]
    } else {
        body
    };
    match s.iter().rposition(|&b| b == 0) {
        Some(p) => String::from_utf8_lossy(&s[p + 1..]).to_string(),
        None => String::new(),
    }
}

/// `caching_sha2_password` fast-auth token (32 bytes):
///   `XOR( SHA256(pw), SHA256( SHA256(SHA256(pw)) || nonce ) )`.
/// An empty password yields an empty token (zero-length auth response).
pub fn caching_sha2_scramble(password: &[u8], nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let stage1: [u8; 32] = Sha256::digest(password).into();
    let stage2: [u8; 32] = Sha256::digest(stage1).into();
    let mut h = Sha256::new();
    h.update(stage2);
    h.update(nonce);
    let digest: [u8; 32] = h.finalize().into();
    stage1.iter().zip(digest.iter()).map(|(a, b)| a ^ b).collect()
}

/// Encrypt the password for `caching_sha2_password` full authentication over a
/// plaintext socket: `(pw || 0x00) XOR repeat(nonce)`, RSA-OAEP(SHA-1) with the
/// server's public key (PEM, SubjectPublicKeyInfo — MySQL 8's format).
pub fn rsa_encrypt_password(pubkey_pem: &str, password: &str, nonce: &[u8]) -> Result<Vec<u8>> {
    if nonce.is_empty() {
        return Err(anyhow!("empty nonce for RSA full-auth"));
    }
    let mut buf = password.as_bytes().to_vec();
    buf.push(0); // NUL-terminate before XOR
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= nonce[i % nonce.len()];
    }
    let key = RsaPublicKey::from_public_key_pem(pubkey_pem.trim())
        .map_err(|e| anyhow!("MySQL RSA public key parse: {e}"))?;
    key.encrypt(&mut rand::thread_rng(), Oaep::new::<Sha1>(), &buf)
        .map_err(|e| anyhow!("MySQL RSA encrypt: {e}"))
}

/// Drive the post-HandshakeResponse auth exchange to a verdict. Handles OK,
/// ERR, AuthSwitchRequest (recompute for the new plugin+nonce) and AuthMoreData
/// (fast-auth success, or full authentication via the RSA public-key path).
async fn drive_auth(
    s: &mut TcpStream,
    cfg: &BruteConfig,
    pass: &str,
    mut nonce: Vec<u8>,
) -> Result<bool> {
    for _ in 0..8 {
        let (seq, body) = read_packet(s, cfg.timeout).await?;
        match body.first().copied() {
            Some(0x00) => return Ok(true),  // OK packet
            Some(0xff) => return Ok(false), // ERR packet
            Some(0xfe) => {
                // AuthSwitchRequest: 0xfe | plugin\0 | auth-plugin-data(20)[\0]
                let rest = &body[1..];
                let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                let new_plugin = String::from_utf8_lossy(&rest[..nul]).to_string();
                nonce = rest
                    .get(nul + 1..)
                    .map(|n| n.iter().copied().take(20).collect())
                    .unwrap_or_default();
                let token: Vec<u8> = match new_plugin.as_str() {
                    "caching_sha2_password" => caching_sha2_scramble(pass.as_bytes(), &nonce),
                    "mysql_native_password" => {
                        if pass.is_empty() {
                            Vec::new()
                        } else {
                            let mut salt = [0u8; 20];
                            let n = nonce.len().min(20);
                            salt[..n].copy_from_slice(&nonce[..n]);
                            mysql_native_scramble(pass.as_bytes(), &salt).to_vec()
                        }
                    }
                    _ => return Ok(false), // unsupported switch target
                };
                write_packet(s, seq.wrapping_add(1), &token, cfg.timeout).await?;
            }
            Some(0x01) => {
                // AuthMoreData
                match body.get(1).copied() {
                    Some(0x03) => continue, // fast_auth_success — OK packet follows
                    Some(0x04) => {
                        // perform_full_authentication: request the server's RSA
                        // public key (0x02), then send the encrypted password.
                        write_packet(s, seq.wrapping_add(1), &[0x02], cfg.timeout).await?;
                        let (seq2, pk) = read_packet(s, cfg.timeout).await?;
                        if pk.first().copied() != Some(0x01) {
                            return Ok(false);
                        }
                        let pem = String::from_utf8_lossy(&pk[1..]).to_string();
                        let enc = rsa_encrypt_password(&pem, pass, &nonce)?;
                        write_packet(s, seq2.wrapping_add(1), &enc, cfg.timeout).await?;
                    }
                    _ => return Ok(false),
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(false)
}

/// Read one MySQL packet header (3 bytes length + 1 byte sequence)
/// then the payload.
async fn read_packet(s: &mut TcpStream, dur: std::time::Duration) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    timeout(dur, s.read_exact(&mut hdr)).await??;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let seq = hdr[3];
    let mut body = vec![0u8; len];
    timeout(dur, s.read_exact(&mut body)).await??;
    Ok((seq, body))
}

async fn write_packet(s: &mut TcpStream, seq: u8, body: &[u8], dur: std::time::Duration) -> Result<()> {
    let len = body.len();
    let hdr = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ];
    timeout(dur, s.write_all(&hdr)).await??;
    timeout(dur, s.write_all(body)).await??;
    Ok(())
}

/// Walk the v10 handshake body extracting the 20-byte salt
/// (salt1 + salt2). Returns the 20 raw bytes (without the trailing
/// NULs the server places between them).
pub fn extract_salt(body: &[u8]) -> Result<[u8; 20]> {
    // Layout offsets:
    //   [0]       proto version (10)
    //   [1..]     server version string + NUL
    //   then       thread-id (4) | salt1 (8) | filler(0x00) | cap-lo(2) |
    //              charset(1) | status(2) | cap-hi(2) | auth-len(1) |
    //              reserved(10) | salt2(>=12) | NUL | plugin-name NUL
    let mut p = 1usize;
    while p < body.len() && body[p] != 0 {
        p += 1;
    }
    if p + 1 + 4 + 8 + 1 > body.len() {
        return Err(anyhow!("handshake too short"));
    }
    p += 1; // skip NUL
    p += 4; // thread-id
    let salt1 = &body[p..p + 8];
    p += 8;
    p += 1; // filler NUL
    if p + 2 + 1 + 2 + 2 + 1 + 10 > body.len() {
        return Err(anyhow!("handshake truncated before salt2"));
    }
    p += 2 + 1 + 2 + 2; // cap-lo + charset + status + cap-hi
    let auth_len = body[p] as usize;
    p += 1;
    p += 10; // reserved
    // salt2 length = max(12, auth_len - 8 - 1) per docs; we read 12 and
    // trim trailing NUL.
    if p + 12 > body.len() {
        return Err(anyhow!("handshake truncated in salt2"));
    }
    let salt2_len = 12.min(body.len() - p);
    let _ = auth_len;
    let salt2 = &body[p..p + salt2_len];

    let mut out = [0u8; 20];
    out[..8].copy_from_slice(salt1);
    out[8..8 + salt2_len.min(12)].copy_from_slice(&salt2[..salt2_len.min(12)]);
    Ok(out)
}

/// Compute the 20-byte scramble for `mysql_native_password`:
///   SHA1(password) XOR SHA1(salt || SHA1(SHA1(password)))
pub fn mysql_native_scramble(password: &[u8], salt: &[u8; 20]) -> [u8; 20] {
    if password.is_empty() {
        return [0u8; 20];
    }
    let h1: [u8; 20] = Sha1::digest(password).into();
    let h2: [u8; 20] = Sha1::digest(h1).into();
    let mut hasher = Sha1::new();
    hasher.update(salt);
    hasher.update(h2);
    let h3: [u8; 20] = hasher.finalize().into();

    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = h1[i] ^ h3[i];
    }
    out
}

/// Build the HandshakeResponse41. `auth` is the auth-data: the 20-byte native
/// scramble for a real password, or an **empty slice for an empty password**
/// (the length-prefix then goes out as 0, which is how the server recognises a
/// blank password under CLIENT_SECURE_CONNECTION).
/// Build a HandshakeResponse41 with an explicit client auth plugin name
/// (`mysql_native_password` or `caching_sha2_password`).
pub fn build_handshake_response_plugin(user: &str, auth: &[u8], plugin: &str) -> Vec<u8> {
    let capabilities: u32 = CLIENT_LONG_PASSWORD
        | CLIENT_PROTOCOL_41
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH;
    let max_packet: u32 = 16_777_215;
    let charset: u8 = 0x21; // utf8_general_ci

    let mut body: Vec<u8> = Vec::with_capacity(64 + user.len());
    body.extend_from_slice(&capabilities.to_le_bytes());
    body.extend_from_slice(&max_packet.to_le_bytes());
    body.push(charset);
    body.extend_from_slice(&[0u8; 23]); // filler
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.push(auth.len() as u8); // auth-data length (0 for an empty password)
    body.extend_from_slice(auth);
    body.extend_from_slice(plugin.as_bytes());
    body.push(0);
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_password_yields_zero_scramble() {
        let salt = [0u8; 20];
        assert_eq!(mysql_native_scramble(b"", &salt), [0u8; 20]);
    }

    #[test]
    fn scramble_is_deterministic() {
        let salt = *b"AAAAAAAAAAAAAAAAAAAA";
        let a = mysql_native_scramble(b"secret", &salt);
        let b = mysql_native_scramble(b"secret", &salt);
        assert_eq!(a, b);
    }

    #[test]
    fn scramble_differs_per_password() {
        let salt = *b"AAAAAAAAAAAAAAAAAAAA";
        let a = mysql_native_scramble(b"alice", &salt);
        let b = mysql_native_scramble(b"alic3", &salt);
        assert_ne!(a, b);
    }

    #[test]
    fn scramble_differs_per_salt() {
        let s1: [u8; 20] = [1; 20];
        let s2: [u8; 20] = [2; 20];
        let a = mysql_native_scramble(b"alice", &s1);
        let b = mysql_native_scramble(b"alice", &s2);
        assert_ne!(a, b);
    }

    #[test]
    fn build_handshake_response_contains_user_and_plugin_name() {
        let scramble = [0u8; 20];
        let resp = build_handshake_response_plugin("alice", &scramble, "mysql_native_password");
        let s = String::from_utf8_lossy(&resp);
        assert!(s.contains("alice"));
        assert!(s.contains("mysql_native_password"));
    }

    #[test]
    fn empty_password_response_sends_zero_auth_len() {
        // BRUTE-2: an empty password must emit auth-data-length 0 and no
        // scramble, immediately followed by the plugin name.
        let resp = build_handshake_response_plugin("root", &[], "mysql_native_password");
        let pos = resp.windows(5).position(|w| w == b"root\0").unwrap();
        let len_idx = pos + 5;
        assert_eq!(resp[len_idx], 0, "empty password → auth-data-length 0");
        assert_eq!(&resp[len_idx + 1..len_idx + 1 + 21], b"mysql_native_password");
    }

    #[test]
    fn nonempty_password_response_sends_20_byte_auth() {
        let scramble = [7u8; 20];
        let resp = build_handshake_response_plugin("root", &scramble, "mysql_native_password");
        let pos = resp.windows(5).position(|w| w == b"root\0").unwrap();
        let len_idx = pos + 5;
        assert_eq!(resp[len_idx], 20);
        assert_eq!(&resp[len_idx + 1..len_idx + 21], &scramble);
    }

    #[test]
    fn build_handshake_response_starts_with_capabilities_le() {
        let scramble = [0u8; 20];
        let resp = build_handshake_response_plugin("u", &scramble, "mysql_native_password");
        let caps = u32::from_le_bytes([resp[0], resp[1], resp[2], resp[3]]);
        assert!(caps & CLIENT_PROTOCOL_41 != 0);
        assert!(caps & CLIENT_PLUGIN_AUTH != 0);
    }

    #[test]
    fn extract_salt_walks_synthetic_handshake() {
        // Build a minimal handshake: proto=10, server-version "8.0\0",
        // thread-id 0x12345678, salt1 = AAAAAAAA, filler 0, cap-lo, charset,
        // status, cap-hi, auth-len=21, reserved(10), salt2 12-byte
        let mut body = vec![10u8];
        body.extend_from_slice(b"8.0\0");
        body.extend_from_slice(&0x12345678u32.to_le_bytes());
        body.extend_from_slice(b"AAAAAAAA");
        body.push(0x00);
        body.extend_from_slice(&[0x0f, 0x80]); // cap-lo
        body.push(0x21); // charset
        body.extend_from_slice(&[0x02, 0x00]); // status
        body.extend_from_slice(&[0x0f, 0x82]); // cap-hi
        body.push(21); // auth-len
        body.extend_from_slice(&[0u8; 10]); // reserved
        body.extend_from_slice(b"BBBBBBBBBBBB"); // salt2 12 bytes

        let salt = extract_salt(&body).unwrap();
        assert_eq!(&salt[..8], b"AAAAAAAA");
        assert_eq!(&salt[8..], b"BBBBBBBBBBBB");
    }

    #[test]
    fn extract_plugin_reads_trailing_name() {
        assert_eq!(
            extract_plugin(b"xx\0caching_sha2_password\0"),
            "caching_sha2_password"
        );
        assert_eq!(
            extract_plugin(b"salt\0mysql_native_password\0"),
            "mysql_native_password"
        );
    }

    #[test]
    fn caching_sha2_scramble_shape_and_sensitivity() {
        let nonce: Vec<u8> = (0u8..20).collect();
        assert!(caching_sha2_scramble(b"", &nonce).is_empty());
        let a = caching_sha2_scramble(b"secret", &nonce);
        assert_eq!(a.len(), 32);
        assert_eq!(a, caching_sha2_scramble(b"secret", &nonce)); // deterministic
        assert_ne!(a, caching_sha2_scramble(b"secreX", &nonce)); // per-password
        let nonce2: Vec<u8> = (1u8..21).collect();
        assert_ne!(a, caching_sha2_scramble(b"secret", &nonce2)); // per-nonce
    }

    #[test]
    fn handshake_response_carries_caching_sha2_plugin() {
        let tok = [9u8; 32];
        let resp = build_handshake_response_plugin("root", &tok, "caching_sha2_password");
        let s = String::from_utf8_lossy(&resp);
        assert!(s.contains("root"));
        assert!(s.contains("caching_sha2_password"));
        assert!(!s.contains("mysql_native_password"));
    }

    #[test]
    fn rsa_full_auth_roundtrip() {
        // Validate the RSA full-auth crypto end-to-end without a MySQL server:
        // generate a keypair, encrypt the XORed password with our function, and
        // confirm the server (private key) recovers `(pw||0) XOR repeat(nonce)`.
        use rsa::pkcs8::{EncodePublicKey, LineEnding};
        use rsa::RsaPrivateKey;
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
        let pub_key = RsaPublicKey::from(&priv_key);
        let pem = pub_key.to_public_key_pem(LineEnding::LF).expect("pem");

        let nonce: Vec<u8> = (0u8..20).collect();
        let enc = rsa_encrypt_password(&pem, "s3cr3t!", &nonce).expect("encrypt");
        let dec = priv_key
            .decrypt(Oaep::new::<Sha1>(), &enc)
            .expect("decrypt");

        let mut expected = b"s3cr3t!".to_vec();
        expected.push(0);
        for (i, b) in expected.iter_mut().enumerate() {
            *b ^= nonce[i % nonce.len()];
        }
        assert_eq!(dec, expected);
    }

    #[test]
    fn rsa_encrypt_rejects_bad_pem() {
        assert!(rsa_encrypt_password("not a key", "pw", &[1, 2, 3]).is_err());
        // valid-looking call still needs a non-empty nonce
        assert!(rsa_encrypt_password("-----BEGIN PUBLIC KEY-----\nAA\n-----END PUBLIC KEY-----", "pw", &[]).is_err());
    }
}
