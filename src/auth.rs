//! Contraseñas scrypt y tokens HMAC.
//!
//! El hash en disco es `salt_b64|hash_b64`, el mismo formato que la versión
//! Python (`hashlib.scrypt`, N=2^14, r=8, p=1, 32 bytes). Una base ya
//! configurada sigue valiendo después del cambio de lenguaje.
//!
//! El token es `base64url(cuerpo || NUL || HMAC-SHA256)`. El NUL evita el
//! fallo de la v4.0.0, cuando un punto dentro del MAC partía el token.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use hmac::{Hmac, Mac};
use scrypt::{scrypt, Params};
use sha2::Sha256;

const SCRYPT_LOG_N: u8 = 14;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const DK_LEN: usize = 32;
pub const SESSION_TTL: u64 = 30 * 60;

type HmacSha256 = Hmac<Sha256>;

fn secret() -> &'static str {
    static SECRET: OnceLock<String> = OnceLock::new();
    SECRET.get_or_init(|| {
        if let Ok(s) = std::env::var("WZ_SESSION_SECRET") {
            let t = s.trim().to_string();
            if !t.is_empty() {
                return t;
            }
        }
        if let Ok(path) = std::env::var("WZ_SESSION_SECRET_FILE") {
            if let Ok(s) = std::fs::read_to_string(path) {
                let t = s.trim().to_string();
                if !t.is_empty() {
                    return t;
                }
            }
        }
        let mut buf = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
        }
        hex_encode(&buf)
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut salt);
    }
    hash_password_with_salt(pw, &salt)
}

pub fn hash_password_with_salt(pw: &str, salt: &[u8]) -> String {
    let params = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, DK_LEN).expect("params scrypt");
    let mut out = [0u8; DK_LEN];
    scrypt(pw.as_bytes(), salt, &params, &mut out).expect("scrypt");
    format!("{}|{}", STANDARD.encode(salt), STANDARD.encode(out))
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let Some((salt_b64, hash_b64)) = stored.split_once('|') else {
        return false;
    };
    let Ok(salt) = STANDARD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = STANDARD.decode(hash_b64) else {
        return false;
    };
    if expected.is_empty() {
        return false;
    }
    let Ok(params) = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, expected.len()) else {
        return false;
    };
    let mut out = vec![0u8; expected.len()];
    if scrypt(pw.as_bytes(), &salt, &params, &mut out).is_err() {
        return false;
    }
    // comparación en tiempo constante
    if out.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in out.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn create_token(username: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let body = format!("{ts}:{username}");
    sign(body.as_bytes())
}

pub fn verify_token(token: &str, username: &str) -> bool {
    let Ok(raw) = URL_SAFE.decode(token.trim()) else {
        return false;
    };
    let Some(pos) = raw.iter().position(|b| *b == 0) else {
        return false;
    };
    let (body, mac) = raw.split_at(pos);
    let mac = &mac[1..];
    let expected = hmac_sha256(body);
    if mac.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in mac.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let Some((ts, uname)) = text.split_once(':') else {
        return false;
    };
    if uname != username {
        return false;
    }
    let Ok(ts) = ts.parse::<u64>() else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(ts) < SESSION_TTL
}

fn sign(payload: &[u8]) -> String {
    let mut raw = Vec::with_capacity(payload.len() + 1 + 32);
    raw.extend_from_slice(payload);
    raw.push(0);
    raw.extend_from_slice(&hmac_sha256(payload));
    URL_SAFE.encode(raw)
}

fn hmac_sha256(payload: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret().as_bytes()).expect("hmac key");
    mac.update(payload);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrypt_matches_python_hashlib() {
        // hashlib.scrypt(b"secreto123", salt=bytes.fromhex("0011..ff"), n=2**14, r=8, p=1, dklen=32)
        let salt = hex_decode("00112233445566778899aabbccddeeff");
        let stored = hash_password_with_salt("secreto123", &salt);
        assert_eq!(
            stored,
            "ABEiM0RVZneImaq7zN3u/w==|spk+vwE9xMKdyfT3zDAD3UdQd+EB+MQuerWRpaQhOvc="
        );
        assert!(verify_password("secreto123", &stored));
        assert!(!verify_password("otra", &stored));
    }

    #[test]
    fn tokens_roundtrip() {
        for i in 0..32 {
            let user = format!("user{i}");
            let tok = create_token(&user);
            assert!(verify_token(&tok, &user), "{tok}");
            assert!(!verify_token(&tok, "otro"));
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
