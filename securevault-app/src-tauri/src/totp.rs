//! RFC 6238 TOTP (Time-based One-Time Password) generator for SecureVault.
//! Pure-Rust implementation of RFC 3174 (SHA-1), RFC 2104 (HMAC-SHA1),
//! RFC 4648 (Base32), RFC 4226 (HOTP), and RFC 6238 (TOTP) with zero extra dependencies.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_TOTP_PERIOD: u64 = 30;
pub const DEFAULT_TOTP_DIGITS: u32 = 6;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum TotpError {
    #[error("Invalid Base32 TOTP secret")]
    InvalidSecret,
    #[error("System clock error")]
    ClockError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

/// Extract raw Base32 secret from either a plain secret string or an `otpauth://totp/...` URI
pub fn normalize_totp_secret(input: &str) -> Result<String, TotpError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(TotpError::InvalidSecret);
    }

    let raw = if trimmed.to_lowercase().starts_with("otpauth://") {
        let query = trimmed.split('?').nth(1).ok_or(TotpError::InvalidSecret)?;
        query
            .split('&')
            .find_map(|pair| {
                let mut parts = pair.splitn(2, '=');
                let k = parts.next()?.to_lowercase();
                let v = parts.next()?;
                if k == "secret" {
                    Some(v.to_string())
                } else {
                    None
                }
            })
            .ok_or(TotpError::InvalidSecret)?
    } else {
        trimmed.to_string()
    };

    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(TotpError::InvalidSecret);
    }

    // Validate by attempting Base32 decode
    let decoded = base32_decode(&cleaned)?;
    if decoded.is_empty() {
        return Err(TotpError::InvalidSecret);
    }

    Ok(cleaned)
}

/// Decode RFC 4648 Base32 (uppercase, padding optional)
pub fn base32_decode(input: &str) -> Result<Vec<u8>, TotpError> {
    let mut output = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' || ch == '-' {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return Err(TotpError::InvalidSecret),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            output.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    Ok(output)
}

/// Pure-Rust SHA-1 (RFC 3174) — used solely for standard RFC 6238 TOTP HMAC-SHA1
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&h0.to_be_bytes());
    digest[4..8].copy_from_slice(&h1.to_be_bytes());
    digest[8..12].copy_from_slice(&h2.to_be_bytes());
    digest[12..16].copy_from_slice(&h3.to_be_bytes());
    digest[16..20].copy_from_slice(&h4.to_be_bytes());
    digest
}

/// RFC 2104 HMAC-SHA1
fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(64 + 20);
    for b in key_block {
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha1(&inner);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// Generate an RFC 6238 TOTP code at an explicit Unix timestamp
pub fn generate_totp_at(
    secret: &str,
    unix_time: u64,
    period: u64,
    digits: u32,
) -> Result<TotpCode, TotpError> {
    let normalized = normalize_totp_secret(secret)?;
    let key = base32_decode(&normalized)?;
    let counter = unix_time / period;
    let hash = hmac_sha1(&key, &counter.to_be_bytes());

    let offset = (hash[19] & 0x0f) as usize;
    let binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);

    let modulo = 10u32.pow(digits);
    let otp = binary % modulo;
    let code = format!("{:0width$}", otp, width = digits as usize);
    let remaining_seconds = period - (unix_time % period);

    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

/// Generate the current 6-digit 30-second TOTP code
pub fn generate_totp_now(secret: &str) -> Result<TotpCode, TotpError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TotpError::ClockError)?
        .as_secs();
    generate_totp_at(secret, now, DEFAULT_TOTP_PERIOD, DEFAULT_TOTP_DIGITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6238_sha1_vectors() {
        // RFC 6238 Appendix B test secret: ASCII "12345678901234567890"
        // Base32("12345678901234567890") = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(generate_totp_at(secret, 59, 30, 8).unwrap().code, "94287082");
        assert_eq!(generate_totp_at(secret, 1111111109, 30, 8).unwrap().code, "07081804");
        assert_eq!(generate_totp_at(secret, 1234567890, 30, 8).unwrap().code, "89005924");
        assert_eq!(generate_totp_at(secret, 2000000000, 30, 8).unwrap().code, "69279037");
    }

    #[test]
    fn test_otpauth_uri_parsing() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        assert_eq!(normalize_totp_secret(uri).unwrap(), "JBSWY3DPEHPK3PXP");
        let totp = generate_totp_at(uri, 59, 30, 6).unwrap();
        assert_eq!(totp.code.len(), 6);
        assert_eq!(totp.remaining_seconds, 1);
    }

    #[test]
    fn test_invalid_totp_secret_rejected() {
        assert!(normalize_totp_secret("").is_err());
        assert!(normalize_totp_secret("NOT-VALID-1890!").is_err());
    }
}
