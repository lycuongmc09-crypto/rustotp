//! TOTP / HOTP in pure Rust (RFC 4226 + RFC 6238, HMAC-SHA1).
//!
//! Kept free of platform dependencies so it can be unit-tested on the host.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// Strips spaces/dashes/padding and upper-cases, keeping only ASCII alphanumerics.
pub fn normalize_secret(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Decodes a Base32 secret as used by every authenticator app.
pub fn decode_secret(raw: &str) -> Option<Vec<u8>> {
    let normalized = normalize_secret(raw);
    if normalized.is_empty() {
        return None;
    }
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// RFC 4226 HOTP value, zero padded to `digits`.
pub fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    // Dynamic truncation (RFC 4226 section 5.3).
    let offset = (digest[19] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff;

    let digits = digits.clamp(1, 9);
    let code = binary % 10u32.pow(digits);
    format!("{:0width$}", code, width = digits as usize)
}

/// RFC 6238 TOTP value for a unix timestamp.
pub fn totp_code(key: &[u8], unix_seconds: u64, digits: u32, period: u32) -> String {
    let period = period.max(1) as u64;
    hotp(key, unix_seconds / period, digits)
}

/// Groups digits in threes so they are easy to read: "123456" -> "123 456".
pub fn group_code(code: &str) -> String {
    let mut out = String::with_capacity(code.len() + code.len() / 3);
    for (i, ch) in code.chars().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"

    #[test]
    fn decodes_rfc_secret() {
        let key = decode_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(key, b"12345678901234567890");
        assert!(decode_secret("not base32!").is_none());
    }

    #[test]
    fn hotp_rfc4226_vectors() {
        let key = decode_secret(RFC_SECRET).unwrap();
        assert_eq!(hotp(&key, 0, 6), "755224");
        assert_eq!(hotp(&key, 1, 6), "287082");
        assert_eq!(hotp(&key, 9, 6), "520489");
    }

    #[test]
    fn totp_rfc6238_vectors() {
        let key = decode_secret(RFC_SECRET).unwrap();
        assert_eq!(totp_code(&key, 59, 8, 30), "94287082");
        assert_eq!(totp_code(&key, 1_111_111_109, 8, 30), "07081804");
        assert_eq!(totp_code(&key, 1_111_111_111, 8, 30), "14050471");
        assert_eq!(totp_code(&key, 1_234_567_890, 8, 30), "89005924");
    }

    #[test]
    fn groups_digits() {
        assert_eq!(group_code("123456"), "123 456");
        assert_eq!(group_code("12345678"), "123 456 78");
    }
}
