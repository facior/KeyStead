//! Kody TOTP (RFC 6238: SHA-1, 6 cyfr, 30 s) i linki `otpauth://totp/...`.

use hmac::{Hmac, Mac};
use sha1::Sha1;

/// Usuwa spacje, myślniki i podkreślenia, zamienia na wielkie litery.
pub fn sanitize_secret(secret: &str) -> String {
    secret.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '_').collect::<String>().to_uppercase()
}

/// Base32 (RFC 4648) z opcjonalnym dopełnieniem `=`.
pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    // reszta bitów musi pasować do poprawnej długości base32
    if matches!(text.len() % 8, 1 | 3 | 6) {
        return None;
    }
    Some(out)
}

pub fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[19] & 0x0f) as usize;
    let code = u32::from_be_bytes([h[offset] & 0x7f, h[offset + 1], h[offset + 2], h[offset + 3]]);
    format!("{:0width$}", code % 10u32.pow(digits), width = digits as usize)
}

pub fn totp_at(secret: &str, unix_time: u64) -> Option<String> {
    let key = base32_decode(&sanitize_secret(secret)).filter(|k| !k.is_empty())?;
    Some(hotp(&key, unix_time / 30, 6))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Aktualny 6-cyfrowy kod albo `None`, gdy klucz jest pusty lub niepoprawny.
pub fn current_totp(secret: &str) -> Option<String> {
    totp_at(secret, now())
}

pub fn is_valid_totp_secret(secret: &str) -> bool {
    current_totp(secret).is_some()
}

/// Sekundy do wygaśnięcia bieżącego kodu (1–30).
pub fn remaining_seconds() -> u64 {
    30 - now() % 30
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `otpauth://totp/Wydawca:konto?secret=...&issuer=...` → (klucz, konto, wydawca).
pub fn parse_otpauth_uri(uri: &str) -> Option<(String, String, String)> {
    let rest = uri.strip_prefix("otpauth://")?;
    let (host, rest) = rest.split_once('/').unwrap_or((rest, ""));
    if !host.eq_ignore_ascii_case("totp") {
        return None;
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let query = query.split('#').next().unwrap_or_default();
    // ścieżka: bez dekodowania '+' na spację (jak urllib.parse.unquote)
    let path = percent_decode(&path.replace('+', "%2B"));
    let (issuer_label, account) = match path.split_once(':') {
        Some((i, a)) => (i.trim().to_string(), a.trim().to_string()),
        None => (String::new(), path.clone()),
    };
    let mut secret = String::new();
    let mut issuer = String::new();
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v);
        if v.is_empty() {
            continue;
        }
        match percent_decode(k).as_str() {
            "secret" if secret.is_empty() => secret = v,
            "issuer" if issuer.is_empty() => issuer = v,
            _ => {}
        }
    }
    let issuer = if issuer.is_empty() { issuer_label } else { issuer };
    Some((sanitize_secret(&secret), account, issuer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vector() {
        // klucz "12345678901234567890"; dla T=59 s kod 8-cyfrowy to 94287082
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_at(secret, 59).unwrap(), "287082");
        assert_eq!(totp_at(secret, 1111111109).unwrap(), "081804");
    }

    #[test]
    fn secret_is_sanitized_and_invalid_rejected() {
        assert_eq!(totp_at("gezd gnbv-gy3t qojq_gezdgnbvgy3tqojq", 59).unwrap(), "287082");
        assert!(totp_at("not base32!!", 59).is_none());
        assert!(totp_at("", 59).is_none());
    }

    #[test]
    fn parses_otpauth_uri() {
        let (s, a, i) =
            parse_otpauth_uri("otpauth://totp/ACME%20Co:jan@example.com?secret=jbsw y3dp&issuer=ACME").unwrap();
        assert_eq!((s.as_str(), a.as_str(), i.as_str()), ("JBSWY3DP", "jan@example.com", "ACME"));
        let (_, a, i) = parse_otpauth_uri("otpauth://totp/Bank:ola?secret=AAAA").unwrap();
        assert_eq!((a.as_str(), i.as_str()), ("ola", "Bank"));
        assert!(parse_otpauth_uri("otpauth://hotp/x?secret=A").is_none());
        assert!(parse_otpauth_uri("https://x").is_none());
    }
}
