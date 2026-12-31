//! Bezpieczny link do hasła (wtyczka „Bezpieczny link do hasła”) – port `core/secure_send.py`.
//!
//! Schemat (ten sam liczy strona odbiorcy w przeglądarce – server/templates/share.html, WebCrypto):
//! ```text
//! k      = 32 losowe bajty – tylko w linku, po „#” (przeglądarka nie wysyła tej części do serwera)
//! pw     = PBKDF2-SHA256(hasło do linku, sól = k, 310 000 powtórzeń, 32 bajty) – pusty, gdy bez hasła
//! master = SHA-256("keystead-share-v1" || k || pw)
//! klucz  = SHA-256("enc" || master)   → AES-256-GCM (losowy 12-bajtowy IV)
//! dowód  = hex(SHA-256("proof" || master)) → serwer wydaje szyfrogram tylko za poprawny dowód
//! ```

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault::{as_text, VaultEntry};

pub const PBKDF2_ITERATIONS: u32 = 310_000;
pub const EXPIRY_CHOICES: [(u32, &str); 4] = [(1, "1 godzina"), (24, "1 dzień"), (72, "3 dni"), (168, "7 dni")];
pub const SENT_KEY: &str = "secure_send_sent";
pub const MAX_SENT: usize = 100;
pub const FIELDS: [&str; 5] = ["title", "username", "password", "url", "notes"];

pub struct SealedShare {
    /// Część linku po „#” (base64url bez „=”).
    pub link_key: String,
    pub ciphertext: String,
    pub iv: String,
    pub proof: String,
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// (klucz AES, dowód) z klucza linku i opcjonalnego hasła do linku.
pub fn derive(link_key: &[u8], password: &str) -> (Zeroizing<[u8; 32]>, String) {
    let mut pw = Zeroizing::new([0u8; 32]);
    let pw: &[u8] = if password.is_empty() {
        &[]
    } else {
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), link_key, PBKDF2_ITERATIONS, &mut *pw);
        &*pw
    };
    let master = Zeroizing::new(sha(&[b"keystead-share-v1", link_key, pw]));
    (Zeroizing::new(sha(&[b"enc", &*master])), hex(&sha(&[b"proof", &*master])))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn payload_from_entry(e: &VaultEntry, include: &Map<String, Value>) -> Map<String, Value> {
    let values = [("title", &e.title), ("username", &e.username), ("password", &e.password), ("url", &e.url), ("notes", &e.notes)];
    values
        .iter()
        .filter(|(k, v)| include.get(*k).and_then(Value::as_bool) == Some(true) && !v.is_empty())
        .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
        .collect()
}

pub fn seal(payload: &Map<String, Value>, password: &str) -> SealedShare {
    let mut link_key = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *link_key);
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    seal_with(payload, password, &link_key, &iv)
}

fn seal_with(payload: &Map<String, Value>, password: &str, link_key: &[u8; 32], iv: &[u8; 12]) -> SealedShare {
    let (key, proof) = derive(link_key, password);
    let data = Zeroizing::new(serde_json::to_vec(payload).unwrap_or_default());
    let ct = Aes256Gcm::new_from_slice(&*key).expect("klucz 32 B").encrypt(Nonce::from_slice(iv), data.as_slice()).expect("AES-GCM");
    SealedShare { link_key: URL_SAFE_NO_PAD.encode(link_key), ciphertext: STANDARD.encode(ct), iv: STANDARD.encode(iv), proof }
}

/// Odszyfrowanie (jak w przeglądarce odbiorcy) – do testów i diagnostyki.
pub fn open_sealed(link_key: &str, ciphertext: &str, iv: &str, password: &str) -> Option<Value> {
    let k = URL_SAFE_NO_PAD.decode(link_key.trim_end_matches('=')).ok()?;
    let (key, _) = derive(&k, password);
    let iv = STANDARD.decode(iv).ok()?;
    if iv.len() != 12 {
        return None;
    }
    let plain = Aes256Gcm::new_from_slice(&*key).ok()?.decrypt(Nonce::from_slice(&iv), STANDARD.decode(ciphertext).ok()?.as_slice()).ok()?;
    serde_json::from_slice(&plain).ok()
}

pub fn link(base_url: &str, share_id: &str, link_key: &str) -> String {
    format!("{}/s/{share_id}#{link_key}", base_url.trim_end_matches('/'))
}

pub fn remember_sent(settings: &mut Map<String, Value>, share: &Value, title: &str) {
    let id = share.get("id").cloned().unwrap_or(Value::Null);
    let mut sent: Vec<Value> = sent_list(settings).into_iter().filter(|s| s.get("id") != Some(&id)).collect();
    sent.insert(0, json!({
        "id": id, "title": title.chars().take(200).collect::<String>(), "created": share.get("created"),
        "expires": share.get("expires"), "has_password": share.get("has_password").and_then(Value::as_bool).unwrap_or(false),
    }));
    sent.truncate(MAX_SENT);
    settings.insert(SENT_KEY.into(), Value::Array(sent));
}

pub fn sent_list(settings: &Map<String, Value>) -> Vec<Value> {
    settings
        .get(SENT_KEY)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|s| s.is_object() && !as_text(s.get("id"), 200).is_empty()).cloned().collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_matches_python() {
        let k: Vec<u8> = (0u8..32).collect();
        let (key, proof) = derive(&k, "abc");
        assert_eq!(hex(&*key), "4c406f36acbdc228814e36218bb20cbca274f90bd4808b1c99051773a3b3d302");
        assert_eq!(proof, "970d9cfc91f7c9bd2a0b798dc83600022d373e3301b8460daefd273121d39746");
        let (key, proof) = derive(&k, "");
        assert_eq!(hex(&*key), "6534b6be20e8881138e5af68094a64de6da5ce952d9627fef3f39bddfc14ab1e");
        assert_eq!(proof, "ea0100b31cc5b1d3d62086048e28af9ead68a0ca5621d69a230db1983f85f1de");
    }

    #[test]
    fn opens_python_sealed_share() {
        let v = open_sealed(
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "0ny87Bo6MPNgItPla1NIxel11gfYtS158Kl6hPyMOmG+aWBwcU4xvZipvXJEsaPYTRJpUXeK",
            "AAAAAAAAAAAAAAAA",
            "abc",
        )
        .unwrap();
        assert_eq!(v, json!({"title": "Żółw", "password": "x1"}));
        assert!(open_sealed("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "0ny87Bo6MPNgItPla1NIxel11gfYtS158Kl6hPyMOmG+aWBwcU4xvZipvXJEsaPYTRJpUXeK", "AAAAAAAAAAAAAAAA", "zle").is_none());
    }

    #[test]
    fn seal_roundtrip_and_sent_list() {
        let mut e = VaultEntry::new("Bank");
        e.password = "p".into();
        e.notes = "n".into();
        let p = payload_from_entry(&e, json!({"title": true, "password": true, "username": true, "notes": false}).as_object().unwrap());
        assert_eq!(Value::Object(p.clone()), json!({"title": "Bank", "password": "p"}));
        let s = seal(&p, "");
        assert_eq!(open_sealed(&s.link_key, &s.ciphertext, &s.iv, "").unwrap(), Value::Object(p));
        assert_eq!(link("https://x/", "abc", &s.link_key), format!("https://x/s/abc#{}", s.link_key));
        let mut settings = Map::new();
        remember_sent(&mut settings, &json!({"id": "a", "created": 1}), "A");
        remember_sent(&mut settings, &json!({"id": "b"}), "B");
        remember_sent(&mut settings, &json!({"id": "a"}), "A2");
        let ids: Vec<_> = sent_list(&settings).iter().map(|s| s["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids, ["a", "b"]);
    }
}
