//! Klucz odzyskiwania firmy (X25519, format `ksrec1:`): administrator może otworzyć sejf pracownika.

use crate::b64;
use crate::crypto::{self, KdfParams, KEY_LEN, NONCE_LEN};
use crate::error::{self, Error, Result};
use crate::keyring::{kdf_from_slot, kdf_slot};
use hkdf::Hkdf;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const ORG_PUBLIC_PREFIX: &str = "ksrec1:";
pub(crate) const ORG_SLOT_INFO: &[u8] = b"KeyStead org recovery v1";
const KEY_FILE_TYPE: &str = "keystead-org-recovery-key";
const PRIVATE_AAD: &[u8] = b"keystead-org-private";

pub type OrgPrivateKey = StaticSecret;

/// Odcisk klucza firmy do porównania z panelem administratora, np. `A1B2-C3D4-E5F6-0718`.
pub fn org_key_id(public_raw: &[u8]) -> String {
    let mut data = b"keystead-org-key".to_vec();
    data.extend_from_slice(public_raw);
    let hex = crypto::sha256_hex(&data)[..16].to_uppercase();
    hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-")
}

pub fn parse_org_public_key(text: &str) -> Result<[u8; 32]> {
    let text = text.trim();
    let Some(rest) = text.strip_prefix(ORG_PUBLIC_PREFIX) else {
        return Err(error::crypto(
            "To nie jest klucz publiczny odzyskiwania KeyStead (powinien zaczynać się od 'ksrec1:').",
        ));
    };
    b64::d(rest)
        .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
        .ok_or_else(|| error::crypto("Uszkodzony klucz publiczny odzyskiwania."))
}

pub fn public_text(private: &OrgPrivateKey) -> String {
    format!("{ORG_PUBLIC_PREFIX}{}", b64::e(PublicKey::from(private).as_bytes()))
}

/// Nowa para kluczy: (klucz publiczny `ksrec1:…` do panelu, plik klucza prywatnego chroniony hasłem).
pub fn generate_org_keypair(passphrase: &str, params: KdfParams) -> Result<(String, Value)> {
    if passphrase.chars().count() < 12 {
        return Err(error::crypto("Hasło do klucza odzyskiwania firmy musi mieć co najmniej 12 znaków."));
    }
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let pub_raw = *PublicKey::from(&private).as_bytes();
    let (slot, kek) = kdf_slot(passphrase, None, params)?;
    let nonce: [u8; NONCE_LEN] = crypto::random_bytes();
    let encrypted = crypto::aes_encrypt(kek.as_ref(), &nonce, private.as_bytes(), PRIVATE_AAD)?;
    let public = format!("{ORG_PUBLIC_PREFIX}{}", b64::e(&pub_raw));
    let mut file = Map::new();
    file.insert("type".into(), json!(KEY_FILE_TYPE));
    file.insert("version".into(), json!(1));
    file.insert("key_id".into(), json!(org_key_id(&pub_raw)));
    file.insert("public".into(), json!(public));
    file.extend(slot);
    file.insert("nonce".into(), json!(b64::e(&nonce)));
    file.insert("private".into(), json!(b64::e(&encrypted)));
    Ok((public, Value::Object(file)))
}

pub fn load_org_private_key(key_file: &Value, passphrase: &str) -> Result<OrgPrivateKey> {
    let obj = key_file.as_object().filter(|o| o.get("type").and_then(Value::as_str) == Some(KEY_FILE_TYPE));
    let Some(obj) = obj else {
        return Err(error::crypto("To nie jest plik klucza odzyskiwania firmy KeyStead."));
    };
    let kek = kdf_from_slot(obj, passphrase, None)?;
    let field = |k: &str| obj.get(k).and_then(Value::as_str).and_then(b64::d);
    let wrong = || error::password("Nieprawidłowe hasło do klucza odzyskiwania firmy.");
    let (nonce, private) = (field("nonce").ok_or_else(wrong)?, field("private").ok_or_else(wrong)?);
    let raw = Zeroizing::new(crypto::aes_decrypt(kek.as_ref(), &nonce, &private, PRIVATE_AAD).ok_or_else(wrong)?);
    let raw: [u8; 32] = raw.as_slice().try_into().map_err(|_| wrong())?;
    Ok(StaticSecret::from(raw))
}

pub(crate) fn org_kek(shared: &[u8], eph_pub: &[u8], recipient_pub: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let salt = [eph_pub, recipient_pub].concat();
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(ORG_SLOT_INFO, out.as_mut())
        .map_err(|_| Error::Crypto("HKDF".into()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { t: 2, m: 19456, p: 1 };

    #[test]
    fn generated_key_file_loads_with_its_passphrase_and_matches_public_key() {
        let (public, file) = generate_org_keypair("dlugie-haslo-123", FAST).unwrap();
        let private = load_org_private_key(&file, "dlugie-haslo-123").unwrap();
        assert_eq!(public_text(&private), public);
        assert_eq!(file["key_id"], org_key_id(&parse_org_public_key(&public).unwrap()));
    }

    #[test]
    fn short_passphrase_is_refused() {
        assert!(generate_org_keypair("krotkie", FAST).is_err());
    }
}
