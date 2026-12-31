//! Załączniki wpisów: każdy plik szyfrowany własnym kluczem AES-256-GCM, zapisanym w metadanych wpisu
//! (czyli wewnątrz zaszyfrowanego sejfu). Układ: `KSATT1` | nonce (12 B) | szyfrogram, AAD = `KSATT1` + id.

use crate::b64;
use crate::crypto::{self, NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::vault::{now_iso, safe_filename};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8] = b"KSATT1";
pub const DEFAULT_MAX_MB: u64 = 10;

fn aad(att_id: &str) -> Vec<u8> {
    [MAGIC, att_id.as_bytes()].concat()
}

pub fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn err(msg: &str) -> Error {
    Error::Crypto(msg.to_string())
}

/// Zwraca (zaszyfrowany plik, klucz base64).
pub fn encrypt_attachment(att_id: &str, data: &[u8]) -> Result<(Vec<u8>, String)> {
    let key: [u8; 32] = crypto::random_bytes();
    let nonce: [u8; NONCE_LEN] = crypto::random_bytes();
    let ct = crypto::aes_encrypt(&key, &nonce, data, &aad(att_id))?;
    Ok(([MAGIC, &nonce, &ct].concat(), b64::e(&key)))
}

pub fn decrypt_attachment(meta: &Map<String, Value>, blob: &[u8]) -> Result<Vec<u8>> {
    let id = meta.get("id").and_then(Value::as_str).unwrap_or_default();
    if !blob.starts_with(MAGIC) || blob.len() < MAGIC.len() + NONCE_LEN + TAG_LEN {
        return Err(err("Plik załącznika jest uszkodzony."));
    }
    let key = meta.get("key").and_then(Value::as_str).and_then(b64::d);
    let nonce = &blob[MAGIC.len()..MAGIC.len() + NONCE_LEN];
    key.and_then(|k| crypto::aes_decrypt(&k, nonce, &blob[MAGIC.len() + NONCE_LEN..], &aad(id)))
        .ok_or_else(|| err("Nie udało się odszyfrować załącznika (plik uszkodzony lub podmieniony)."))
}

/// Czyta plik z dysku: (metadane do wpisu, zaszyfrowane bajty).
pub fn new_attachment(path: &Path, max_bytes: u64) -> Result<(Map<String, Value>, Vec<u8>)> {
    let size = fs::metadata(path)?.len();
    if size > max_bytes {
        return Err(Error::Crypto(format!("Plik jest za duży – limit to {} MB.", max_bytes / (1024 * 1024))));
    }
    let data = fs::read(path)?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let (blob, key) = encrypt_attachment(&id, &data)?;
    let now = now_iso();
    let added_at = now.split('.').next().unwrap_or(&now).to_string() + "+00:00";
    let meta = json!({"id": id, "name": safe_filename(&path.to_string_lossy()), "size": data.len(), "key": key,
                      "added_at": added_at});
    Ok((meta.as_object().cloned().unwrap(), blob))
}

/// Magazyn lokalny: zaszyfrowane pliki `<id>.bin` w folderze obok sejfu (`<sejf>.files/`).
pub struct LocalStore {
    pub directory: PathBuf,
}

impl LocalStore {
    pub fn for_vault(vault_path: &Path) -> Self {
        LocalStore { directory: PathBuf::from(format!("{}.files", vault_path.display())) }
    }

    fn path(&self, id: &str) -> Result<PathBuf> {
        if !is_valid_id(id) {
            return Err(err("Nieprawidłowy identyfikator załącznika."));
        }
        Ok(self.directory.join(format!("{id}.bin")))
    }

    pub fn put(&self, id: &str, blob: &[u8]) -> Result<()> {
        fs::create_dir_all(&self.directory)?;
        let target = self.path(id)?;
        let tmp = target.with_extension("bin.tmp");
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp)?;
            f.write_all(blob)?;
            f.sync_all()?;
        }
        fs::rename(tmp, target)?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Vec<u8>> {
        fs::read(self.path(id)?).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => err("Brak pliku załącznika na tym komputerze."),
            _ => Error::Io(e),
        })
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        match fs::remove_file(self.path(id)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::Io(e)),
            _ => Ok(()),
        }
    }
}

/// Folder na odszyfrowane kopie do otwarcia w innym programie – czyszczony przy blokadzie i starcie.
pub fn open_dir() -> PathBuf {
    std::env::temp_dir().join("KeyStead-open")
}

pub fn write_temp_copy(meta: &Map<String, Value>, data: &[u8]) -> Result<PathBuf> {
    let rnd: [u8; 6] = crypto::random_bytes();
    let folder = open_dir().join(format!("ks-{}", rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    fs::create_dir_all(&folder)?;
    let path = folder.join(safe_filename(meta.get("name").and_then(Value::as_str).unwrap_or_default()));
    fs::write(&path, data)?;
    Ok(path)
}

pub fn cleanup_temp_copies() {
    let _ = fs::remove_dir_all(open_dir());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_id_is_bound() {
        let id = "0123456789abcdef0123456789abcdef";
        let (blob, key) = encrypt_attachment(id, b"tresc").unwrap();
        let meta = json!({"id": id, "key": key}).as_object().cloned().unwrap();
        assert_eq!(decrypt_attachment(&meta, &blob).unwrap(), b"tresc");
        let other = json!({"id": "f".repeat(32), "key": key}).as_object().cloned().unwrap();
        assert!(decrypt_attachment(&other, &blob).is_err());
    }

    #[test]
    fn store_rejects_path_traversal_ids() {
        let store = LocalStore { directory: std::env::temp_dir() };
        assert!(store.get("../../etc/passwd").is_err());
    }
}
