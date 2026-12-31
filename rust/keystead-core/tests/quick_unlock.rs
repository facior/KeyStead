//! Szybkie odblokowanie: zapis z aplikacji 2.x (Python) i w drugą stronę, z deterministycznym dostawcą.
use std::path::PathBuf;

use keystead_core::quick_unlock::{target_id, HelloProvider, QuickUnlockError, QuickUnlockStore};
use sha2::{Digest, Sha512};

struct Fake;
impl HelloProvider for Fake {
    fn is_available(&self) -> bool {
        true
    }
    fn sign(&self, challenge: &[u8], _create: bool) -> Result<Vec<u8>, QuickUnlockError> {
        let mut h = Sha512::new();
        h.update(b"fake-hello");
        h.update(challenge);
        Ok(h.finalize().repeat(4))
    }
}

struct Other;
impl HelloProvider for Other {
    fn is_available(&self) -> bool {
        true
    }
    fn sign(&self, _c: &[u8], _create: bool) -> Result<Vec<u8>, QuickUnlockError> {
        Ok(vec![7; 256])
    }
}

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn temp_copy() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ks-qu-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    for e in std::fs::read_dir(vectors().join("quick_unlock")).unwrap().flatten() {
        std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
    dir
}

#[test]
fn target_ids_match_python() {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(vectors().join("quick_unlock_meta.json")).unwrap()).unwrap();
    assert_eq!(target_id("file", meta["file_path"].as_str().unwrap()), meta["file_target"].as_str().unwrap());
    assert_eq!(
        target_id("server", "https://vault.example.com|0123456789abcdef"),
        meta["server_target"].as_str().unwrap()
    );
    // wielkość liter i ukośniki nie zmieniają identyfikatora pliku (normcase)
    assert_eq!(target_id("file", "C:/SEJFY/mój sejf.vault"), meta["file_target"].as_str().unwrap());
}

#[test]
fn reads_records_written_by_python() {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(vectors().join("quick_unlock_meta.json")).unwrap()).unwrap();
    let store = QuickUnlockStore::new(Box::new(Fake), temp_copy());
    let (pw, kf) = store.unlock(meta["file_target"].as_str().unwrap(), 0).unwrap();
    assert_eq!(pw.as_str(), "hasło-główne-ąę");
    assert!(kf.is_none());
    let (pw, kf) = store.unlock(meta["server_target"].as_str().unwrap(), 0).unwrap();
    assert_eq!(pw.as_str(), "serwer-pw");
    assert_eq!(kf.unwrap().as_slice(), b"\x00\x01keyfile\xff");
}

#[test]
fn roundtrip_and_wrong_key_removes_record() {
    let dir = std::env::temp_dir().join(format!("ks-qu-{}", uuid::Uuid::new_v4()));
    let store = QuickUnlockStore::new(Box::new(Fake), dir.clone());
    store.enroll("abc", "pw", Some(b"kf")).unwrap();
    assert!(store.is_enrolled("abc"));
    let (pw, kf) = store.unlock("abc", 14).unwrap();
    assert_eq!((pw.as_str(), kf.unwrap().as_slice()), ("pw", b"kf".as_slice()));
    assert!(!store.needs_renewal("abc", 14));
    assert!(store.needs_renewal("abc", 2));

    let other = QuickUnlockStore::new(Box::new(Other), dir);
    assert!(matches!(other.unlock("abc", 14), Err(QuickUnlockError::Unavailable(_))));
    assert!(!other.is_enrolled("abc"), "nieaktualny zapis znika");
}

#[test]
fn declined_preference() {
    let store = QuickUnlockStore::new(Box::new(Fake), std::env::temp_dir().join(format!("ks-qu-{}", uuid::Uuid::new_v4())));
    assert!(!store.is_declined("t"));
    store.set_declined("t", true);
    assert!(store.is_declined("t"));
    store.set_declined("t", false);
    assert!(!store.is_declined("t"));
}
