//! Szybkie odblokowanie sejfu przez Windows Hello – magazyn zgodny z `core/quick_unlock.py` (2.x).
//!
//! Windows trzyma w TPM klucz „KeyStead Manager”, którego użycie wymaga Windows Hello. Aplikacja
//! podpisuje nim losowe wyzwanie; podpis RSA PKCS#1 v1.5 jest deterministyczny, więc HKDF z podpisu daje
//! przy każdym potwierdzeniu ten sam klucz AES, którym zaszyfrowane jest hasło główne (+ plik-klucz).
//! Bez TPM tego komputera i potwierdzenia plik w `~/.keystead/quick_unlock` jest bezużyteczny.

use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use hkdf::Hkdf;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::b64;
use crate::crypto::{aes_decrypt, aes_encrypt, random_bytes};

pub const KEY_NAME: &str = "KeyStead Manager";
pub const DEFAULT_VALID_DAYS: i64 = 14;

#[derive(Debug, thiserror::Error)]
pub enum QuickUnlockError {
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Expired(String),
}

type Result<T> = std::result::Result<T, QuickUnlockError>;

fn unavailable(msg: impl Into<String>) -> QuickUnlockError {
    QuickUnlockError::Unavailable(msg.into())
}

/// Podpis wyzwania kluczem Windows Hello (z potwierdzeniem użytkownika). Wywoływać poza wątkiem UI.
pub trait HelloProvider: Send + Sync {
    fn is_available(&self) -> bool;
    fn sign(&self, challenge: &[u8], create: bool) -> Result<Vec<u8>>;
    fn delete_key(&self) {}
}

pub fn store_dir() -> PathBuf {
    crate::paths::app_dir().join("quick_unlock")
}

/// Jak `os.path.normcase(os.path.abspath(p))` w Pythonie na Windows.
fn normcase_abspath(value: &str) -> String {
    let abs = std::path::absolute(value).unwrap_or_else(|_| PathBuf::from(value));
    let s = abs.to_string_lossy().replace('/', "\\");
    if cfg!(windows) { s.to_lowercase() } else { s }
}

/// Identyfikator sejfu: plik lokalny (ścieżka) albo konto na serwerze (adres + urządzenie).
pub fn target_id(kind: &str, value: &str) -> String {
    let value = if kind == "file" { normcase_abspath(value) } else { value.to_string() };
    hex::encode(&Sha256::digest(format!("{kind}:{value}").as_bytes())[..16])
}

pub fn file_target(path: &str) -> String {
    target_id("file", path)
}

/// Token urządzenia zmienia się przy ponownym dołączeniu – stary zapis wtedy nie pasuje.
pub fn server_target(url: &str, token: &str) -> String {
    let token_hash = hex::encode(&Sha256::digest(token.as_bytes()));
    target_id("server", &format!("{}|{}", url.trim_end_matches('/'), &token_hash[..16]))
}

fn kdf(signature: &[u8], challenge: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), signature)
        .expand(b"KeyStead quick unlock v1", key.as_mut())
        .expect("32 bajty to poprawna długość HKDF");
    key
}

mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub struct QuickUnlockStore {
    pub provider: Box<dyn HelloProvider>,
    pub directory: PathBuf,
}

impl QuickUnlockStore {
    pub fn new(provider: Box<dyn HelloProvider>, directory: PathBuf) -> Self {
        Self { provider, directory }
    }

    pub fn path(&self, target: &str) -> PathBuf {
        self.directory.join(format!("{target}.json"))
    }

    pub fn is_enrolled(&self, target: &str) -> bool {
        self.path(target).is_file()
    }

    pub fn available(&self) -> bool {
        self.provider.is_available()
    }

    /// Zapamiętuje hasło (zaszyfrowane kluczem Windows Hello). Wymaga potwierdzenia przez użytkownika.
    pub fn enroll(&self, target: &str, password: &str, keyfile: Option<&[u8]>) -> Result<()> {
        let challenge = random_bytes::<32>();
        let key = kdf(&self.provider.sign(&challenge, true)?, &challenge);
        let secret = Zeroizing::new(
            serde_json::to_vec(&json!({
                "password": password,
                "keyfile": keyfile.map(b64::e),
                "verified_at": Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
            }))
            .expect("JSON"),
        );
        let nonce = random_bytes::<12>();
        let ciphertext = aes_encrypt(key.as_ref(), &nonce, &secret, target.as_bytes())
            .map_err(|e| unavailable(e.to_string()))?;
        let record = json!({"version": 1, "challenge": b64::e(&challenge), "nonce": b64::e(&nonce),
                            "ciphertext": b64::e(&ciphertext)});
        std::fs::create_dir_all(&self.directory).map_err(|e| unavailable(e.to_string()))?;
        let tmp = self.path(target).with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&record).expect("JSON")).map_err(|e| unavailable(e.to_string()))?;
        std::fs::rename(&tmp, self.path(target)).map_err(|e| unavailable(e.to_string()))?;
        Ok(())
    }

    /// Zwraca (hasło, plik-klucz) po potwierdzeniu Windows Hello.
    pub fn unlock(&self, target: &str, valid_days: i64) -> Result<(Zeroizing<String>, Option<Zeroizing<Vec<u8>>>)> {
        let missing = || unavailable("Brak zapisanego szybkiego odblokowania dla tego sejfu.");
        let record: Value = std::fs::read(self.path(target))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(missing)?;
        let field = |k: &str| record.get(k).and_then(Value::as_str).and_then(b64::d).ok_or_else(missing);
        let (challenge, nonce, ciphertext) = (field("challenge")?, field("nonce")?, field("ciphertext")?);
        let key = kdf(&self.provider.sign(&challenge, false)?, &challenge);
        let Some(plain) = aes_decrypt(key.as_ref(), &nonce, &ciphertext, target.as_bytes()) else {
            self.remove(target);
            return Err(unavailable(
                "Zapis szybkiego odblokowania jest nieaktualny (np. klucz Windows Hello został zmieniony). \
                 Odblokuj sejf hasłem – zostanie utworzony na nowo.",
            ));
        };
        let plain = Zeroizing::new(plain);
        let secret: Map<String, Value> = serde_json::from_slice(&plain).map_err(|_| missing())?;
        let verified = secret
            .get("verified_at")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .ok_or_else(missing)?;
        if valid_days > 0 && Utc::now() - verified > Duration::days(valid_days) {
            return Err(QuickUnlockError::Expired(format!(
                "Minęło {valid_days} dni od ostatniego wpisania hasła głównego – wpisz je, żeby go nie zapomnieć. \
                 Potem znów wystarczy Windows Hello."
            )));
        }
        let password = Zeroizing::new(secret.get("password").and_then(Value::as_str).ok_or_else(missing)?.to_string());
        let keyfile = match secret.get("keyfile").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Some(Zeroizing::new(b64::d(s).ok_or_else(missing)?)),
            _ => None,
        };
        Ok((password, keyfile))
    }

    pub fn remove(&self, target: &str) {
        let _ = std::fs::remove_file(self.path(target));
    }

    pub fn remove_all(&self) {
        if let Ok(rd) = std::fs::read_dir(&self.directory) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "json") && e.file_name() != "prefs.json" {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    /// Po wpisaniu hasła: odnowienie okresu ważności, gdy zbliża się jego koniec (data pliku – tylko do UI).
    pub fn needs_renewal(&self, target: &str, valid_days: i64) -> bool {
        let Ok(modified) = std::fs::metadata(self.path(target)).and_then(|m| m.modified()) else { return false };
        let age_days = modified.elapsed().map(|d| d.as_secs_f64() / 86400.0).unwrap_or(0.0);
        age_days > (valid_days - 3).max(0) as f64
    }

    // --- zapamiętana odmowa propozycji włączenia (prefs.json, jak w 2.x)
    fn prefs_path(&self) -> PathBuf {
        self.directory.join("prefs.json")
    }

    fn prefs(&self) -> Map<String, Value> {
        std::fs::read(self.prefs_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    }

    pub fn is_declined(&self, target: &str) -> bool {
        self.prefs().get("declined").and_then(Value::as_array).is_some_and(|a| a.iter().any(|x| x == target))
    }

    pub fn set_declined(&self, target: &str, declined: bool) {
        let mut prefs = self.prefs();
        let mut items: Vec<String> = prefs
            .get("declined")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        items.retain(|x| x != target);
        if declined {
            items.push(target.to_string());
        }
        items.sort();
        prefs.insert("declined".into(), json!(items));
        let _ = std::fs::create_dir_all(&self.directory);
        let _ = std::fs::write(self.prefs_path(), serde_json::to_vec(&Value::Object(prefs)).expect("JSON"));
    }
}
