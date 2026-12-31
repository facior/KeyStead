//! Sesja synchronizacji sejfu z serwerem (model jak w wersji 2.x).
//!
//! - Lokalnie leży zaszyfrowana kopia sejfu (praca offline).
//! - Każdy zapis trafia do kopii, potem na serwer z numerem wersji bazowej. Gdy sejf zmieniono w międzyczasie
//!   na innym urządzeniu, serwer odrzuca zapis (konflikt) i decyduje użytkownik. Nic nie ginie po cichu.
//! - Nowsze wersje z serwera są pobierane, gdy lokalnie nie ma niewysłanych zmian.
//! - Licznik zapisów w zaszyfrowanej treści wykrywa podsuniętą przez serwer starszą wersję.
//!
//! Metody są synchroniczne; aplikacja wywołuje je z JEDNEGO wątku roboczego (lub pod jednym muteksem),
//! więc zapisy, wysyłki i pobrania nigdy się nie przeplatają.

use crate::client::{Remote, Result, SyncError};
use crate::profile::ServerProfile;
use keystead_core::crypto::KdfParams;
use keystead_core::keyring::{self, NoYubiKey, YubiKey};
use keystead_core::storage::{vault_from_blob, write_encrypted_file};
use keystead_core::vault::Vault;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Synced,
    Syncing,
    Pending,
    Offline,
    Conflict,
    Error,
    /// Administrator odebrał dostęp (urządzenie odcięte / konto zablokowane).
    Revoked,
}

impl State {
    pub fn as_str(&self) -> &'static str {
        match self {
            State::Synced => "synced",
            State::Syncing => "syncing",
            State::Pending => "pending",
            State::Offline => "offline",
            State::Conflict => "conflict",
            State::Error => "error",
            State::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SyncStatus {
    pub state: State,
    pub message: String,
    pub local_version: i64,
    pub pending: bool,
    pub last_sync: Option<f64>,
    pub remote_meta: Option<Value>,
    /// Polityki bezpieczeństwa firmy.
    pub policy: Map<String, Value>,
    /// Nazwa / kolor / logo firmy.
    pub branding: Map<String, Value>,
}

/// Nowsza wersja z serwera – zatwierdzana przez `adopt()`, gdy interfejs ją wczyta.
pub struct RemoteUpdate {
    pub vault: Vault,
    pub blob: Vec<u8>,
    pub version: i64,
    pub updated_by: String,
}

pub const ROLLBACK_MESSAGE: &str = "Serwer przesłał STARSZĄ zawartość sejfu niż ta, którą to urządzenie już widziało – nie została \
wczytana. Jeśli administrator na Twoją prośbę przywrócił poprzednią wersję, wybierz w panelu synchronizacji „Pobierz wersję \
z serwera”. W przeciwnym razie zgłoś to administratorowi.";

type Listener = Box<dyn Fn(&SyncStatus) + Send>;

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn version_of(meta: &Value) -> i64 {
    meta.get("version").and_then(Value::as_i64).unwrap_or(0)
}

fn updated_by(meta: &Value) -> String {
    meta.get("updated_by").and_then(Value::as_str).unwrap_or("?").to_string()
}

/// Wygląd i polityki firmy zapamiętane przy ostatniej synchronizacji (ekran logowania, przed połączeniem).
pub fn read_cached_state(profile: &ServerProfile) -> Map<String, Value> {
    let path = PathBuf::from(format!("{}.sync.json", profile.cache_path().display()));
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

pub struct SyncSession {
    pub profile: ServerProfile,
    pub client: Box<dyn Remote>,
    pub yubikey: Box<dyn YubiKey + Send>,
    /// Parametry Argon2id dla zapisów wykonywanych przez sesję (przywrócenie wersji).
    pub kdf: KdfParams,
    password: Option<Zeroizing<String>>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
    listeners: Vec<Listener>,
    /// Wersja serwera, z której wywodzi się zawartość lokalnej kopii.
    pub base_version: i64,
    pub pending: bool,
    pub revoked: bool,
    pub remote_meta: Option<Value>,
    pub last_sync: Option<f64>,
    pub last_contact: Option<f64>,
    pub last_report_at: Option<f64>,
    pub policy: Map<String, Value>,
    pub branding: Map<String, Value>,
    pub server_version: String,
    /// Najwyższy licznik zapisów sejfu widziany na tym urządzeniu (ochrona przed cofnięciem).
    pub max_revision: i64,
    rejected_version: Option<i64>,
    state: State,
    message: String,
}

impl SyncSession {
    pub fn new(profile: ServerProfile, client: Box<dyn Remote>) -> Self {
        SyncSession {
            profile,
            client,
            yubikey: Box::new(NoYubiKey),
            kdf: KdfParams::DEFAULT,
            password: None,
            keyfile: None,
            listeners: Vec::new(),
            base_version: 0,
            pending: false,
            revoked: false,
            remote_meta: None,
            last_sync: None,
            last_contact: None,
            last_report_at: None,
            policy: Map::new(),
            branding: Map::new(),
            server_version: String::new(),
            max_revision: 0,
            rejected_version: None,
            state: State::Syncing,
            message: "Łączenie z serwerem...".into(),
        }
    }

    pub fn cache_path(&self) -> PathBuf {
        self.profile.cache_path()
    }

    fn state_path(&self) -> PathBuf {
        PathBuf::from(format!("{}.sync.json", self.cache_path().display()))
    }

    pub fn unsent_copy_path(&self) -> PathBuf {
        let cache = self.cache_path().display().to_string();
        PathBuf::from(format!("{} - niewysłane zmiany.vault", cache.strip_suffix(".vault").unwrap_or(&cache)))
    }

    // ------------------------------------------------------------ stan
    fn load_state(&mut self) {
        let mut data = std::fs::read(self.state_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        if !self.cache_path().exists() {
            data.clear();
        }
        let num = |k: &str| data.get(k).and_then(Value::as_f64);
        self.base_version = data.get("base_version").or_else(|| data.get("known_version")).and_then(Value::as_i64).unwrap_or(0);
        self.pending = data.get("pending").and_then(Value::as_bool).unwrap_or(false);
        self.last_sync = num("last_sync");
        self.last_contact = num("last_contact");
        self.last_report_at = num("last_report_at");
        self.policy = data.get("policy").and_then(Value::as_object).cloned().unwrap_or_default();
        self.branding = data.get("branding").and_then(Value::as_object).cloned().unwrap_or_default();
        if let Some(r) = data.get("max_revision").and_then(Value::as_i64) {
            self.max_revision = self.max_revision.max(r);
        }
    }

    fn save_state(&self) -> Result<()> {
        if let Some(dir) = self.state_path().parent() {
            std::fs::create_dir_all(dir)?;
        }
        let data = json!({"base_version": self.base_version, "pending": self.pending, "last_sync": self.last_sync,
            "last_contact": self.last_contact, "policy": self.policy, "branding": self.branding,
            "last_report_at": self.last_report_at, "max_revision": self.max_revision});
        std::fs::write(self.state_path(), serde_json::to_vec(&data).expect("JSON"))?;
        Ok(())
    }

    fn seen_revision(&mut self, revision: i64) {
        self.max_revision = self.max_revision.max(revision);
    }

    /// Licznik dla nowego zapisu – zawsze wyższy od wszystkiego, co to urządzenie widziało.
    pub fn next_revision(&self, current: i64) -> i64 {
        current.max(self.max_revision) + 1
    }

    fn is_rollback(&self, vault: &Vault) -> bool {
        self.max_revision > 0 && vault.revision < self.max_revision
    }

    pub fn report_due(&self, interval_hours: f64) -> bool {
        if self.policy.get("security_report").and_then(Value::as_bool) != Some(true) {
            return false;
        }
        self.last_report_at.is_none_or(|t| now() - t > interval_hours * 3600.0)
    }

    pub fn mark_report_sent(&mut self) {
        self.last_report_at = Some(now());
        if self.cache_path().exists() {
            let _ = self.save_state();
        }
    }

    fn apply_server_info(&mut self, info: &Value) {
        if let Some(p) = info.get("policy").and_then(Value::as_object) {
            self.policy = p.clone();
        }
        if let Some(b) = info.get("branding").and_then(Value::as_object) {
            self.branding = b.clone();
        }
        if let Some(v) = info.get("server_version").and_then(Value::as_str) {
            self.server_version = v.chars().take(20).collect();
        }
        self.last_contact = Some(now());
        if self.cache_path().exists() {
            let _ = self.save_state();
        }
    }

    fn check_offline_allowed(&self) -> Result<()> {
        let max_hours = self.policy.get("max_offline_hours").and_then(Value::as_f64).unwrap_or(0.0);
        if max_hours > 0.0 && self.last_contact.is_some_and(|c| now() - c > max_hours * 3600.0) {
            return Err(SyncError::OfflineExpired(format!(
                "Polityka firmy pozwala pracować bez połączenia z serwerem najwyżej {max_hours} h. \
                 Połącz się z siecią firmy / VPN, aby odblokować sejf."
            )));
        }
        Ok(())
    }

    pub fn add_listener(&mut self, cb: Listener) {
        self.listeners.push(cb);
    }

    pub fn status(&self) -> SyncStatus {
        SyncStatus {
            state: self.state,
            message: self.message.clone(),
            local_version: self.base_version,
            pending: self.pending,
            last_sync: self.last_sync,
            remote_meta: self.remote_meta.clone(),
            policy: self.policy.clone(),
            branding: self.branding.clone(),
        }
    }

    fn set(&mut self, state: State, message: impl Into<String>) {
        self.state = state;
        self.message = message.into();
        let st = self.status();
        for cb in &self.listeners {
            cb(&st);
        }
    }

    fn mark_synced(&mut self, version: i64, message: &str) -> Result<()> {
        self.base_version = version;
        self.pending = false;
        self.last_sync = Some(now());
        self.save_state()?;
        self.set(State::Synced, message);
        Ok(())
    }

    fn decrypt(&mut self, blob: &[u8]) -> Result<Vault> {
        let pw = self.password.as_ref().map(|p| p.as_str()).unwrap_or_default().to_string();
        let kf = self.keyfile.as_ref().map(|k| k.to_vec());
        Ok(vault_from_blob(blob, &pw, kf.as_deref(), self.yubikey.as_mut())?)
    }

    fn read_cache(&self) -> Result<Vec<u8>> {
        Ok(std::fs::read(self.cache_path())?)
    }

    fn keep_unsent_copy(&self) {
        if let Ok(blob) = self.read_cache() {
            let _ = write_encrypted_file(&self.unsent_copy_path(), &blob);
        }
    }

    // ------------------------------------------------------------ odebranie dostępu
    /// Usuwa lokalną (zaszyfrowaną) kopię sejfu i stan synchronizacji tego serwera.
    pub fn wipe_local_data(&self) {
        let _ = std::fs::remove_file(self.cache_path());
        let _ = std::fs::remove_file(self.state_path());
    }

    fn revoke(&mut self, reason: &str) {
        if self.revoked {
            return;
        }
        self.revoked = true;
        self.pending = false;
        self.wipe_local_data();
        let msg = if reason.is_empty() { "Administrator odebrał temu urządzeniu dostęp do sejfu." } else { reason };
        self.set(State::Revoked, msg);
    }

    // ------------------------------------------------------------ otwieranie
    /// Łączy się z serwerem i zwraca odszyfrowany sejf (pobierając nowszą wersję, jeśli jest).
    /// Gdy serwer jest nieosiągalny – otwiera lokalną kopię (offline).
    pub fn open(&mut self, password: &str, keyfile: Option<&[u8]>) -> Result<Vault> {
        self.password = Some(Zeroizing::new(password.to_string()));
        self.keyfile = keyfile.map(|k| Zeroizing::new(k.to_vec()));
        let info = match self.client.meta() {
            Ok(info) => info,
            Err(SyncError::Auth(m)) => {
                self.revoked = true;
                self.wipe_local_data();
                return Err(SyncError::Auth(m));
            }
            Err(e) if e.is_network() => {
                self.load_state();
                if !self.cache_path().exists() {
                    return Err(SyncError::Network(format!(
                        "{e}\nBrak lokalnej kopii – pierwsze połączenie wymaga dostępu do serwera."
                    )));
                }
                self.check_offline_allowed()?;
                let blob = self.read_cache()?;
                let vault = self.decrypt(&blob)?;
                self.set(State::Offline, "Serwer niedostępny – pracujesz na lokalnej kopii");
                return Ok(vault);
            }
            Err(e) => return Err(e),
        };

        self.profile.server_id = info.get("server_id").and_then(Value::as_str).unwrap_or_default().to_string();
        self.profile.device_name = info.get("device").and_then(Value::as_str).unwrap_or_default().to_string();
        self.load_state();
        self.apply_server_info(&info);
        if info.get("exists").and_then(Value::as_bool) != Some(true) {
            return Err(SyncError::EmptyServer("Na serwerze nie ma jeszcze sejfu.".into()));
        }
        let remote = info.get("meta").cloned().unwrap_or(Value::Null);
        let rv = version_of(&remote);
        self.remote_meta = Some(remote.clone());
        let has_cache = self.cache_path().exists();

        if has_cache && rv == self.base_version {
            let blob = self.read_cache()?;
            let vault = self.decrypt(&blob)?;
            self.seen_revision(vault.revision);
            if self.pending {
                self.push_now(); // niewysłane zmiany z poprzedniej sesji
            } else {
                self.last_sync = Some(now());
                self.save_state()?;
                self.set(State::Synced, "Zsynchronizowano");
            }
            return Ok(vault);
        }

        if has_cache && self.pending && rv > self.base_version {
            let blob = self.read_cache()?;
            match self.decrypt(&blob) {
                Ok(vault) => {
                    self.set(State::Conflict, format!(
                        "Sejf zmieniono na urządzeniu „{}”, a tu są niewysłane zmiany", updated_by(&remote)));
                    return Ok(vault);
                }
                // Hasło pasuje do nowej wersji z serwera (np. reset hasła przez administratora):
                // niewysłane zmiany zostają w osobnym pliku.
                Err(SyncError::Vault(keystead_core::error::Error::InvalidPassword(_))) => self.keep_unsent_copy(),
                Err(e) => return Err(e),
            }
        }

        if has_cache && rv < self.base_version {
            let blob = self.read_cache()?;
            let vault = self.decrypt(&blob)?;
            self.set(State::Error, format!(
                "Serwer ma starszą wersję (v{rv}) niż ostatnio widziana (v{}). Możliwe przywrócenie serwera z kopii – \
                 zdecyduj w panelu synchronizacji.", self.base_version));
            return Ok(vault);
        }

        let (blob, version) = self.client.download(None)?;
        let vault = self.decrypt(&blob)?; // najpierw weryfikacja hasła, potem nadpisanie lokalnej kopii
        if has_cache && self.is_rollback(&vault) {
            if let Ok(cached_blob) = self.read_cache() {
                if let Ok(cached) = self.decrypt(&cached_blob) {
                    self.set(State::Error, ROLLBACK_MESSAGE);
                    return Ok(cached);
                }
            }
        }
        write_encrypted_file(&self.cache_path(), &blob)?;
        self.seen_revision(vault.revision);
        self.mark_synced(version, "Zsynchronizowano")?;
        Ok(vault)
    }

    /// Wysyła pierwszy sejf na pusty serwer.
    pub fn create_on_server(&mut self, blob: &[u8]) -> Result<Value> {
        let meta = self.client.upload(blob, 0)?;
        write_encrypted_file(&self.cache_path(), blob)?;
        self.remote_meta = Some(meta.clone());
        self.mark_synced(version_of(&meta), "Sejf wysłany na serwer")?;
        Ok(meta)
    }

    // ------------------------------------------------------------ zapis i wysyłanie
    /// Stan „zapisywanie” do pokazania od razu po zleceniu zapisu (wywoływane przed `save_and_push`).
    pub fn mark_queued(&mut self, revision: Option<i64>) {
        if let Some(r) = revision {
            self.seen_revision(r);
        }
        if !matches!(self.state, State::Conflict | State::Offline | State::Revoked) {
            self.set(State::Pending, "Zapisywanie zmian...");
        }
    }

    /// Zapisuje zaszyfrowany sejf do lokalnej kopii i wysyła go na serwer.
    pub fn save_and_push(&mut self, blob: &[u8], revision: Option<i64>) -> Result<()> {
        self.mark_queued(revision);
        if self.revoked {
            return Ok(()); // dostęp odebrany – nie odtwarzamy usuniętej kopii
        }
        write_encrypted_file(&self.cache_path(), blob)?;
        self.pending = true;
        self.save_state()?;
        self.push_now();
        Ok(())
    }

    /// Wysyła niewysłane zmiany (wynik w stanie sesji).
    pub fn push_now(&mut self) {
        if !self.pending || matches!(self.state, State::Conflict | State::Revoked) {
            return;
        }
        let Ok(blob) = self.read_cache() else { return };
        self.set(State::Syncing, "Wysyłanie zmian na serwer...");
        match self.client.upload(&blob, self.base_version) {
            Ok(meta) => {
                self.remote_meta = Some(meta.clone());
                let _ = self.mark_synced(version_of(&meta), "Zmiany wysłane na serwer");
            }
            Err(SyncError::Auth(m)) => self.revoke(&m),
            Err(SyncError::Conflict(meta)) => {
                let by = updated_by(&meta);
                self.remote_meta = Some(meta);
                self.set(State::Conflict, format!("Sejf zmieniono na urządzeniu „{by}” – wybierz, którą wersję zachować"));
            }
            Err(e) if e.is_network() => {
                self.set(State::Offline, "Serwer niedostępny – zmiany zapisane lokalnie, zostaną wysłane później")
            }
            Err(e) => self.set(State::Error, e.to_string()),
        }
    }

    // ------------------------------------------------------------ sprawdzanie aktualizacji
    /// Sprawdza serwer. Zwraca nowszą wersję z innego urządzenia – interfejs wczytuje ją i potwierdza `adopt()`.
    pub fn poll(&mut self) -> Option<RemoteUpdate> {
        if self.revoked {
            return None;
        }
        let info = match self.client.meta() {
            Ok(i) => i,
            Err(SyncError::Auth(m)) => {
                self.revoke(&m);
                return None;
            }
            Err(e) if e.is_network() => {
                if self.state != State::Conflict {
                    let msg = if self.pending { "Serwer niedostępny – zmiany są zapisywane lokalnie" } else { "Serwer niedostępny – pracujesz na lokalnej kopii" };
                    self.set(State::Offline, msg);
                }
                return None;
            }
            Err(e) => {
                self.set(State::Error, e.to_string());
                return None;
            }
        };
        self.apply_server_info(&info);
        let remote = info.get("meta").cloned().filter(|m| !m.is_null());
        self.remote_meta = remote.clone();
        if self.state == State::Conflict {
            let msg = self.message.clone();
            self.set(State::Conflict, msg);
            return None;
        }
        if self.pending {
            self.push_now();
            return None;
        }
        let Some(remote) = remote else {
            self.set(State::Error, "Sejf zniknął z serwera – wyślij go ponownie z panelu synchronizacji.");
            return None;
        };
        let rv = version_of(&remote);
        if rv < self.base_version {
            self.set(State::Error, format!("Serwer ma starszą wersję (v{rv}) niż ostatnio widziana (v{}).", self.base_version));
            return None;
        }
        if rv == self.base_version {
            self.last_sync = Some(now());
            self.set(State::Synced, "Zsynchronizowano");
            return None;
        }
        if Some(rv) == self.rejected_version {
            self.set(State::Error, ROLLBACK_MESSAGE);
            return None;
        }
        self.set(State::Syncing, "Pobieranie zmian z serwera...");
        let (blob, version) = match self.client.download(None) {
            Ok(r) => r,
            Err(e) if e.is_network() => {
                self.set(State::Offline, "Serwer niedostępny");
                return None;
            }
            Err(e) => {
                self.set(State::Error, e.to_string());
                return None;
            }
        };
        let vault = match self.decrypt(&blob) {
            Ok(v) => v,
            Err(_) => {
                self.set(State::Error, "Nie można odszyfrować nowej wersji – hasło główne zostało zmienione na innym \
                    urządzeniu. Zablokuj sejf i odblokuj go nowym hasłem.");
                return None;
            }
        };
        if self.is_rollback(&vault) {
            self.rejected_version = Some(version);
            self.set(State::Error, ROLLBACK_MESSAGE);
            return None;
        }
        self.set(State::Syncing, "Wczytywanie zmian...");
        Some(RemoteUpdate { vault, blob, version, updated_by: updated_by(&remote) })
    }

    /// Zatwierdza wczytaną przez interfejs wersję z serwera jako nową lokalną kopię.
    pub fn adopt(&mut self, update: &RemoteUpdate) -> Result<()> {
        // Zapis, który pojawił się w międzyczasie, ma pierwszeństwo – skończy się konfliktem, nie utratą danych
        if self.pending || self.state == State::Conflict {
            return Ok(());
        }
        write_encrypted_file(&self.cache_path(), &update.blob)?;
        self.seen_revision(update.vault.revision);
        self.mark_synced(update.version, &format!("Pobrano zmiany z urządzenia „{}”", update.updated_by))
    }

    // ------------------------------------------------------------ konflikty i historia
    /// Odrzuca lokalne niewysłane zmiany i przyjmuje wersję z serwera (także starszą – świadoma decyzja).
    pub fn resolve_use_server(&mut self) -> Result<Vault> {
        let (blob, version) = self.client.download(None)?;
        let vault = self.decrypt(&blob)?;
        write_encrypted_file(&self.cache_path(), &blob)?;
        self.max_revision = vault.revision;
        self.mark_synced(version, "Pobrano wersję z serwera")?;
        Ok(vault)
    }

    /// Nadpisuje serwer lokalną wersją (poprzednia zostaje w historii serwera).
    pub fn resolve_keep_local(&mut self) -> Result<()> {
        let info = self.client.meta()?;
        let base = info.get("meta").map(version_of).unwrap_or(0);
        let meta = self.client.upload(&self.read_cache()?, base)?;
        self.remote_meta = Some(meta.clone());
        self.mark_synced(version_of(&meta), "Twoja wersja została wysłana na serwer")
    }

    pub fn history(&self) -> Result<Vec<Value>> {
        self.client.history()
    }

    /// Przywraca wybraną wersję z historii jako nową, najnowszą wersję na serwerze.
    pub fn restore_version(&mut self, version: i64) -> Result<Vault> {
        let (blob, _) = self.client.download(Some(version))?;
        let pw = self.password.as_ref().map(|p| p.to_string()).unwrap_or_default();
        let kf = self.keyfile.as_ref().map(|k| k.to_vec());
        let mut vault = vault_from_blob(&blob, &pw, kf.as_deref(), self.yubikey.as_mut())?;
        vault.revision = self.next_revision(vault.revision);
        let json = vault.to_json();
        let sealed = keyring::seal(json.as_bytes(), &pw, kf.as_deref(), vault.keyring.as_mut(), self.yubikey.as_mut(), self.kdf)?;
        self.seen_revision(vault.revision);
        let info = self.client.meta()?;
        let base = info.get("meta").map(version_of).unwrap_or(0);
        let meta = self.client.upload(&sealed, base)?;
        write_encrypted_file(&self.cache_path(), &sealed)?;
        self.remote_meta = Some(meta.clone());
        self.mark_synced(version_of(&meta), &format!("Przywrócono wersję v{version} (jako v{})", version_of(&meta)))?;
        Ok(vault)
    }

    /// Po zmianie hasła głównego – kolejne pobrania odszyfrowujemy nowym hasłem.
    pub fn update_credentials(&mut self, password: &str, keyfile: Option<&[u8]>) {
        self.password = Some(Zeroizing::new(password.to_string()));
        self.keyfile = keyfile.map(|k| Zeroizing::new(k.to_vec()));
    }

    /// Blokada sejfu: usuwa dane uwierzytelniające z pamięci.
    pub fn close(&mut self) {
        self.listeners.clear();
        self.password = None;
        self.keyfile = None;
    }
}
