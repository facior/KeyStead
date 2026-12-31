//! Stan aplikacji: odblokowany sejf (tylko w pamięci) i zapis w tle.
//!
//! Zapis szyfruje sejf Argon2id (celowo kosztowne), więc odbywa się w jednym wątku roboczym. Gdy w kolejce
//! czeka nowszy zapis tego samego celu, starszy jest pomijany (szybka seria edycji = jedno szyfrowanie).

use keystead_core::crypto::KdfParams;
use keystead_core::keyring::{self, Keyring};
use keystead_core::quick_unlock::QuickUnlockStore;
use keystead_core::yubikey::{HardwareYubiKey, ResponseCache};
use serde_json::{Map, Value};
use std::sync::OnceLock;
use tauri::{AppHandle, Emitter};
use keystead_core::storage::write_encrypted_file;
use keystead_core::vault::Vault;
use keystead_sync::session::SyncSession;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use zeroize::Zeroizing;

pub type Shared<T> = Arc<Mutex<T>>;

/// Gdzie trafia zapis: plik lokalny albo kopia lokalna + serwer synchronizacji.
#[derive(Clone)]
pub enum Target {
    File(PathBuf),
    Sync(Shared<SyncSession>),
}

impl Target {
    pub(crate) fn key(&self) -> String {
        match self {
            Target::File(p) => p.display().to_string(),
            Target::Sync(s) => format!("sync:{:p}", Arc::as_ptr(s)),
        }
    }
}

pub struct Unlocked {
    pub vault: Vault,
    pub target: Target,
    pub password: Zeroizing<String>,
    pub keyfile: Option<Zeroizing<Vec<u8>>>,
    /// Pęk kluczy v2 (współdzielony z wątkiem zapisu, który może odnowić klucz „hasło”).
    pub keyring: Shared<Option<Keyring>>,
    /// Najwyższy licznik zapisów widziany przez synchronizację (ochrona przed cofnięciem).
    pub revision_floor: i64,
    /// Sejf otwarty kodem odzyskiwania – przed dalszą pracą trzeba ustawić nowe hasło.
    pub needs_new_password: bool,
}

impl Unlocked {
    pub fn is_server(&self) -> bool {
        matches!(self.target, Target::Sync(_))
    }

    pub fn sync(&self) -> Option<Shared<SyncSession>> {
        match &self.target {
            Target::Sync(s) => Some(s.clone()),
            Target::File(_) => None,
        }
    }
}

struct Job {
    json: Zeroizing<Vec<u8>>,
    password: Zeroizing<String>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
    keyring: Shared<Option<Keyring>>,
    target: Target,
    revision: Option<i64>,
    /// Ustawienia „backup_destinations” z chwili zapisu – kopia zapasowa po udanym zapisie.
    backup: Option<Map<String, Value>>,
}

#[derive(Default)]
struct SaverState {
    pending: usize,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct Saver {
    tx: Sender<Job>,
    state: Arc<(Mutex<SaverState>, Condvar)>,
}

impl Saver {
    pub fn start(kdf: KdfParams, yk: HardwareYubiKey) -> Self {
        let (tx, rx) = channel::<Job>();
        let state = Arc::new((Mutex::new(SaverState::default()), Condvar::new()));
        let st = state.clone();
        std::thread::Builder::new()
            .name("vault-save".into())
            .spawn(move || worker(rx, st, kdf, yk))
            .expect("wątek zapisu");
        Saver { tx, state }
    }

    pub fn submit(&self, u: &Unlocked, revision: Option<i64>, backup: Option<Map<String, Value>>) {
        let json = Zeroizing::new(u.vault.to_json().into_bytes());
        {
            let (lock, _) = &*self.state;
            lock.lock().unwrap().pending += 1;
        }
        if let Target::Sync(s) = &u.target {
            // stan „zapisywanie” od razu – o ile sesja nie jest zajęta siecią
            if let Ok(mut s) = s.try_lock() {
                s.mark_queued(revision);
            }
        }
        let _ = self.tx.send(Job {
            json,
            password: u.password.clone(),
            keyfile: u.keyfile.clone(),
            keyring: u.keyring.clone(),
            target: u.target.clone(),
            revision,
            backup,
        });
    }

    /// Czeka na zakończenie wszystkich zleconych zapisów (blokada, zamknięcie, zmiana hasła).
    pub fn flush(&self) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        while st.pending > 0 {
            st = cv.wait(st).unwrap();
        }
    }

    pub fn busy(&self) -> bool {
        self.state.0.lock().unwrap().pending > 0
    }

    pub fn take_error(&self) -> Option<String> {
        self.state.0.lock().unwrap().last_error.take()
    }
}

fn worker(rx: Receiver<Job>, state: Arc<(Mutex<SaverState>, Condvar)>, kdf: KdfParams, mut yk: HardwareYubiKey) {
    while let Ok(first) = rx.recv() {
        // zbierz wszystko, co czeka – dla każdego celu zostaje tylko najnowszy zapis
        let mut batch = vec![first];
        while let Ok(more) = rx.try_recv() {
            batch.push(more);
        }
        let total = batch.len();
        let mut latest: HashMap<String, Job> = HashMap::new();
        let mut order = Vec::new();
        for job in batch {
            let key = job.target.key();
            if !latest.contains_key(&key) {
                order.push(key.clone());
            }
            latest.insert(key, job);
        }
        for key in order {
            let job = latest.remove(&key).unwrap();
            let backup = job.backup.clone();
            match run(job, kdf, &mut yk) {
                Err(e) => state.0.lock().unwrap().last_error = Some(e),
                Ok(path) => {
                    if let Some(dest) = backup {
                        // kopia zapasowa dopiero, gdy plik jest już na dysku
                        crate::backup_cmd::enqueue(path, key.clone(), dest);
                    }
                }
            }
        }
        let (lock, cv) = &*state;
        let mut st = lock.lock().unwrap();
        st.pending = st.pending.saturating_sub(total);
        cv.notify_all();
    }
}

/// Zapis; zwraca ścieżkę zapisanego pliku (w trybie serwerowym – lokalnej kopii sejfu).
fn run(job: Job, kdf: KdfParams, yk: &mut HardwareYubiKey) -> Result<PathBuf, String> {
    let blob = {
        let mut ring = job.keyring.lock().unwrap();
        keyring::seal(&job.json, &job.password, job.keyfile.as_deref().map(|k| k.as_slice()), ring.as_mut(), yk, kdf)
            .map_err(|e| e.to_string())?
    };
    match job.target {
        Target::File(path) => write_encrypted_file(&path, &blob).map(|_| path).map_err(|e| e.to_string()),
        Target::Sync(session) => {
            let mut s = session.lock().unwrap();
            s.save_and_push(&blob, job.revision).map_err(|e| e.to_string())?;
            Ok(s.cache_path())
        }
    }
}

static APP: OnceLock<AppHandle> = OnceLock::new();

pub fn set_app_handle(app: AppHandle) {
    let _ = APP.set(app);
}

pub fn app_handle() -> Option<&'static AppHandle> {
    APP.get()
}

/// Stan aplikacji z dowolnego wątku (po starcie).
pub fn app_state() -> Option<Arc<AppState>> {
    use tauri::Manager;
    APP.get().map(|a| a.state::<Arc<AppState>>().inner().clone())
}

/// Zdarzenie do interfejsu (z dowolnego wątku).
pub fn emit(event: &str, payload: Value) {
    if let Some(app) = APP.get() {
        let _ = app.emit(event, payload);
    }
}

pub struct AppState {
    pub unlocked: Mutex<Option<Unlocked>>,
    pub saver: Saver,
    pub kdf: KdfParams,
    /// Odpowiedzi YubiKey z bieżącej sesji – czyszczone przy blokadzie.
    pub yk_cache: ResponseCache,
    /// Polityki firmy z ostatniego statusu synchronizacji (osobna, „liść” – nie trzymać innych blokad).
    pub policy: Mutex<Map<String, Value>>,
    pub hello: QuickUnlockStore,
    pub hello_available: OnceLock<bool>,
}

impl AppState {
    pub fn new() -> Self {
        let yk_cache: ResponseCache = Arc::new(Mutex::new(HashMap::new()));
        let kdf = KdfParams::DEFAULT;
        AppState {
            unlocked: Mutex::new(None),
            saver: Saver::start(kdf, yubikey_with(yk_cache.clone())),
            kdf,
            yk_cache,
            policy: Mutex::new(Map::new()),
            hello: QuickUnlockStore::new(Box::new(crate::hello::WindowsHello), keystead_core::quick_unlock::store_dir()),
            hello_available: OnceLock::new(),
        }
    }

    /// Sprzętowy YubiKey z pamięcią odpowiedzi tej sesji; podpowiedź „dotknij klucza” idzie do interfejsu.
    pub fn yubikey(&self) -> HardwareYubiKey {
        yubikey_with(self.yk_cache.clone())
    }

    pub fn policy(&self) -> Map<String, Value> {
        self.policy.lock().unwrap().clone()
    }

    /// Czy wtyczka działa (włączona w sejfie i niezablokowana przez firmę).
    pub fn plugin_on(&self, settings: &Map<String, Value>, id: &str) -> bool {
        keystead_core::plugins::is_enabled(settings, &self.policy(), id)
    }

    /// Zleca zapis bieżącego sejfu (w trybie serwerowym z nowym licznikiem zapisów), a po nim kopię zapasową.
    pub fn persist(&self, u: &mut Unlocked) {
        let backup = self.auto_backup(u);
        self.persist_with(u, backup);
    }

    /// Zapis bez kopii zapasowej (np. po odświeżeniu tokenów chmury przez samą kopię).
    pub fn persist_quiet(&self, u: &mut Unlocked) {
        self.persist_with(u, None);
    }

    /// Ustawienia kopii, gdy po zapisie ma powstać kopia: włączona w sejfie, dozwolona przez firmę i skonfigurowana.
    fn auto_backup(&self, u: &Unlocked) -> Option<Map<String, Value>> {
        if u.vault.settings.get("auto_backup_on_save").and_then(Value::as_bool) == Some(false) {
            return None;
        }
        if !keystead_core::policy::personal_backups_allowed(&self.policy()) {
            return None; // firma wyłączyła własne kopie (sejf i tak jest na serwerze z historią wersji)
        }
        let dest = u.vault.settings.get("backup_destinations").and_then(Value::as_object)?;
        crate::backup_cmd::any_configured(dest).then(|| dest.clone())
    }

    fn persist_with(&self, u: &mut Unlocked, backup: Option<Map<String, Value>>) {
        let revision = if u.is_server() {
            u.vault.revision = u.vault.revision.max(u.revision_floor) + 1;
            u.revision_floor = u.vault.revision;
            Some(u.vault.revision)
        } else {
            None
        };
        self.saver.submit(u, revision, backup);
        // agent SSH bierze klucze z zapisanego stanu (zmienione wpisy, wtyczki, opcje)
        crate::ssh_agent_cmd::apply(self.plugin_on(&u.vault.settings, crate::ssh_agent_cmd::PLUGIN_ID), &u.vault);
        crate::panel_cmd::after_save(self.plugin_on(&u.vault.settings, crate::panel_cmd::PLUGIN_ID));
    }
}

fn yubikey_with(cache: ResponseCache) -> HardwareYubiKey {
    HardwareYubiKey::new(cache, Arc::new(|| emit("yubikey-touch", Value::Null)))
}
