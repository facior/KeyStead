//! Wtyczka „Klucze SSH w sejfie” – port `ui/ssh_agent_ui.py`: agent SSH działa, gdy sejf jest otwarty i wtyczka
//! włączona, i bierze klucze z wpisów (pole „Klucz SSH”).
//!
//! Klucze są odczytywane w tle (klucz z hasłem to bcrypt/Argon2 – nawet sekunda na klucz) i zapamiętywane, więc
//! kolejne zapisy sejfu przeliczają tylko zmienione wpisy. Zgoda na użycie klucza idzie do interfejsu zdarzeniem
//! „ssh-confirm” i wraca komendą `ssh_confirm`; bez odpowiedzi w 60 s – odmowa. Blokada sejfu zatrzymuje agenta
//! i czyści klucze z pamięci.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keystead_core::plugins;
use keystead_core::ssh_agent::SshAgent;
use keystead_core::ssh_keys::{self, AgentKey};
use keystead_core::vault::Vault;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tauri::State;

use crate::clipboard;
use crate::commands::{blocking, mutate, with_vault, R};
use crate::state::{emit, AppState};

pub const PLUGIN_ID: &str = "ssh_agent";
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

type Loaded = Result<Arc<AgentKey>, String>;

struct Service {
    agent: Arc<SshAgent>,
    #[cfg(windows)]
    pipe: crate::ssh_channels::PipeServer,
    #[cfg(windows)]
    pageant: crate::ssh_channels::PageantWindow,
}

static SERVICE: Mutex<Option<Service>> = Mutex::new(None);
static KEYS: Mutex<Vec<Arc<AgentKey>>> = Mutex::new(Vec::new());
static ERRORS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
static CACHE: Mutex<Option<HashMap<[u8; 32], Loaded>>> = Mutex::new(None);
static SNAPSHOT: Mutex<[u8; 32]> = Mutex::new([0; 32]);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CONFIRM: AtomicBool = AtomicBool::new(false);
static PENDING: Mutex<Option<HashMap<u64, mpsc::Sender<bool>>>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn confirm_option(settings: &Map<String, Value>) -> bool {
    plugins::options(settings, PLUGIN_ID).get("confirm").and_then(Value::as_bool).unwrap_or(false)
}

/// Agent zgodnie z wtyczką: po otwarciu sejfu, zapisie, zmianie wtyczek lub polityki. Bierze tylko blokady-liście.
pub fn apply(enabled: bool, vault: &Vault) {
    if !enabled {
        stop();
        return;
    }
    CONFIRM.store(confirm_option(&vault.settings), Ordering::SeqCst);
    {
        let mut service = SERVICE.lock().unwrap();
        if service.is_none() {
            *service = Some(start_service());
            *SNAPSHOT.lock().unwrap() = [0; 32];
        }
    }
    refresh(vault);
}

/// Jak `apply`, ale sam bierze sejf (nie wołać z blokadą sejfu w ręku).
pub fn sync(st: &AppState) {
    let guard = st.unlocked.lock().unwrap();
    match guard.as_ref() {
        Some(u) => apply(st.plugin_on(&u.vault.settings, PLUGIN_ID), &u.vault),
        None => stop(),
    }
}

/// Nazwy kanałów. Tylko w wersji testowej (debug) KEYSTEAD_TEST_AGENT=<znacznik> przenosi agenta na kanały
/// o nazwach testowych, żeby testy nie zajmowały kanałów, z których korzysta system.
fn channel_names() -> (String, String) {
    #[cfg(debug_assertions)]
    if let Ok(tag) = std::env::var("KEYSTEAD_TEST_AGENT") {
        return (format!(r"\\.\pipe\keystead-test-{tag}"), format!("KeySteadTest-{tag}"));
    }
    (keystead_core::ssh_agent::OPENSSH_PIPE.into(), keystead_core::ssh_agent::PAGEANT_CLASS.into())
}

fn start_service() -> Service {
    let agent = Arc::new(SshAgent::new(Box::new(|| KEYS.lock().unwrap().clone()), Box::new(on_use)));
    #[cfg(windows)]
    let (pipe, class) = channel_names();
    Service {
        #[cfg(windows)]
        pipe: crate::ssh_channels::PipeServer::start(agent.clone(), &pipe),
        #[cfg(windows)]
        pageant: crate::ssh_channels::PageantWindow::start(agent.clone(), &class),
        agent,
    }
}

/// Zablokowany sejf albo wyłączona wtyczka: od tej chwili żadnych podpisów, także na otwartych połączeniach.
pub fn stop() {
    let service = SERVICE.lock().unwrap().take();
    GENERATION.fetch_add(1, Ordering::SeqCst);
    KEYS.lock().unwrap().clear();
    *ERRORS.lock().unwrap() = None;
    *CACHE.lock().unwrap() = None;
    *SNAPSHOT.lock().unwrap() = [0; 32];
    if let Some(pending) = PENDING.lock().unwrap().take() {
        for tx in pending.into_values() {
            let _ = tx.send(false);
        }
    }
    if let Some(mut s) = service {
        s.agent.enabled.store(false, Ordering::SeqCst);
        #[cfg(windows)]
        {
            s.pipe.stop();
            s.pageant.stop();
        }
    }
}

fn cache_key(id: &str, title: &str, text: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [id, title, text, password] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

fn refresh(vault: &Vault) {
    let snapshot: Vec<(String, String, String, String)> = vault
        .entries
        .values()
        .filter(|e| ssh_keys::field_name(e).is_some())
        .map(|e| (e.id.clone(), e.title.clone(), ssh_keys::entry_key_text(e).to_string(), e.password.clone()))
        .collect();
    let mut all = Sha256::new();
    for (id, title, text, pw) in &snapshot {
        all.update(cache_key(id, title, text, pw));
    }
    let digest: [u8; 32] = all.finalize().into();
    {
        let mut last = SNAPSHOT.lock().unwrap();
        if *last == digest && digest != [0; 32] {
            return; // nic się nie zmieniło w kluczach
        }
        *last = digest;
    }
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::Builder::new().name("ssh-keys".into()).spawn(move || load(snapshot, generation)).ok();
}

fn load(snapshot: Vec<(String, String, String, String)>, generation: u64) {
    let mut keys = Vec::new();
    let mut errors = HashMap::new();
    let mut live = HashMap::new();
    for (id, title, text, password) in snapshot {
        let ck = cache_key(&id, &title, &text, &password);
        let cached = CACHE.lock().unwrap().as_ref().and_then(|c| c.get(&ck).cloned());
        let loaded = cached.unwrap_or_else(|| {
            match std::panic::catch_unwind(|| ssh_keys::load_key(&text, &password, "")) {
                Ok(Ok(mut k)) => {
                    k.entry_id = id.clone();
                    k.entry_title = title.clone();
                    if k.comment.is_empty() {
                        k.comment = title.chars().take(200).collect();
                    }
                    Ok(Arc::new(k))
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err("Nie udało się odczytać klucza SSH.".into()), // uszkodzony wpis nie zatrzyma agenta
            }
        });
        match &loaded {
            Ok(k) => keys.push(k.clone()),
            Err(e) => {
                errors.insert(id.clone(), e.clone());
            }
        }
        live.insert(ck, loaded);
    }
    if generation != GENERATION.load(Ordering::SeqCst) || SERVICE.lock().unwrap().is_none() {
        return; // w międzyczasie zablokowano sejf albo wczytano nowszy stan
    }
    *CACHE.lock().unwrap() = Some(live);
    *KEYS.lock().unwrap() = keys;
    *ERRORS.lock().unwrap() = Some(errors);
    emit("ssh-keys", Value::Null);
}

// --------------------------------------------------------------------- użycie klucza (wątek agenta)
fn on_use(key: &AgentKey, client: &str) -> bool {
    if SERVICE.lock().unwrap().is_none() {
        return false;
    }
    let program = if client.is_empty() { "nieznany program".to_string() } else { client.to_string() };
    if !CONFIRM.load(Ordering::SeqCst) {
        emit("ssh-used", json!({"program": program, "title": key.entry_title}));
        return true;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel();
    PENDING.lock().unwrap().get_or_insert_with(HashMap::new).insert(id, tx);
    emit("ssh-confirm", json!({"id": id, "program": program, "title": key.entry_title, "fingerprint": key.fingerprint()}));
    bring_to_front();
    let answer = rx.recv_timeout(CONFIRM_TIMEOUT).unwrap_or(false);
    if let Some(p) = PENDING.lock().unwrap().as_mut() {
        p.remove(&id);
    }
    emit("ssh-confirm-done", json!({"id": id}));
    answer && SERVICE.lock().unwrap().is_some()
}

fn bring_to_front() {
    use tauri::Manager;
    if let Some(app) = crate::state::app_handle() {
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }
}

// --------------------------------------------------------------------- komendy
fn require(state: &AppState, settings: &Map<String, Value>) -> R<()> {
    if state.plugin_on(settings, PLUGIN_ID) { Ok(()) } else { Err("Wtyczka „Klucze SSH w sejfie” jest wyłączona.".into()) }
}

fn channels() -> (&'static str, &'static str) {
    match SERVICE.lock().unwrap().as_ref() {
        #[cfg(windows)]
        Some(s) => (s.pipe.status(), s.pageant.status()),
        #[cfg(not(windows))]
        Some(_) => ("error", "error"),
        None => ("stopped", "stopped"),
    }
}

#[tauri::command]
pub fn ssh_agent_status(state: State<'_, Arc<AppState>>) -> R<Value> {
    let confirm = with_vault(&state, |u| Ok(confirm_option(&u.vault.settings)))?;
    let (openssh, pageant) = channels();
    Ok(json!({"confirm": confirm, "openssh": openssh, "pageant": pageant}))
}

#[tauri::command]
pub fn ssh_agent_set_confirm(state: State<'_, Arc<AppState>>, on: bool) -> R<()> {
    mutate(&state, |vault| {
        let mut values = Map::new();
        values.insert("confirm".into(), Value::Bool(on));
        plugins::set_options(&mut vault.settings, PLUGIN_ID, &values);
        Ok(())
    })?;
    CONFIRM.store(on, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn ssh_confirm(id: u64, ok: bool) {
    if let Some(tx) = PENDING.lock().unwrap().as_mut().and_then(|p| p.remove(&id)) {
        let _ = tx.send(ok);
    }
}

/// Stan klucza wpisu dla karty w szczegółach.
#[tauri::command]
pub fn ssh_entry_key(state: State<'_, Arc<AppState>>, id: String) -> R<Value> {
    with_vault(&state, |u| require(&state, &u.vault.settings))?;
    if let Some(k) = KEYS.lock().unwrap().iter().find(|k| k.entry_id == id) {
        let (openssh, pageant) = channels();
        let ready: Vec<&str> = [("OpenSSH", openssh), ("PuTTY/Pageant", pageant)].iter().filter(|(_, s)| *s == "running").map(|(n, _)| *n).collect();
        return Ok(json!({"state": "ok", "description": k.description(), "fingerprint": k.fingerprint(),
                         "comment": k.comment, "channels": ready}));
    }
    if let Some(e) = ERRORS.lock().unwrap().as_ref().and_then(|e| e.get(&id).cloned()) {
        return Ok(json!({"state": "error", "error": e}));
    }
    Ok(json!({"state": "loading"}))
}

#[tauri::command]
pub fn ssh_copy_public(state: State<'_, Arc<AppState>>, id: String) -> R<()> {
    with_vault(&state, |u| require(&state, &u.vault.settings))?;
    let line = KEYS.lock().unwrap().iter().find(|k| k.entry_id == id).map(|k| k.public_line());
    let line = match line {
        Some(l) => l,
        None => return Err(ERRORS.lock().unwrap().as_ref().and_then(|e| e.get(&id).cloned()).unwrap_or_else(|| "Klucz SSH jest jeszcze wczytywany…".into())),
    };
    copy_public(&line)
}

fn copy_public(line: &str) -> R<()> {
    // klucz publiczny nie jest tajny – bez czyszczenia schowka
    if clipboard::copy_secret(line, 0) { Ok(()) } else { Err("Schowek jest zajęty przez inny program – spróbuj ponownie.".into()) }
}

/// Sprawdzenie klucza w formularzu wpisu (hasło klucza = pole „Hasło”).
#[tauri::command]
pub async fn ssh_key_inspect(text: String, password: String) -> R<Value> {
    blocking(move || {
        let k = ssh_keys::load_key(&text, &password, "")?;
        Ok(json!({"description": k.description(), "fingerprint": k.fingerprint(), "comment": k.comment, "public": k.public_line()}))
    })
    .await
}

#[tauri::command]
pub fn ssh_key_generate(comment: String) -> String {
    let comment = comment.trim();
    ssh_keys::generate_ed25519(if comment.is_empty() { "keystead" } else { comment })
}

#[tauri::command]
pub fn ssh_key_read_file(path: String) -> R<String> {
    let meta = std::fs::metadata(&path).map_err(|e| format!("Nie udało się wczytać pliku: {e}"))?;
    if meta.len() > ssh_keys::MAX_KEY_CHARS as u64 {
        return Err("To nie wygląda na plik klucza SSH (za długi).".into());
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("Nie udało się wczytać pliku: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "To nie wygląda na plik klucza SSH (to nie jest plik tekstowy).".into())
}

#[tauri::command]
pub fn ssh_copy_public_line(line: String) -> R<()> {
    if !line.starts_with("ssh-") && !line.starts_with("ecdsa-") {
        return Err("To nie jest klucz publiczny SSH.".into());
    }
    copy_public(&line)
}
