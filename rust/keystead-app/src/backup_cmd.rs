//! Kopie zapasowe: automatycznie po każdym zapisie sejfu (osobny wątek, najnowsza kopia wygrywa) oraz ręcznie
//! z ustawień – dysk lokalny / USB, WebDAV, Dysk Google, OneDrive, Dropbox. Logowanie do chmur przez przeglądarkę.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use keystead_sync::backup::{self, Snapshot};
use keystead_sync::oauth;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tauri::State;

use crate::commands::{blocking, mutate, R, LOCKED};
use crate::state::{self, emit, AppState, Target};

const CLOUDS: [(&str, &str); 3] = [("onedrive", "Microsoft OneDrive"), ("google_drive", "Dysk Google"), ("dropbox", "Dropbox")];

struct AutoJob {
    path: PathBuf,
    target_key: String,
    destinations: Map<String, Value>,
}

static QUEUE: OnceLock<Mutex<Sender<AutoJob>>> = OnceLock::new();
static LAST: Mutex<Option<Value>> = Mutex::new(None);
static LOGIN_CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

fn obj(v: Option<&Value>) -> Map<String, Value> {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

/// Czy jest dokąd robić kopie (lokalnie albo włączona i skonfigurowana chmura / WebDAV).
pub(crate) fn any_configured(dest: &Map<String, Value>) -> bool {
    let local = dest.get("local").and_then(Value::as_object).cloned().unwrap_or_else(|| {
        let mut m = Map::new();
        m.insert("folder_path".into(), dest.get("local_dir").cloned().unwrap_or(Value::Null));
        m
    });
    backup::is_configured("local", &local)
        || ["webdav", "google_drive", "onedrive", "dropbox"].iter().any(|k| {
            let cfg = obj(dest.get(*k));
            cfg.get("enabled").and_then(Value::as_bool) == Some(true) && backup::is_configured(k, &cfg)
        })
}

fn record(results: &[backup::BackupStatus]) {
    *LAST.lock().unwrap() = Some(json!({
        "time": chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        "results": results.iter().map(|r| r.to_value()).collect::<Vec<_>>(),
    }));
}

/// Wraca do sejfu stan zmieniony przez kopię (odświeżone tokeny, ID folderu), o ile to nadal ten sam sejf.
fn merge_back(target_key: &str, used: &Map<String, Value>, original: &Map<String, Value>) {
    let Some(st) = state::app_state() else { return };
    let mut guard = st.unlocked.lock().unwrap();
    let Some(u) = guard.as_mut() else { return };
    if u.target.key() != target_key {
        return;
    }
    let mut changed = false;
    if let Some(Value::Object(dest)) = u.vault.settings.get_mut("backup_destinations") {
        changed = backup::merge_runtime_state(dest, used, Some(original));
    }
    if changed {
        st.persist_quiet(u);
    }
}

fn worker(rx: std::sync::mpsc::Receiver<AutoJob>) {
    while let Ok(mut job) = rx.recv() {
        // seria zapisów = jedna kopia (najnowszy stan pliku)
        while let Ok(newer) = rx.try_recv() {
            job = newer;
        }
        let original = job.destinations.clone();
        let mut used = job.destinations;
        let results = match Snapshot::of(&job.path) {
            Ok(snap) => backup::backup_to_all_configured(&snap.path, &mut used),
            Err(e) => {
                emit("toast", json!({"text": format!("⚠️ Automatyczna kopia nie powiodła się: {e}"), "bad": true}));
                continue;
            }
        };
        record(&results);
        merge_back(&job.target_key, &used, &original);
        let failed: Vec<&str> = results.iter().filter(|r| !r.success).map(|r| r.provider_name.as_str()).collect();
        if !failed.is_empty() {
            emit("toast", json!({"text": format!("⚠️ Automatyczna kopia nie powiodła się: {}", failed.join(", ")), "bad": true}));
        }
    }
}

pub(crate) fn enqueue(path: PathBuf, target_key: String, destinations: Map<String, Value>) {
    let queue = QUEUE.get_or_init(|| {
        let (tx, rx) = channel();
        std::thread::Builder::new().name("vault-backup".into()).spawn(move || worker(rx)).expect("wątek kopii");
        Mutex::new(tx)
    });
    let _ = queue.lock().unwrap().send(AutoJob { path, target_key, destinations });
}

// ===================================================================== ustawienia
fn destinations(u: &crate::state::Unlocked) -> Map<String, Value> {
    obj(u.vault.settings.get("backup_destinations"))
}

#[tauri::command]
pub fn backup_settings(state: State<'_, Arc<AppState>>) -> R<Value> {
    let allowed = keystead_core::policy::personal_backups_allowed(&state.policy());
    let guard = state.unlocked.lock().unwrap();
    let u = guard.as_ref().ok_or(LOCKED)?;
    let dest = destinations(u);
    let local = obj(dest.get("local"));
    let webdav = obj(dest.get("webdav"));
    let text = |m: &Map<String, Value>, k: &str| m.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let clouds: Vec<Value> = CLOUDS
        .iter()
        .map(|(key, title)| {
            let cfg = obj(dest.get(*key));
            let account = cfg.get("oauth").and_then(|o| o.get("account")).and_then(Value::as_str).unwrap_or("");
            json!({
                "key": key, "title": title, "connected": oauth::is_connected(&cfg), "account": account,
                "folder_path": text(&cfg, "folder_path"), "client_configured": oauth::is_client_configured(key),
            })
        })
        .collect();
    let mut local_path = text(&local, "folder_path");
    if local_path.is_empty() {
        local_path = dest.get("local_dir").and_then(Value::as_str).unwrap_or("").to_string();
    }
    Ok(json!({
        "allowed": allowed,
        "auto": u.vault.settings.get("auto_backup_on_save").and_then(Value::as_bool).unwrap_or(true),
        "local": {"folder_path": local_path},
        "webdav": {"url": text(&webdav, "url"), "username": text(&webdav, "username"), "password_set": !text(&webdav, "password").is_empty()},
        "clouds": clouds,
        "last": LAST.lock().unwrap().clone(),
    }))
}

#[derive(Deserialize)]
pub struct BackupForm {
    auto: bool,
    local_folder: String,
    webdav_url: String,
    webdav_user: String,
    /// `None` = bez zmian (hasło nie wraca do interfejsu).
    webdav_password: Option<String>,
    folders: Map<String, Value>,
}

#[tauri::command]
pub fn backup_save(state: State<'_, Arc<AppState>>, form: BackupForm) -> R<()> {
    mutate(&state, |vault| {
        vault.settings.insert("auto_backup_on_save".into(), Value::Bool(form.auto));
        let dest = vault.settings.entry("backup_destinations").or_insert_with(|| json!({}));
        if !dest.is_object() {
            *dest = json!({});
        }
        let dest = dest.as_object_mut().unwrap();
        let section = |dest: &mut Map<String, Value>, key: &str| -> Map<String, Value> { obj(dest.get(key)) };
        let mut local = section(dest, "local");
        local.insert("folder_path".into(), json!(form.local_folder.trim()));
        local.entry("max_backups").or_insert(json!(15));
        dest.insert("local".into(), Value::Object(local));
        let mut webdav = section(dest, "webdav");
        webdav.insert("enabled".into(), json!(!form.webdav_url.trim().is_empty()));
        webdav.insert("url".into(), json!(form.webdav_url.trim()));
        webdav.insert("username".into(), json!(form.webdav_user.trim()));
        if let Some(p) = &form.webdav_password {
            webdav.insert("password".into(), json!(p.trim()));
        }
        webdav.entry("remote_folder").or_insert(json!(backup::REMOTE_FOLDER));
        dest.insert("webdav".into(), Value::Object(webdav));
        for (key, _) in CLOUDS {
            let mut cfg = section(dest, key);
            let folder = form.folders.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string();
            let enabled = !folder.is_empty() || oauth::is_connected(&cfg);
            cfg.insert("folder_path".into(), json!(folder));
            cfg.insert("enabled".into(), json!(enabled));
            dest.insert(key.into(), Value::Object(cfg));
        }
        Ok(())
    })
}

/// Plik sejfu do skopiowania (w trybie serwerowym – lokalna kopia) i klucz celu zapisu.
fn vault_file(st: &AppState) -> R<(PathBuf, String, Map<String, Value>)> {
    let (target, dest) = {
        let guard = st.unlocked.lock().unwrap();
        let u = guard.as_ref().ok_or(LOCKED)?;
        (u.target.clone(), destinations(u))
    };
    let path = match &target {
        Target::File(p) => p.clone(),
        Target::Sync(s) => s.lock().unwrap().cache_path(),
    };
    Ok((path, target.key(), dest))
}

#[tauri::command]
pub async fn backup_test(state: State<'_, Arc<AppState>>, key: String) -> R<Value> {
    let st = state.inner().clone();
    blocking(move || {
        let (_, target_key, dest) = vault_file(&st)?;
        let original = obj(dest.get(&key));
        let mut cfg = original.clone();
        let (ok, message) = backup::test_provider(&key, &mut cfg);
        merge_back(&target_key, &one(&key, cfg), &one(&key, original));
        Ok(json!({"ok": ok, "message": message}))
    })
    .await
}

fn one(key: &str, cfg: Map<String, Value>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(key.into(), Value::Object(cfg));
    m
}

/// Kopia teraz: do jednego miejsca (`key`) albo do wszystkich skonfigurowanych.
#[tauri::command]
pub async fn backup_run(state: State<'_, Arc<AppState>>, key: Option<String>) -> R<Vec<Value>> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush(); // kopia ma zawierać ostatnie zmiany
        let (path, target_key, dest) = vault_file(&st)?;
        if !path.is_file() {
            return Err("Plik sejfu nie jest jeszcze zapisany na dysku.".into());
        }
        let snap = Snapshot::of(&path).map_err(|e| format!("Nie udało się przygotować kopii: {e}"))?;
        let results = match &key {
            Some(k) => {
                let mut cfg = obj(dest.get(k));
                if !backup::is_configured(k, &cfg) {
                    return Err("Zaloguj się lub uzupełnij najpierw dane tej lokalizacji kopii.".into());
                }
                let status = backup::backup_to_provider(k, &snap.path, &mut cfg, None);
                merge_back(&target_key, &one(k, cfg), &dest);
                vec![status]
            }
            None => {
                let mut used = dest.clone();
                let r = backup::backup_to_all_configured(&snap.path, &mut used);
                merge_back(&target_key, &used, &dest);
                r
            }
        };
        record(&results);
        Ok(results.iter().map(|r| r.to_value()).collect())
    })
    .await
}

// ===================================================================== logowanie do chmur
#[tauri::command]
pub async fn cloud_login(state: State<'_, Arc<AppState>>, key: String) -> R<String> {
    if !oauth::is_client_configured(&key) {
        return Err("no_client".into());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    *LOGIN_CANCEL.lock().unwrap() = Some(cancel.clone());
    let k = key.clone();
    let result = blocking(move || {
        let mut tokens = oauth::login(&k, &cancel, |url| {
            let _ = tauri_plugin_opener::open_url(url, None::<&str>);
        })
        .map_err(|e| e.to_string())?;
        let token = tokens.get("access_token").and_then(Value::as_str).unwrap_or("").to_string();
        tokens.insert("account".into(), json!(backup::fetch_account_name(&k, &token)));
        Ok(tokens)
    })
    .await;
    LOGIN_CANCEL.lock().unwrap().take();
    let tokens = result?;
    let account = tokens.get("account").and_then(Value::as_str).unwrap_or("").to_string();
    mutate(&state, |vault| {
        let dest = vault.settings.entry("backup_destinations").or_insert_with(|| json!({}));
        let cfg = dest.as_object_mut().ok_or("Uszkodzone ustawienia kopii.")?.entry(key.clone()).or_insert_with(|| json!({}));
        if !cfg.is_object() {
            *cfg = json!({});
        }
        let cfg = cfg.as_object_mut().unwrap();
        cfg.insert("oauth".into(), Value::Object(tokens));
        cfg.remove("folder_id");
        cfg.insert("enabled".into(), Value::Bool(true));
        Ok(())
    })?;
    Ok(account)
}

#[tauri::command]
pub fn cloud_login_cancel() {
    if let Some(c) = LOGIN_CANCEL.lock().unwrap().as_ref() {
        c.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub fn cloud_logout(state: State<'_, Arc<AppState>>, key: String) -> R<()> {
    let old = mutate(&state, |vault| {
        let Some(Value::Object(cfg)) = vault.settings.get_mut("backup_destinations").and_then(|d| d.get_mut(&key)) else {
            return Ok(Map::new());
        };
        let old = obj(cfg.get("oauth"));
        cfg.insert("oauth".into(), json!({}));
        cfg.remove("api_token");
        cfg.remove("folder_id");
        let has_folder = cfg.get("folder_path").and_then(Value::as_str).is_some_and(|f| !f.is_empty());
        cfg.insert("enabled".into(), Value::Bool(has_folder));
        Ok(old)
    })?;
    // unieważnienie tokenu także u dostawcy (w tle)
    std::thread::spawn(move || oauth::revoke(&key, &old));
    Ok(())
}

#[tauri::command]
pub fn oauth_clients() -> Value {
    let mut out = Map::new();
    for p in oauth::PROVIDERS.iter() {
        let (id, secret) = oauth::client_config(p.key);
        out.insert(p.key.into(), json!({"client_id": id, "secret_set": !secret.is_empty(), "needs_secret": p.needs_secret}));
    }
    out.insert("dropbox_redirect".into(), json!(oauth::redirect_uri(oauth::provider("dropbox").unwrap())));
    Value::Object(out)
}

/// `clients`: klucz → {client_id, client_secret (null = bez zmian)}.
#[tauri::command]
pub fn oauth_clients_save(clients: Map<String, Value>) -> R<()> {
    for (key, c) in clients {
        if oauth::provider(&key).is_none() {
            continue;
        }
        let id = c.get("client_id").and_then(Value::as_str).unwrap_or("");
        let secret = match c.get("client_secret").and_then(Value::as_str) {
            Some(s) => s.to_string(),
            None => oauth::client_config(&key).1,
        };
        oauth::save_client_config(&key, id, &secret).map_err(|e| format!("Nie udało się zapisać konfiguracji: {e}"))?;
    }
    Ok(())
}
