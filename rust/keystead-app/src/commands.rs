//! Komendy wywoływane z interfejsu (window.__TAURI__.core.invoke). Błędy wracają jako tekst dla użytkownika.

use crate::clipboard;
use crate::config;
use crate::state::{AppState, Target, Unlocked};
use indexmap::IndexMap;

use keystead_core::generator::{self, GeneratorOptions, Mode};
use keystead_core::keyring::{self, Keyring};
use keystead_core::storage::{self, write_encrypted_file};
use keystead_core::vault::{EntryUpdate, Vault, VaultEntry, ALL_CATEGORY};
use keystead_core::{attachments, totp};
use keystead_sync::client::{self, RemoteVaultClient, SyncError};
use keystead_sync::profile::{self, ServerProfile};
use keystead_sync::session::{self as sync_session, SyncSession};
use keystead_sync::{tailscale, tls};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

pub(crate) type R<T> = Result<T, String>;

pub(crate) fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub(crate) const LOCKED: &str = "Sejf jest zablokowany.";

/// Uruchamia kosztowną operację (Argon2, sieć) poza wątkiem interfejsu.
pub(crate) async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)?
}

pub(crate) fn with_vault<T>(state: &AppState, f: impl FnOnce(&mut Unlocked) -> R<T>) -> R<T> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    f(u)
}

/// Zmiana sejfu + zapis w tle.
pub(crate) fn mutate<T>(state: &AppState, f: impl FnOnce(&mut Vault) -> R<T>) -> R<T> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    if u.needs_new_password {
        return Err("Najpierw ustaw nowe hasło główne.".into());
    }
    let out = f(&mut u.vault)?;
    state.persist(u);
    Ok(out)
}

pub(crate) fn read_keyfile(path: &Option<String>) -> R<Option<Zeroizing<Vec<u8>>>> {
    match path.as_deref().filter(|p| !p.is_empty()) {
        None => Ok(None),
        Some(p) => {
            let data = std::fs::read(p).map_err(|e| format!("Nie udało się odczytać pliku-klucza: {e}"))?;
            if data.is_empty() {
                return Err("Wybrany plik-klucz jest pusty – wybierz inny plik.".into());
            }
            Ok(Some(Zeroizing::new(data)))
        }
    }
}

pub(crate) fn app_handle_state(app: &AppHandle) -> tauri::State<'_, Arc<AppState>> {
    app.state::<Arc<AppState>>()
}

// ===================================================================== start i ekran logowania
#[derive(Serialize)]
pub struct AppInfo {
    version: &'static str,
    recent: Vec<String>,
    server: Option<ServerInfo>,
    unlocked: bool,
}

#[derive(Serialize)]
pub struct ServerInfo {
    url: String,
    account_name: String,
    device_name: String,
    branding: Value,
    policy: Value,
}

fn server_info(p: &ServerProfile) -> ServerInfo {
    let cached = sync_session::read_cached_state(p);
    ServerInfo {
        url: p.url.clone(),
        account_name: p.account_name.clone(),
        device_name: p.device_name.clone(),
        branding: cached.get("branding").cloned().unwrap_or(json!({})),
        policy: cached.get("policy").cloned().unwrap_or(json!({})),
    }
}

#[tauri::command]
pub fn app_info(state: State<'_, Arc<AppState>>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        recent: config::recent_vaults(),
        server: profile::load_profile().as_ref().map(server_info),
        unlocked: state.unlocked.lock().unwrap().is_some(),
    }
}

#[tauri::command]
pub fn forget_recent(path: String) {
    config::remove_recent_vault(&path);
}

#[tauri::command]
pub fn check_master_password(password: String) -> Value {
    let s = generator::evaluate_password_strength(&password);
    let policy = generator::check_master_password(&password);
    json!({"score": s.score, "label": s.label, "color": s.color, "entropy": s.entropy, "feedback": s.feedback,
           "ok": policy.is_ok(), "error": policy.err()})
}

pub(crate) fn finish_unlock(state: &AppState, mut vault: Vault, target: Target, password: &str,
                 keyfile: Option<Zeroizing<Vec<u8>>>, revision_floor: i64) {
    let ring = vault.keyring.take();
    attachments::cleanup_temp_copies();
    *state.unlocked.lock().unwrap() = Some(Unlocked {
        vault,
        target,
        password: Zeroizing::new(password.to_string()),
        keyfile,
        keyring: Arc::new(Mutex::new(ring)),
        revision_floor,
        needs_new_password: false,
    });
    crate::ssh_agent_cmd::sync(state);
}

#[tauri::command]
pub async fn open_vault(state: State<'_, Arc<AppState>>, path: String, password: String, keyfile: Option<String>) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        let kf = read_keyfile(&keyfile)?;
        open_file_vault(&st, &path, &password, kf)
    })
    .await
}

pub(crate) fn open_file_vault(st: &AppState, path: &str, password: &str, kf: Option<Zeroizing<Vec<u8>>>) -> R<()> {
    let vault = storage::load_vault(&PathBuf::from(path), password, kf.as_deref().map(|k| k.as_slice()), &mut st.yubikey())
        .map_err(err)?;
    config::add_recent_vault(path);
    finish_unlock(st, vault, Target::File(PathBuf::from(path)), password, kf, 0);
    Ok(())
}

#[tauri::command]
pub async fn create_vault(state: State<'_, Arc<AppState>>, path: String, password: String, keyfile: Option<String>,
                          name: Option<String>) -> R<()> {
    generator::check_master_password(&password)?;
    let st = state.inner().clone();
    blocking(move || {
        let kf = read_keyfile(&keyfile)?;
        let mut vault = Vault::new(name.as_deref().filter(|n| !n.trim().is_empty()).unwrap_or("Główny Sejf"));
        // Nowe sejfy od razu w formacie v2 (kod odzyskiwania, klucz firmy, YubiKey)
        vault.keyring = Some(Keyring::new(&password, kf.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?);
        let p = PathBuf::from(&path);
        storage::save_vault(&mut vault, &p, &password, kf.as_deref().map(|k| k.as_slice()), &mut st.yubikey(), st.kdf)
            .map_err(err)?;
        config::add_recent_vault(&path);
        config::mark_first_run_completed();
        finish_unlock(&st, vault, Target::File(p), &password, kf, 0);
        Ok(())
    })
    .await
}

/// Otwarcie kodem odzyskiwania: po nim trzeba ustawić nowe hasło (`set_new_password`).
#[tauri::command]
pub async fn open_with_recovery_code(state: State<'_, Arc<AppState>>, path: String, code: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        let blob = std::fs::read(&path).map_err(err)?;
        let (plain, ring) = keyring::unseal_with_recovery_code(&blob, &code).map_err(err)?;
        let mut vault = Vault::from_json(&String::from_utf8_lossy(&plain)).map_err(err)?;
        vault.keyring = Some(ring);
        finish_unlock(&st, vault, Target::File(PathBuf::from(&path)), "", None, 0);
        st.unlocked.lock().unwrap().as_mut().unwrap().needs_new_password = true;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn lock(state: State<'_, Arc<AppState>>) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        lock_now(&st);
        Ok(())
    })
    .await
}

/// Blokada: dokończone zapisy, sejf i odpowiedzi YubiKey znikają z pamięci, schowek wyczyszczony.
pub(crate) fn lock_now(st: &AppState) {
    st.saver.flush();
    let taken = st.unlocked.lock().unwrap().take();
    if let Some(u) = taken {
        if let Some(s) = u.sync() {
            s.lock().unwrap().close();
        }
    }
    st.yk_cache.lock().unwrap().clear();
    st.policy.lock().unwrap().clear();
    crate::import_cmd::clear();
    crate::plugins_cmd::handoff_stop();
    crate::ssh_agent_cmd::stop();
    crate::panel_cmd::close();
    crate::rescue_cmd::clear();
    crate::icons_cmd::stop();
    #[cfg(windows)]
    crate::quick_cmd::clear();
    clipboard::clear();
    attachments::cleanup_temp_copies();
}

// ===================================================================== serwer synchronizacji
/// Język odpowiedzi serwera (komunikaty błędów) – ten sam co interfejsu.
pub(crate) fn language() -> String {
    keystead_core::i18n::current_language()
}

fn new_session(app: &AppHandle, profile: ServerProfile) -> R<SyncSession> {
    let client = RemoteVaultClient::new(&profile.url, &profile.token, &profile.ca_file, &language()).map_err(err)?;
    let mut s = SyncSession::new(profile, Box::new(client));
    s.yubikey = Box::new(app_handle_state(app).yubikey());
    let handle = app.clone();
    s.add_listener(Box::new(move |st| {
        // tylko blokada-liść (polityka) – słuchacz bywa wołany z wątku zapisu przy zablokowanej sesji
        let changed = {
            let state = app_handle_state(&handle);
            let mut policy = state.policy.lock().unwrap();
            let changed = *policy != st.policy;
            *policy = st.policy.clone();
            changed
        };
        if changed {
            // firma mogła włączyć albo zablokować agenta SSH – osobny wątek, bo tu bywa trzymana blokada sesji
            let h = handle.clone();
            std::thread::spawn(move || crate::ssh_agent_cmd::sync(&app_handle_state(&h)));
        }
        let _ = handle.emit("sync-status", json!({"state": st.state.as_str(), "message": st.message,
            "version": st.local_version, "pending": st.pending, "branding": st.branding, "policy": st.policy,
            "remote": st.remote_meta}));
    }));
    Ok(s)
}

#[tauri::command]
pub async fn server_open(app: AppHandle, password: String, keyfile: Option<String>) -> R<Value> {
    blocking(move || {
        let kf = read_keyfile(&keyfile)?;
        open_server_vault(&app, &password, kf)
    })
    .await
}

pub(crate) fn open_server_vault(app: &AppHandle, password: &str, kf: Option<Zeroizing<Vec<u8>>>) -> R<Value> {
    let st = app_handle_state(app).inner().clone();
    let profile = profile::load_profile().ok_or("Brak zapisanego serwera – połącz się kodem aktywacyjnym.")?;
    let mut session = new_session(app, profile)?;
    match session.open(password, kf.as_deref().map(|k| k.as_slice())) {
        Ok(vault) => {
            let _ = profile::save_profile(&session.profile); // server_id / nazwa urządzenia z serwera
            let floor = session.max_revision;
            let status = session.status();
            *st.policy.lock().unwrap() = status.policy.clone();
            finish_unlock(&st, vault, Target::Sync(Arc::new(Mutex::new(session))), password, kf, floor);
            Ok(json!({"state": status.state.as_str(), "message": status.message}))
        }
        Err(SyncError::EmptyServer(_)) => Ok(json!({"empty": true})),
        Err(e) => Err(e.to_string()),
    }
}

/// Pierwszy sejf na pustym serwerze: nowy sejf albo istniejący plik lokalny.
#[tauri::command]
pub async fn server_create(app: AppHandle, password: String, from_file: Option<String>, file_password: Option<String>) -> R<()> {
    generator::check_master_password(&password)?;
    blocking(move || {
        let st = app_handle_state(&app).inner().clone();
        let profile = profile::load_profile().ok_or("Brak zapisanego serwera.")?;
        let mut vault = match from_file.as_deref().filter(|p| !p.is_empty()) {
            Some(p) => storage::load_vault(&PathBuf::from(p), file_password.as_deref().unwrap_or(&password), None, &mut st.yubikey())
                .map_err(err)?,
            None => Vault::new("Sejf firmowy"),
        };
        let ring = Keyring::new(&password, None, st.kdf).map_err(err)?;
        vault.revision = vault.revision.max(0) + 1;
        let blob = ring.encrypt(vault.to_json().as_bytes()).map_err(err)?;
        vault.keyring = Some(ring);
        let mut session = new_session(&app, profile)?;
        session.open(&password, None).ok(); // wczyta server_id / polityki; pusty serwer zwraca błąd
        session.create_on_server(&blob).map_err(err)?;
        let _ = profile::save_profile(&session.profile);
        let floor = vault.revision;
        finish_unlock(&st, vault, Target::Sync(Arc::new(Mutex::new(session))), &password, None, floor);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn server_enroll(url: String, code: String, device_name: String, totp_code: Option<String>, ca_file: Option<String>) -> R<Value> {
    blocking(move || {
        let ca = ca_file.unwrap_or_default();
        let res = client::enroll_device(&url, &code, &device_name, &ca, totp_code.as_deref().unwrap_or(""), &language());
        match res {
            Ok(body) => {
                let token = body.get("token").and_then(Value::as_str).ok_or("Serwer nie zwrócił tokenu urządzenia.")?;
                let p = ServerProfile {
                    url: url.trim_end_matches('/').to_string(),
                    token: token.to_string(),
                    server_id: body.get("server_id").and_then(Value::as_str).unwrap_or_default().into(),
                    device_name: body.get("device_name").and_then(Value::as_str).unwrap_or(&device_name).into(),
                    ca_file: ca,
                    account_name: body.get("display_name").and_then(Value::as_str).unwrap_or_default().into(),
                    cache_dir: None,
                };
                profile::save_profile(&p).map_err(err)?;
                Ok(json!({"ok": true, "totp_setup": body.get("totp_setup")}))
            }
            Err(SyncError::TotpRequired(m)) => Ok(json!({"totp_required": true, "message": m})),
            Err(SyncError::Certificate(m)) => Ok(json!({"certificate": true, "message": m})),
            Err(e) => Err(e.to_string()),
        }
    })
    .await
}

#[tauri::command]
pub async fn server_fetch_certificate(url: String) -> R<Value> {
    blocking(move || {
        let (pem, fp) = tls::fetch_server_certificate(&url)?;
        Ok(json!({"pem": pem, "fingerprint": fp}))
    })
    .await
}

#[tauri::command]
pub fn server_trust_certificate(url: String, pem: String) -> R<String> {
    tls::save_pinned_certificate(&url, &pem).map(|p| p.display().to_string()).map_err(err)
}

#[tauri::command]
pub async fn server_discover() -> R<Vec<Value>> {
    blocking(|| {
        Ok(tailscale::discover_servers()?
            .into_iter()
            .map(|s| json!({"name": s.name, "url": s.url, "version": s.server_version}))
            .collect())
    })
    .await
}

#[tauri::command]
pub fn server_forget(state: State<'_, Arc<AppState>>) -> R<()> {
    if state.unlocked.lock().unwrap().as_ref().is_some_and(|u| u.is_server()) {
        return Err("Najpierw zablokuj sejf.".into());
    }
    profile::delete_profile().map_err(err)
}

pub(crate) fn sync_of(state: &AppState) -> R<Arc<Mutex<SyncSession>>> {
    state.unlocked.lock().unwrap().as_ref().ok_or(LOCKED)?.sync().ok_or_else(|| "Ten sejf nie jest na serwerze.".into())
}

fn status_json(s: &SyncSession) -> Value {
    let st = s.status();
    json!({"state": st.state.as_str(), "message": st.message, "version": st.local_version, "pending": st.pending,
           "last_sync": st.last_sync, "remote": st.remote_meta, "branding": st.branding, "policy": st.policy,
           "server_version": s.server_version, "device": s.profile.device_name, "url": s.profile.url})
}

#[tauri::command]
pub async fn sync_status(state: State<'_, Arc<AppState>>) -> R<Value> {
    let st = state.inner().clone();
    blocking(move || Ok(status_json(&sync_of(&st)?.lock().unwrap()))).await
}

/// Sprawdza serwer; nowsza wersja z innego urządzenia zastępuje sejf w pamięci. Zwraca `true` po zmianie.
#[tauri::command]
pub async fn sync_poll(state: State<'_, Arc<AppState>>) -> R<bool> {
    let st = state.inner().clone();
    blocking(move || {
        let session = sync_of(&st)?;
        if st.saver.busy() {
            return Ok(false); // zapis w toku – sprawdzimy przy następnej okazji
        }
        // sieć bez trzymania sejfu; potem zawsze kolejność: sejf → sesja (jak przy zmianie hasła i blokadzie)
        let Some(mut update) = session.lock().unwrap().poll() else { return Ok(false) };
        let mut guard = st.unlocked.lock().unwrap();
        let Some(u) = guard.as_mut() else { return Ok(false) };
        let mut s = session.lock().unwrap();
        s.adopt(&update).map_err(err)?;
        if s.status().state != sync_session::State::Synced {
            return Ok(false); // lokalny zapis wygrał – konflikt do rozstrzygnięcia
        }
        let ring = update.vault.keyring.take();
        *u.keyring.lock().unwrap() = ring;
        u.revision_floor = s.max_revision;
        u.vault = std::mem::take(&mut update.vault);
        Ok(true)
    })
    .await
}

#[tauri::command]
pub async fn sync_resolve(state: State<'_, Arc<AppState>>, keep_local: bool) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let session = sync_of(&st)?;
        let (mut vault, floor) = {
            let mut s = session.lock().unwrap();
            if keep_local {
                return s.resolve_keep_local().map_err(err);
            }
            (s.resolve_use_server().map_err(err)?, s.max_revision)
        };
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        *u.keyring.lock().unwrap() = vault.keyring.take();
        u.revision_floor = floor;
        u.vault = vault;
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn sync_history(state: State<'_, Arc<AppState>>) -> R<Vec<Value>> {
    let st = state.inner().clone();
    blocking(move || sync_of(&st)?.lock().unwrap().history().map_err(err)).await
}

#[tauri::command]
pub async fn sync_restore(state: State<'_, Arc<AppState>>, version: i64) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let session = sync_of(&st)?;
        let (mut vault, floor) = {
            let mut s = session.lock().unwrap();
            (s.restore_version(version).map_err(err)?, s.max_revision)
        };
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        *u.keyring.lock().unwrap() = vault.keyring.take();
        u.revision_floor = floor;
        u.vault = vault;
        Ok(())
    })
    .await
}

// ===================================================================== sejf: przegląd i wpisy
#[derive(Serialize)]
pub struct Overview {
    name: String,
    categories: Vec<(String, usize)>,
    tags: Vec<(String, usize)>,
    total: usize,
    favorites: usize,
    trash: usize,
    server: bool,
    path: Option<String>,
    settings: Value,
    format_v2: bool,
    has_recovery_code: bool,
    org_key_id: Option<String>,
    needs_new_password: bool,
    saving: bool,
    save_error: Option<String>,
    /// Włączone wtyczki (Ustawienia → Wtyczki).
    plugins: Vec<&'static str>,
}

#[tauri::command]
pub fn vault_overview(state: State<'_, Arc<AppState>>) -> R<Overview> {
    with_vault(&state, |u| {
        let v = &u.vault;
        let mut tags: IndexMap<String, usize> = IndexMap::new();
        for e in v.entries.values() {
            for t in &e.tags {
                *tags.entry(t.clone()).or_default() += 1;
            }
        }
        tags.sort_keys();
        let ring = u.keyring.lock().unwrap();
        Ok(Overview {
            name: v.name.clone(),
            categories: v.categories.iter().map(|c| (c.clone(), v.entries.values().filter(|e| &e.category == c).count())).collect(),
            tags: tags.into_iter().collect(),
            total: v.entries.len(),
            favorites: v.entries.values().filter(|e| e.favorite).count(),
            trash: v.trash.len(),
            server: u.is_server(),
            path: match &u.target {
                Target::File(p) => Some(p.display().to_string()),
                Target::Sync(_) => None,
            },
            settings: json!({
                "auto_lock_minutes": v.settings.get("auto_lock_minutes").cloned().unwrap_or(json!(5)),
                "clipboard_clear_seconds": v.settings.get("clipboard_clear_seconds").cloned().unwrap_or(json!(30)),
            }),
            format_v2: ring.is_some(),
            has_recovery_code: ring.as_ref().is_some_and(|r| r.has_recovery_code()),
            org_key_id: ring.as_ref().and_then(|r| r.org_key_id()),
            needs_new_password: u.needs_new_password,
            saving: state.saver.busy(),
            save_error: state.saver.take_error(),
            plugins: keystead_core::plugins::enabled_set(&v.settings, &state.policy()),
        })
    })
}

#[derive(Serialize)]
pub struct EntrySummary {
    id: String,
    title: String,
    username: String,
    url: String,
    category: String,
    favorite: bool,
    has_password: bool,
    has_totp: bool,
    tags: Vec<String>,
    /// „expired” / „soon” – data ważności hasła (pole „Hasło ważne do”).
    expiry: Option<&'static str>,
    /// Domena strony do ikony (brak dla adresów z sieci lokalnej).
    domain: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct ListFilter {
    query: Option<String>,
    category: Option<String>,
    tag: Option<String>,
    favorites: Option<bool>,
    trash: Option<bool>,
}

#[tauri::command]
pub fn list_entries(state: State<'_, Arc<AppState>>, filter: ListFilter) -> R<Vec<EntrySummary>> {
    with_vault(&state, |u| {
        let cat = filter.category.as_deref().filter(|c| *c != ALL_CATEGORY);
        let today = chrono::Local::now().date_naive();
        let expiry_on = state.plugin_on(&u.vault.settings, "expiry");
        Ok(u.vault
            .search(filter.query.as_deref().unwrap_or(""), cat, filter.tag.as_deref(), filter.favorites.unwrap_or(false),
                    filter.trash.unwrap_or(false))
            .into_iter()
            .map(|e| EntrySummary {
                id: e.id.clone(),
                title: e.title.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                domain: keystead_core::site_icons::site_domain(&e.url),
                category: e.category.clone(),
                favorite: e.favorite,
                has_password: !e.password.is_empty(),
                has_totp: !e.totp_secret.is_empty(),
                tags: e.tags.clone(),
                expiry: keystead_core::expiry::status(e, today)
                    .filter(|(s, _)| expiry_on && *s != keystead_core::expiry::Status::Ok)
                    .map(|(s, _)| s.as_str()),
            })
            .collect())
    })
}

#[derive(Serialize, Deserialize)]
pub struct EntryDto {
    id: Option<String>,
    title: String,
    category: String,
    username: String,
    password: String,
    url: String,
    totp_secret: String,
    notes: String,
    tags: Vec<String>,
    custom_fields: Vec<(String, String)>,
    favorite: bool,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    password_history: Vec<Value>,
    #[serde(default)]
    attachments: Vec<Value>,
    #[serde(default)]
    in_trash: bool,
}

fn to_dto(e: &VaultEntry, in_trash: bool) -> EntryDto {
    EntryDto {
        id: Some(e.id.clone()),
        title: e.title.clone(),
        category: e.category.clone(),
        username: e.username.clone(),
        password: e.password.clone(),
        url: e.url.clone(),
        totp_secret: e.totp_secret.clone(),
        notes: e.notes.clone(),
        tags: e.tags.clone(),
        custom_fields: e.custom_fields.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        favorite: e.favorite,
        created_at: e.created_at.clone(),
        updated_at: e.updated_at.clone(),
        password_history: e.password_history.iter().map(|h| Value::Object(h.clone())).collect(),
        attachments: e.attachments.iter().map(|a| {
            let mut m = a.clone();
            m.shift_remove("key"); // klucz pliku nie wychodzi do interfejsu
            Value::Object(m)
        }).collect(),
        in_trash,
    }
}

#[tauri::command]
pub fn get_entry(state: State<'_, Arc<AppState>>, id: String) -> R<EntryDto> {
    with_vault(&state, |u| {
        let in_trash = u.vault.trash.contains_key(&id);
        u.vault.get_entry(&id).map(|e| to_dto(e, in_trash)).ok_or_else(|| "Nie ma takiego wpisu.".into())
    })
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags.into_iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// Zapis wpisu (nowy, gdy `id` puste). Zwraca id.
#[tauri::command]
pub fn save_entry(state: State<'_, Arc<AppState>>, entry: EntryDto) -> R<String> {
    if entry.title.trim().is_empty() {
        return Err("Podaj nazwę wpisu.".into());
    }
    if !entry.totp_secret.trim().is_empty() && !totp::is_valid_totp_secret(&entry.totp_secret) {
        return Err("Klucz 2FA (TOTP) jest niepoprawny – sprawdź, czy przepisano go dokładnie.".into());
    }
    let fields: IndexMap<String, String> =
        entry.custom_fields.into_iter().filter(|(k, _)| !k.trim().is_empty()).map(|(k, v)| (k.trim().to_string(), v)).collect();
    mutate(&state, |v| {
        if !entry.category.is_empty() && !v.categories.contains(&entry.category) {
            v.add_category(&entry.category);
        }
        let update = EntryUpdate {
            title: Some(entry.title.trim().to_string()),
            category: Some(entry.category.clone()),
            username: Some(entry.username.clone()),
            password: Some(entry.password.clone()),
            url: Some(entry.url.trim().to_string()),
            totp_secret: Some(totp::sanitize_secret(&entry.totp_secret)),
            notes: Some(entry.notes.clone()),
            tags: Some(clean_tags(entry.tags.clone())),
            custom_fields: Some(fields.clone()),
            favorite: Some(entry.favorite),
        };
        match entry.id.as_deref().filter(|i| !i.is_empty()) {
            Some(id) => {
                let e = v.get_entry_mut(id).ok_or("Nie ma takiego wpisu.")?;
                e.update(update);
                Ok(id.to_string())
            }
            None => {
                let mut e = VaultEntry::new(entry.title.trim());
                e.password = entry.password.clone(); // pierwsze hasło nie trafia do historii
                e.update(update);
                let id = e.id.clone();
                v.add_entry(e);
                Ok(id)
            }
        }
    })
}

#[tauri::command]
pub fn delete_entry(state: State<'_, Arc<AppState>>, id: String) -> R<()> {
    mutate(&state, |v| v.delete_entry(&id).then_some(()).ok_or_else(|| "Nie ma takiego wpisu.".into()))
}

#[tauri::command]
pub fn restore_entry(state: State<'_, Arc<AppState>>, id: String) -> R<()> {
    mutate(&state, |v| v.restore_from_trash(&id).then_some(()).ok_or_else(|| "Nie ma takiego wpisu w koszu.".into()))
}

fn delete_unused_attachments(u: &Unlocked, removed: Vec<VaultEntry>) {
    let Target::File(path) = &u.target else { return };
    let store = attachments::LocalStore::for_vault(path);
    for e in removed {
        for a in e.attachments {
            if let Some(id) = a.get("id").and_then(Value::as_str) {
                if !u.vault.attachment_in_use(id) {
                    let _ = store.delete(id);
                }
            }
        }
    }
}

#[tauri::command]
pub fn purge_entry(state: State<'_, Arc<AppState>>, id: Option<String>) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    let removed: Vec<VaultEntry> = match &id {
        Some(id) => u.vault.trash.get(id).cloned().into_iter().collect(),
        None => u.vault.trash.values().cloned().collect(),
    };
    u.vault.empty_trash(id.as_deref());
    delete_unused_attachments(u, removed);
    state.persist(u);
    Ok(())
}

#[tauri::command]
pub fn toggle_favorite(state: State<'_, Arc<AppState>>, id: String) -> R<bool> {
    mutate(&state, |v| {
        let e = v.get_entry_mut(&id).ok_or("Nie ma takiego wpisu.")?;
        e.favorite = !e.favorite;
        Ok(e.favorite)
    })
}

#[tauri::command]
pub fn duplicate_entry(state: State<'_, Arc<AppState>>, id: String) -> R<String> {
    mutate(&state, |v| {
        let mut copy = v.get_entry(&id).ok_or("Nie ma takiego wpisu.")?.clone();
        copy.id = keystead_core::vault::VaultEntry::new("x").id;
        copy.title = format!("{} (kopia)", copy.title);
        copy.password_history.clear();
        let now = keystead_core::vault::now_iso();
        copy.created_at = now.clone();
        copy.updated_at = now;
        let new_id = copy.id.clone();
        v.add_entry(copy);
        Ok(new_id)
    })
}

#[tauri::command]
pub fn add_category(state: State<'_, Arc<AppState>>, name: String) -> R<bool> {
    mutate(&state, |v| Ok(v.add_category(&name)))
}

#[tauri::command]
pub fn rename_vault(state: State<'_, Arc<AppState>>, name: String) -> R<()> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Nazwa nie może być pusta.".into());
    }
    mutate(&state, |v| {
        v.name = name;
        Ok(())
    })
}

#[tauri::command]
pub fn update_settings(state: State<'_, Arc<AppState>>, auto_lock_minutes: u32, clipboard_clear_seconds: u32) -> R<()> {
    mutate(&state, |v| {
        v.settings.insert("auto_lock_minutes".into(), json!(auto_lock_minutes.min(240)));
        v.settings.insert("clipboard_clear_seconds".into(), json!(clipboard_clear_seconds.min(600)));
        Ok(())
    })
}

// ===================================================================== schowek, TOTP, generator
#[tauri::command]
pub fn copy_text(state: State<'_, Arc<AppState>>, text: String, secret: Option<bool>) -> R<u64> {
    let seconds = state
        .unlocked
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|u| u.vault.settings.get("clipboard_clear_seconds").and_then(Value::as_i64))
        .unwrap_or(30);
    let seconds = keystead_core::policy::effective_clipboard(seconds, &state.policy()).max(0) as u64;
    let clear = if secret.unwrap_or(true) { seconds } else { 0 };
    if !clipboard::copy_secret(&text, clear) {
        return Err("Schowek jest zajęty przez inny program – spróbuj ponownie.".into());
    }
    Ok(clear)
}

/// Kopiuje pole wpisu bez wysyłania sekretu do interfejsu.
#[tauri::command]
pub fn copy_field(state: State<'_, Arc<AppState>>, id: String, field: String) -> R<u64> {
    let text = with_vault(&state, |u| {
        let e = u.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        Ok(match field.as_str() {
            "username" => e.username.clone(),
            "password" => e.password.clone(),
            "url" => e.url.clone(),
            "totp" => totp::current_totp(&e.totp_secret).ok_or("Niepoprawny klucz 2FA.")?,
            "notes" => e.notes.clone(),
            other => e.custom_fields.get(other).cloned().ok_or("Nie ma takiego pola.")?,
        })
    })?;
    copy_text(state, text, Some(field != "username" && field != "url"))
}

#[tauri::command]
pub fn totp_code(secret: String) -> Value {
    json!({"code": totp::current_totp(&secret), "remaining": totp::remaining_seconds()})
}

#[tauri::command]
pub fn parse_otpauth(uri: String) -> Option<Value> {
    totp::parse_otpauth_uri(&uri).map(|(s, a, i)| json!({"secret": s, "account": a, "issuer": i}))
}

#[derive(Serialize, Deserialize)]
pub struct GenOptionsDto {
    mode: String,
    length: u32,
    upper: bool,
    lower: bool,
    digits: bool,
    minus: bool,
    underline: bool,
    space: bool,
    special: bool,
    brackets: bool,
    latin1: bool,
    avoid_ambiguous: bool,
    include: String,
    exclude: String,
    words: u32,
    separator: String,
    capitalize: bool,
    add_number: bool,
}

fn opts_from_dto(d: &GenOptionsDto) -> GeneratorOptions {
    GeneratorOptions::from_value(&serde_json::to_value(d).unwrap_or(Value::Null))
}

fn dto_from_opts(o: &GeneratorOptions) -> GenOptionsDto {
    serde_json::from_value(o.to_value()).expect("opcje generatora")
}

#[tauri::command]
pub fn generator_options() -> GenOptionsDto {
    dto_from_opts(&config::load_generator_options())
}

#[tauri::command]
pub fn save_generator_options(options: GenOptionsDto) -> R<GenOptionsDto> {
    let o = opts_from_dto(&options);
    if !config::save_generator_options(&o) {
        return Err("Nie udało się zapisać ustawień generatora (plik ustawień jest zablokowany).".into());
    }
    Ok(dto_from_opts(&o))
}

/// Hasło według podanych opcji (albo zapisanych, gdy brak).
#[tauri::command]
pub fn generate_password(options: Option<GenOptionsDto>) -> R<Value> {
    let o = options.as_ref().map(opts_from_dto).unwrap_or_else(config::load_generator_options);
    let pw = generator::generate_from_options(&o).map_err(err)?;
    let s = generator::evaluate_password_strength(&pw);
    Ok(json!({"password": pw, "score": s.score, "label": s.label, "color": s.color, "entropy": s.entropy,
              "passphrase": o.mode == Mode::Passphrase}))
}

#[tauri::command]
pub fn password_strength(password: String) -> Value {
    let s = generator::evaluate_password_strength(&password);
    json!({"score": s.score, "label": s.label, "color": s.color, "entropy": s.entropy, "feedback": s.feedback})
}

// ===================================================================== bezpieczeństwo sejfu
#[tauri::command]
pub async fn change_master_password(state: State<'_, Arc<AppState>>, current: Option<String>, new_password: String,
                                    keyfile: Option<String>) -> R<()> {
    generator::check_master_password(&new_password)?;
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        if !u.needs_new_password && current.as_deref() != Some(u.password.as_str()) {
            return Err("Obecne hasło główne jest nieprawidłowe.".into());
        }
        let kf = read_keyfile(&keyfile)?;
        // Sejf v1 przechodzi na v2 przy zmianie hasła (umożliwia kod odzyskiwania)
        {
            let mut ring = u.keyring.lock().unwrap();
            match ring.as_mut() {
                Some(r) => r.set_password(&new_password, kf.as_deref().map(|k| k.as_slice()), &mut st.yubikey(), st.kdf).map_err(err)?,
                None => *ring = Some(Keyring::new(&new_password, kf.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?),
            }
        }
        u.password = Zeroizing::new(new_password.clone());
        u.keyfile = kf;
        u.needs_new_password = false;
        if let Some(s) = u.sync() {
            s.lock().unwrap().update_credentials(&new_password, u.keyfile.as_deref().map(|k| k.as_slice()));
        }
        st.persist(u);
        drop(guard);
        st.saver.flush();
        st.saver.take_error().map_or(Ok(()), Err)
    })
    .await
}

#[tauri::command]
pub async fn add_recovery_code(state: State<'_, Arc<AppState>>) -> R<String> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        new_recovery_code(&st, u)
    })
    .await
}

/// Nowy kod odzyskiwania (poprzedni przestaje działać) + zapis sejfu. Wywołujący robi `saver.flush()`.
pub(crate) fn new_recovery_code(st: &AppState, u: &mut Unlocked) -> R<String> {
    let code = {
        let mut ring = u.keyring.lock().unwrap();
        if ring.is_none() {
            *ring = Some(Keyring::new(&u.password, u.keyfile.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?);
        }
        ring.as_mut().unwrap().add_recovery_code(st.kdf).map_err(err)?
    };
    st.persist(u);
    Ok(code)
}

#[tauri::command]
pub fn remove_recovery_code(state: State<'_, Arc<AppState>>) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    if let Some(r) = u.keyring.lock().unwrap().as_mut() {
        r.remove_recovery_code();
    }
    state.persist(u);
    Ok(())
}

// ===================================================================== załączniki
const MAX_ATTACHMENT: u64 = attachments::DEFAULT_MAX_MB * 1024 * 1024;

fn attachment_meta(u: &Unlocked, entry_id: &str, att_id: &str) -> R<serde_json::Map<String, Value>> {
    u.vault
        .get_entry(entry_id)
        .and_then(|e| e.attachments.iter().find(|a| a.get("id").and_then(Value::as_str) == Some(att_id)))
        .cloned()
        .ok_or_else(|| "Nie ma takiego załącznika.".into())
}

fn local_store(u: &Unlocked) -> attachments::LocalStore {
    match &u.target {
        Target::File(p) => attachments::LocalStore::for_vault(p),
        Target::Sync(s) => attachments::LocalStore::for_vault(&s.lock().unwrap().cache_path()),
    }
}

#[tauri::command]
pub async fn add_attachment(state: State<'_, Arc<AppState>>, entry_id: String, path: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        let (meta, blob) = attachments::new_attachment(&PathBuf::from(&path), MAX_ATTACHMENT).map_err(err)?;
        let id = meta.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        let (store, remote) = {
            let guard = st.unlocked.lock().unwrap();
            let u = guard.as_ref().ok_or(LOCKED)?;
            let remote = u.sync().map(|s| {
                let s = s.lock().unwrap();
                (s.profile.url.clone(), s.profile.token.clone(), s.profile.ca_file.clone())
            });
            (local_store(u), remote)
        };
        if let Some((url, token, ca)) = remote {
            // najpierw serwer – inne urządzenia muszą móc go pobrać
            RemoteVaultClient::new(&url, &token, &ca, &language()).map_err(err)?.upload_attachment(&id, &blob).map_err(err)?;
        }
        store.put(&id, &blob).map_err(err)?;
        mutate(&st, |v| {
            v.get_entry_mut(&entry_id).ok_or("Nie ma takiego wpisu.")?.attachments.push(meta);
            Ok(())
        })
    })
    .await
}

fn attachment_bytes(st: &AppState, entry_id: &str, att_id: &str) -> R<(serde_json::Map<String, Value>, Vec<u8>)> {
    let (meta, store, remote) = {
        let guard = st.unlocked.lock().unwrap();
        let u = guard.as_ref().ok_or(LOCKED)?;
        let remote = u.sync().map(|s| {
            let s = s.lock().unwrap();
            (s.profile.url.clone(), s.profile.token.clone(), s.profile.ca_file.clone())
        });
        (attachment_meta(u, entry_id, att_id)?, local_store(u), remote)
    };
    let blob = match store.get(att_id) {
        Ok(b) => b,
        Err(e) => match remote {
            Some((url, token, ca)) => {
                let b = RemoteVaultClient::new(&url, &token, &ca, &language()).map_err(err)?
                    .download_attachment(att_id, 60 * 1024 * 1024).map_err(err)?;
                let _ = store.put(att_id, &b);
                b
            }
            None => return Err(e.to_string()),
        },
    };
    let data = attachments::decrypt_attachment(&meta, &blob).map_err(err)?;
    Ok((meta, data))
}

#[tauri::command]
pub async fn open_attachment(app: AppHandle, entry_id: String, att_id: String) -> R<()> {
    blocking(move || {
        let st = app_handle_state(&app).inner().clone();
        let (meta, data) = attachment_bytes(&st, &entry_id, &att_id)?;
        let path = attachments::write_temp_copy(&meta, &data).map_err(err)?;
        tauri_plugin_opener::open_path(path, None::<&str>).map_err(err)
    })
    .await
}

#[tauri::command]
pub async fn save_attachment(state: State<'_, Arc<AppState>>, entry_id: String, att_id: String, target: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        let (_, data) = attachment_bytes(&st, &entry_id, &att_id)?;
        std::fs::write(target, data).map_err(err)
    })
    .await
}

#[tauri::command]
pub fn remove_attachment(state: State<'_, Arc<AppState>>, entry_id: String, att_id: String) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    let e = u.vault.get_entry_mut(&entry_id).ok_or("Nie ma takiego wpisu.")?;
    e.attachments.retain(|a| a.get("id").and_then(Value::as_str) != Some(att_id.as_str()));
    if !u.vault.attachment_in_use(&att_id) {
        let _ = local_store(u).delete(&att_id);
    }
    state.persist(u);
    Ok(())
}

// ===================================================================== eksport kopii
/// Zapisuje kopię zaszyfrowanego sejfu (ten sam format, to samo hasło) we wskazanym miejscu.
#[tauri::command]
pub async fn export_encrypted_copy(state: State<'_, Arc<AppState>>, target: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let guard = st.unlocked.lock().unwrap();
        let u = guard.as_ref().ok_or(LOCKED)?;
        let json = u.vault.to_json();
        let mut ring = u.keyring.lock().unwrap();
        let blob = keyring::seal(json.as_bytes(), &u.password, u.keyfile.as_deref().map(|k| k.as_slice()), ring.as_mut(),
                                 &mut st.yubikey(), st.kdf).map_err(err)?;
        write_encrypted_file(&PathBuf::from(target), &blob).map_err(err)
    })
    .await
}


/// Potwierdzenie 2FA konta (pierwsze urządzenie, gdy polityka firmy wymaga 2FA).
#[tauri::command]
pub async fn server_confirm_totp(code: String) -> R<()> {
    blocking(move || {
        let p = profile::load_profile().ok_or("Brak zapisanego serwera.")?;
        RemoteVaultClient::new(&p.url, &p.token, &p.ca_file, &language()).map_err(err)?.confirm_totp(&code).map_err(err)
    })
    .await
}
