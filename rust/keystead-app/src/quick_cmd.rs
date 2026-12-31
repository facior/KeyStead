//! Szybki dostęp z dowolnego programu:
//! - Ctrl+Shift+Spacja – okienko wyszukiwania: Enter kopiuje hasło, Shift+Enter login, Ctrl+Enter kod 2FA,
//! - Ctrl+Shift+L – Autotype: wpisuje dane wpisu w okno, w którym naciśnięto skrót.
//!
//! Okno docelowe jest zapamiętywane w chwili naciśnięcia skrótu, zanim cokolwiek się pojawi. Decyzje
//! (wpisać / ostrzec / dać wybór) podejmuje `keystead_core::autotype`; tutaj są okna, skróty i wątki.

use crate::commands::{copy_text, R, LOCKED};
use crate::state::{app_handle, emit, AppState};
use crate::winsys::{self, HotkeyManager, WinKeyboard};
use keystead_core::autotype::{self, Decision};
use keystead_core::vault::VaultEntry;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use tauri::{Manager, State, WebviewUrl, WebviewWindowBuilder};

const LABEL: &str = "quick";
const SIZE: (f64, f64) = (560.0, 430.0);

static MANAGER: Mutex<Option<HotkeyManager>> = Mutex::new(None);
static CONTEXT: Mutex<Option<Ctx>> = Mutex::new(None);

/// Stan okienka: tryb i okno docelowe Autotype.
#[derive(Clone, Default)]
struct Ctx {
    /// „copy”, „autotype” albo „warn”.
    mode: &'static str,
    hwnd: isize,
    /// Adres strony w przeglądarce (do sprawdzenia przed wpisaniem).
    host: Option<String>,
    query: String,
    note: String,
    candidates: Vec<String>,
    /// Wpis w ostrzeżeniu „to może być fałszywa strona”.
    warn_entry: Option<String>,
}

/// Użycie skrótu to aktywność użytkownika (odsuwa automatyczną blokadę).
fn touch() {
    emit("user-activity", json!({}));
}

fn state() -> Option<Arc<AppState>> {
    app_handle().map(|a| a.state::<Arc<AppState>>().inner().clone())
}

pub fn policy_allows_autotype(policy: &Map<String, Value>) -> bool {
    !matches!(policy.get("allow_autotype"), Some(Value::Bool(false)))
}

// ------------------------------------------------------------------ skróty

/// Rejestruje skróty według `~/.keystead/hotkeys.json`. Zwraca, które się udało.
pub fn start() -> Map<String, Value> {
    let prefs = autotype::load_prefs(&autotype::prefs_file());
    let mut guard = MANAGER.lock().unwrap();
    if let Some(mut old) = guard.take() {
        old.stop();
    }
    let mut out = Map::new();
    if prefs.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
        let keys: Vec<(String, String)> = ["search", "autotype"]
            .iter()
            .map(|k| (k.to_string(), prefs.get(*k).and_then(Value::as_str).unwrap_or("").to_string()))
            .collect();
        let manager = HotkeyManager::start(&keys, on_hotkey);
        for (k, ok) in &manager.registered {
            out.insert(k.clone(), json!(ok));
        }
        *guard = Some(manager);
    }
    out
}

pub fn stop_hotkeys() {
    if let Some(mut m) = MANAGER.lock().unwrap().take() {
        m.stop();
    }
}

/// Wątek skrótów: okno docelowe zapamiętane natychmiast, reszta w osobnym wątku.
fn on_hotkey(name: &str) {
    let (hwnd, title) = winsys::foreground_window();
    let name = name.to_string();
    std::thread::spawn(move || handle(&name, hwnd, &title));
}

fn notify(text: &str) {
    emit("quick-notify", json!({"text": text}));
    if let Some(w) = app_handle().and_then(|a| a.get_webview_window("main")) {
        let _ = w.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }
}

fn bring_main(message: &str) {
    if let Some(w) = app_handle().and_then(|a| a.get_webview_window("main")) {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
    notify(message);
}

fn handle(name: &str, hwnd: isize, title: &str) {
    let Some(st) = state() else { return };
    if st.unlocked.lock().unwrap().is_none() {
        return bring_main("Odblokuj sejf, aby skorzystać ze skrótu.");
    }
    close_popup();
    if name == "search" {
        return open_popup(Ctx { mode: "copy", ..Default::default() });
    }
    if name != "autotype" {
        return;
    }
    if !policy_allows_autotype(&st.policy()) {
        return notify("Autotype jest wyłączony przez politykę Twojej firmy.");
    }
    if hwnd == 0 || winsys::window_pid(hwnd) == std::process::id() {
        return notify("Autotype: najpierw kliknij pole logowania w programie lub na stronie.");
    }
    let browser = crate::browser_url::is_browser(winsys::window_pid(hwnd));
    // Adres strony czytany przed wzięciem blokady sejfu (odczyt z innego procesu trwa do kilkuset ms).
    let url = if browser { crate::browser_url::read_browser_url(hwnd) } else { None };
    let decision = {
        let guard = st.unlocked.lock().unwrap();
        let Some(u) = guard.as_ref() else { return }; // zablokowany w międzyczasie
        let entries: Vec<&VaultEntry> = u.vault.entries.values().collect();
        if browser { autotype::decide_browser(&entries, title, url.as_deref()) } else { autotype::decide_window(entries, title) }
    };
    act(decision, hwnd);
}

fn act(decision: Decision, hwnd: isize) {
    match decision {
        Decision::Type { entry_id, expected_host } => run_autotype(entry_id, hwnd, expected_host),
        Decision::Warn { entry_id, host } => {
            open_popup(Ctx { mode: "warn", hwnd, host: Some(host), warn_entry: Some(entry_id), ..Default::default() })
        }
        Decision::Choose { query, candidates, note, host } => {
            open_popup(Ctx { mode: "autotype", hwnd, host, query, note, candidates, ..Default::default() })
        }
    }
}

// ------------------------------------------------------------------ Autotype

fn run_autotype(entry_id: String, hwnd: isize, expected_host: Option<String>) {
    let Some(st) = state() else { return };
    let (steps, values) = {
        let guard = st.unlocked.lock().unwrap();
        let Some(e) = guard.as_ref().and_then(|u| u.vault.get_entry(&entry_id)) else { return };
        (autotype::parse_sequence(&autotype::entry_sequence(e)), autotype::Values::of(e))
    };
    touch();
    std::thread::spawn(move || {
        // Strona mogła się zmienić od naciśnięcia skrótu (przekierowanie, inna karta).
        let mut verify = || {
            let now = crate::browser_url::read_browser_url(hwnd).and_then(|u| autotype::page_host(&u));
            if now == expected_host { Ok(()) } else { Err("Strona w przeglądarce zmieniła się – przerwano, nic nie zostało wpisane.".to_string()) }
        };
        let check: Option<&mut dyn FnMut() -> Result<(), String>> = if expected_host.is_some() { Some(&mut verify) } else { None };
        if let Err(e) = autotype::perform(&mut WinKeyboard, hwnd, &steps, &values, check) {
            notify(&e);
        }
    });
}

// ------------------------------------------------------------------ okienko

fn open_popup(ctx: Ctx) {
    let Some(app) = app_handle() else { return };
    *CONTEXT.lock().unwrap() = Some(ctx);
    let mut builder = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("quick.html".into()))
        .title("KeyStead – szybki dostęp")
        .inner_size(SIZE.0, SIZE.1)
        .decorations(false)
        .resizable(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .focused(true);
    if let Some(m) = app.get_webview_window("main").and_then(|w| w.primary_monitor().ok().flatten()) {
        let scale = m.scale_factor();
        let area = m.work_area();
        let (x, y) = (area.position.x as f64 / scale, area.position.y as f64 / scale);
        let (w, h) = (area.size.width as f64 / scale, area.size.height as f64 / scale);
        builder = builder.position(x + (w - SIZE.0) / 2.0, y + (h - SIZE.1) / 3.0);
    }
    if let Ok(window) = builder.build() {
        if let Ok(h) = window.hwnd() {
            // Okienko po skrócie musi dostać klawiaturę, choć program był w tle.
            for _ in 0..5 {
                if winsys::force_foreground(h.0 as isize) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
        }
    }
}

fn close_popup() {
    if let Some(w) = app_handle().and_then(|a| a.get_webview_window(LABEL)) {
        let _ = w.destroy();
    }
}

/// Blokada sejfu: okienko znika, kontekst jest zapominany.
pub fn clear() {
    *CONTEXT.lock().unwrap() = None;
    close_popup();
}

fn ctx() -> R<Ctx> {
    CONTEXT.lock().unwrap().clone().ok_or_else(|| "Okienko szybkiego dostępu jest nieaktualne.".into())
}

fn summary(e: &VaultEntry) -> Value {
    json!({
        "id": e.id, "title": e.title, "favorite": e.favorite, "has_totp": !e.totp_secret.is_empty(),
        "subtitle": if !e.username.is_empty() { &e.username } else if !e.url.is_empty() { &e.url } else { &e.category },
        "domain": keystead_core::site_icons::site_domain(&e.url),
    })
}

#[tauri::command]
pub fn quick_context(state: State<'_, Arc<AppState>>) -> R<Value> {
    let c = ctx()?;
    let guard = state.unlocked.lock().unwrap();
    let u = guard.as_ref().ok_or(LOCKED)?;
    let warn = c.warn_entry.as_deref().and_then(|id| u.vault.get_entry(id)).map(|e| {
        json!({"title": e.title, "allowed": autotype::entry_hosts(e).join(", ")})
    });
    Ok(json!({"mode": c.mode, "query": c.query, "note": c.note, "host": c.host, "warn": warn}))
}

#[tauri::command]
pub fn quick_search(state: State<'_, Arc<AppState>>, query: String) -> R<Vec<Value>> {
    let c = ctx()?;
    let guard = state.unlocked.lock().unwrap();
    let u = guard.as_ref().ok_or(LOCKED)?;
    let v = &u.vault;
    let list: Vec<&VaultEntry> = if !query.trim().is_empty() {
        v.search(&query, None, None, false, false)
    } else if !c.candidates.is_empty() {
        c.candidates.iter().filter_map(|id| v.get_entry(id)).collect()
    } else {
        let mut all: Vec<&VaultEntry> = v.entries.values().collect();
        all.sort_by_key(|e| (!e.favorite, e.title.to_lowercase()));
        all
    };
    Ok(list.into_iter().take(200).map(summary).collect())
}

/// Wybór w okienku. Kopiowanie: `what` = password/username/totp. Autotype: wpis do wpisania (w przeglądarce
/// wpis o innym adresie niż strona → ostrzeżenie zamiast wpisywania).
#[tauri::command]
pub fn quick_pick(state: State<'_, Arc<AppState>>, id: String, what: String) -> R<Value> {
    let c = ctx()?;
    touch();
    if c.mode == "copy" {
        let (text, title) = {
            let guard = state.unlocked.lock().unwrap();
            let e = guard.as_ref().ok_or(LOCKED)?.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
            let text = match what.as_str() {
                "username" => (!e.username.is_empty()).then(|| e.username.clone()).ok_or("Wpis nie ma loginu.")?,
                "totp" => keystead_core::totp::current_totp(&e.totp_secret).ok_or_else(|| format!("„{}” nie ma kodu 2FA.", e.title))?,
                _ => e.password.clone(),
            };
            (zeroize::Zeroizing::new(text), e.title.clone())
        };
        let seconds = copy_text(state, text.to_string(), Some(what != "username"))?;
        let label = match what.as_str() { "username" => "Login", "totp" => "Kod 2FA", _ => "Hasło" };
        emit("quick-notify", json!({"text": format!("{label} „{title}” skopiowane"), "seconds": seconds, "ok": true}));
        clear();
        return Ok(json!({"done": true}));
    }
    let decision = {
        let guard = state.unlocked.lock().unwrap();
        let e = guard.as_ref().ok_or(LOCKED)?.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        autotype::decide_choice(e, c.host.as_deref())
    };
    if let Decision::Warn { entry_id, host } = &decision {
        *CONTEXT.lock().unwrap() = Some(Ctx { mode: "warn", warn_entry: Some(entry_id.clone()), host: Some(host.clone()), ..c });
        return Ok(json!({"warn": true}));
    }
    clear();
    act(decision, c.hwnd);
    Ok(json!({"done": true}))
}

/// „To moja strona – wpisz”: adres zapamiętany przy wpisie, potem wpisywanie.
#[tauri::command]
pub fn quick_confirm_warning(state: State<'_, Arc<AppState>>) -> R<()> {
    let c = ctx()?;
    let (Some(id), Some(host)) = (c.warn_entry.clone(), c.host.clone()) else { return Err("Brak ostrzeżenia do potwierdzenia.".into()) };
    {
        let mut guard = state.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        let change = u.vault.get_entry(&id).and_then(|e| autotype::remember_host(e, &host));
        if let Some((field, value)) = change {
            if let Some(e) = u.vault.entries.get_mut(&id) {
                e.custom_fields.insert(field, value);
                e.updated_at = chrono::Utc::now().to_rfc3339();
            }
            state.persist(u);
            emit("vault-changed", json!({}));
        }
    }
    clear();
    run_autotype(id, c.hwnd, Some(host));
    Ok(())
}

#[tauri::command]
pub fn quick_close() {
    clear();
}

// ------------------------------------------------------------------ ustawienia skrótów

#[tauri::command]
pub fn hotkeys_get() -> Value {
    let prefs = autotype::load_prefs(&autotype::prefs_file());
    let registered: Map<String, Value> = MANAGER
        .lock()
        .unwrap()
        .as_ref()
        .map(|m| m.registered.iter().map(|(k, v)| (k.clone(), json!(v))).collect())
        .unwrap_or_default();
    json!({"prefs": prefs, "registered": registered})
}

#[tauri::command]
pub fn hotkeys_set(enabled: bool, search: String, autotype_key: String) -> R<Map<String, Value>> {
    for (label, text) in [("Szybkie wyszukiwanie", &search), ("Autotype", &autotype_key)] {
        autotype::parse_hotkey(text).map_err(|e| format!("{label}: {e} Przykład: Ctrl+Shift+Space"))?;
    }
    let mut prefs = autotype::default_prefs();
    prefs.insert("enabled".into(), json!(enabled));
    prefs.insert("search".into(), json!(search.trim()));
    prefs.insert("autotype".into(), json!(autotype_key.trim()));
    autotype::save_prefs(&autotype::prefs_file(), &prefs).map_err(|e| e.to_string())?;
    Ok(start())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autotype_policy() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert!(policy_allows_autotype(&m(json!({}))));
        assert!(!policy_allows_autotype(&m(json!({"allow_autotype": false}))));
    }
}
