//! Wtyczki (Ustawienia → Wtyczki), szablony wpisów, hasło jako kod QR i ochrona okna przed zrzutem ekranu.

use std::sync::Arc;

use keystead_core::{plugins, qr, templates};
use serde_json::{json, Map, Value};
use tauri::State;

use crate::commands::{mutate, with_vault, R};
use crate::state::AppState;

#[tauri::command]
pub fn plugins_catalog(state: State<'_, Arc<AppState>>) -> R<Vec<Value>> {
    with_vault(&state, |u| Ok(plugins::catalog(&u.vault.settings, &state.policy())))
}

#[tauri::command]
pub fn set_plugins(state: State<'_, Arc<AppState>>, choices: Map<String, Value>) -> R<Vec<&'static str>> {
    let policy = state.policy();
    mutate(&state, |vault| {
        plugins::set_choices(&mut vault.settings, &choices);
        Ok(plugins::enabled_set(&vault.settings, &policy))
    })
}

fn require(state: &AppState, settings: &Map<String, Value>, id: &str) -> R<()> {
    if state.plugin_on(settings, id) { Ok(()) } else { Err("Ta wtyczka jest wyłączona.".into()) }
}

#[tauri::command]
pub fn templates_list(state: State<'_, Arc<AppState>>) -> R<Vec<Value>> {
    with_vault(&state, |u| Ok(templates::all_templates(&u.vault.settings).iter().map(|t| t.to_value()).collect()))
}

#[tauri::command]
pub fn template_save(state: State<'_, Arc<AppState>>, name: String, category: String, url: String, fields: Vec<String>) -> R<()> {
    if name.trim().is_empty() {
        return Err("Podaj nazwę szablonu.".into());
    }
    let st = state.inner().clone();
    mutate(&state, |vault| {
        require(&st, &vault.settings, "templates")?;
        templates::save_user_template(&mut vault.settings, &name, &category, &url, &fields);
        Ok(())
    })
}

#[tauri::command]
pub fn template_delete(state: State<'_, Arc<AppState>>, name: String) -> R<()> {
    mutate(&state, |vault| {
        templates::delete_user_template(&mut vault.settings, &name);
        Ok(())
    })
}

/// Kody QR dla hasła wpisu (i dane sieci, gdy wpis ma pole SSID). Treść nie wraca do interfejsu – tylko moduły kodu.
#[tauri::command]
pub fn password_qr(state: State<'_, Arc<AppState>>, id: String) -> R<Vec<Value>> {
    with_vault(&state, |u| {
        require(&state, &u.vault.settings, "qr_show")?;
        let e = u.vault.get_entry(&id).ok_or("Nie znaleziono wpisu.")?;
        let mut out = Vec::new();
        if let Some(wifi) = qr::wifi_payload(&e.custom_fields, &e.password) {
            out.push(json!({"label": "Połącz z Wi-Fi", "wifi": true, "matrix": qr::matrix(&wifi)}));
        }
        if !e.password.is_empty() {
            out.push(json!({"label": "Samo hasło", "wifi": false, "matrix": qr::matrix(&e.password)}));
        }
        if out.is_empty() {
            return Err("Wpis nie ma hasła.".into());
        }
        Ok(out)
    })
}

/// Okno niewidoczne na zrzutach ekranu i w nagraniach na czas pokazywania hasła (Windows 10 2004+).
#[tauri::command]
pub fn capture_guard(window: tauri::WebviewWindow, on: bool) {
    #[cfg(windows)]
    if let Ok(hwnd) = window.hwnd() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};
        unsafe {
            SetWindowDisplayAffinity(hwnd.0 as _, if on { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE });
        }
    }
    #[cfg(not(windows))]
    let _ = (window, on);
}

fn otpauth_from(bytes: &[u8]) -> R<Value> {
    let codes = qr::read_codes(bytes)?;
    if codes.is_empty() {
        return Err("Na obrazku nie znaleziono kodu QR. Zrób zrzut samego kodu (Win+Shift+S) i spróbuj ponownie.".into());
    }
    let uri = qr::find_otpauth(&codes).ok_or("Kod QR nie jest kodem 2FA (brak adresu otpauth://).")?;
    let (secret, account, issuer) =
        keystead_core::totp::parse_otpauth_uri(uri).ok_or("Kod QR 2FA jest niepoprawny albo używa nieobsługiwanych ustawień.")?;
    Ok(json!({"secret": secret, "account": account, "issuer": issuer}))
}

/// Kod 2FA z obrazka w schowku (np. zrzut Win+Shift+S).
#[tauri::command]
pub fn qr_read_clipboard(state: State<'_, Arc<AppState>>) -> R<Value> {
    with_vault(&state, |u| require(&state, &u.vault.settings, "qr_import"))?;
    let dib = crate::clipboard::read_image()
        .ok_or("W schowku nie ma obrazka. Zrób zrzut kodu QR klawiszami Win+Shift+S i kliknij ponownie „Wklej kod QR”.")?;
    let bmp = qr::dib_to_bmp(&dib).ok_or("Nie udało się odczytać obrazka ze schowka.")?;
    otpauth_from(&bmp)
}

/// Kod 2FA z pliku z obrazkiem.
#[tauri::command]
pub async fn qr_read_file(state: State<'_, Arc<AppState>>, path: String) -> R<Value> {
    with_vault(&state, |u| require(&state, &u.vault.settings, "qr_import"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let meta = std::fs::metadata(&path).map_err(|e| format!("Nie można otworzyć pliku: {e}"))?;
        if meta.len() > 50 * 1024 * 1024 {
            return Err("Plik jest za duży (ponad 50 MB).".into());
        }
        otpauth_from(&std::fs::read(&path).map_err(|e| format!("Nie można odczytać pliku: {e}"))?)
    })
    .await
    .map_err(|e| e.to_string())?
}

// ------------------------------------------------------------------ hasło na telefon
static HANDOFF: std::sync::Mutex<Option<keystead_core::phone_handoff::HandoffServer>> = std::sync::Mutex::new(None);

/// Uruchamia stronę z hasłem w sieci lokalnej (60 s, jedno pobranie). Zwraca moduły kodu QR z adresem i kluczem.
#[tauri::command]
pub fn handoff_start(state: State<'_, Arc<AppState>>, id: String) -> R<Value> {
    use keystead_core::phone_handoff::{Event, HandoffServer, LIFETIME_SECONDS};
    let (title, password) = with_vault(&state, |u| {
        require(&state, &u.vault.settings, "phone_handoff")?;
        let e = u.vault.get_entry(&id).ok_or("Nie znaleziono wpisu.")?;
        if e.password.is_empty() {
            return Err("Wpis nie ma hasła.".into());
        }
        Ok((e.title.clone(), zeroize::Zeroizing::new(e.password.clone())))
    })?;
    handoff_stop();
    let srv = HandoffServer::start(&title, &password, None, std::time::Duration::from_secs(LIFETIME_SECONDS), |ev| {
        let s = match ev {
            Event::Fetched => "fetched",
            Event::Timeout => "timeout",
            Event::Attack => "attack",
            Event::Closed => "closed",
        };
        crate::state::emit("phone-handoff", json!({"state": s}));
    })?;
    let matrix = qr::matrix(&srv.url).ok_or("Nie udało się utworzyć kodu QR.")?;
    *HANDOFF.lock().unwrap() = Some(srv);
    Ok(json!({"matrix": matrix, "seconds": LIFETIME_SECONDS}))
}

/// Zamyka stronę z hasłem (okno zamknięte, sejf zablokowany).
#[tauri::command]
pub fn handoff_stop() {
    if let Some(srv) = HANDOFF.lock().unwrap().take() {
        srv.close();
    }
}
