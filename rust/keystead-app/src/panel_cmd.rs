//! Wtyczka „Pływający panel” – port `FloatingPanel` z `ui/plugin_dialogs.py`: małe okno zawsze na wierzchu
//! z ulubionymi wpisami i wyszukiwarką. Kopiuje login, hasło albo kod 2FA bez przełączania się do KeyStead.
//!
//! Panel to osobne okno („panel”) z własną stroną `panel.html`; korzysta z tych samych komend co okno główne
//! (`list_entries`, `copy_field`). Blokada sejfu albo wyłączenie wtyczki zamyka panel.

use std::sync::Arc;

use serde_json::json;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::commands::{with_vault, R};
use crate::state::AppState;

pub const PLUGIN_ID: &str = "floating_panel";
const LABEL: &str = "panel";
const SIZE: (f64, f64) = (310.0, 430.0);

/// Otwiera albo zamyka panel; zwraca, czy panel jest teraz otwarty. Komenda asynchroniczna: okno tworzone
/// w komendzie synchronicznej blokuje WebView2 w Windows (strona zostaje pusta).
#[tauri::command]
pub async fn panel_toggle(app: AppHandle, state: State<'_, Arc<AppState>>) -> R<bool> {
    if let Some(w) = app.get_webview_window(LABEL) {
        let _ = w.close();
        return Ok(false);
    }
    with_vault(&state, |u| {
        if state.plugin_on(&u.vault.settings, PLUGIN_ID) { Ok(()) } else { Err("Wtyczka „Pływający panel” jest wyłączona.".into()) }
    })?;
    let mut builder = WebviewWindowBuilder::new(&app, LABEL, WebviewUrl::App("panel.html".into()))
        .title("KeyStead – panel")
        .always_on_top(true)
        .inner_size(SIZE.0, SIZE.1)
        .min_inner_size(280.0, 260.0)
        .resizable(true);
    // prawy dolny róg ekranu z oknem głównym (nad paskiem zadań), jak w wersji 2.x
    if let Some(m) = app.get_webview_window("main").and_then(|w| w.current_monitor().ok().flatten()) {
        let scale = m.scale_factor();
        let area = m.work_area();
        let (x, y) = (area.position.x as f64 / scale, area.position.y as f64 / scale);
        let (w, h) = (area.size.width as f64 / scale, area.size.height as f64 / scale);
        builder = builder.position(x + w - SIZE.0 - 30.0, (y + h - SIZE.1 - 50.0).max(y + 30.0));
    }
    builder.build().map_err(|e| format!("Nie udało się otworzyć panelu: {e}"))?;
    Ok(true)
}

#[tauri::command]
pub fn panel_is_open(app: AppHandle) -> bool {
    app.get_webview_window(LABEL).is_some()
}

/// Kliknięta nazwa wpisu w panelu: okno główne na wierzch z tym wpisem.
#[tauri::command]
pub fn panel_select(app: AppHandle, id: String) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        let _ = w.emit("panel-select", json!({"id": id}));
    }
}

/// Po zapisie sejfu: panel odświeża listę, a gdy wtyczkę wyłączono – znika.
pub fn after_save(enabled: bool) {
    let Some(app) = crate::state::app_handle() else { return };
    if let Some(w) = app.get_webview_window(LABEL) {
        if enabled {
            let _ = w.emit("vault-changed", ());
        } else {
            let _ = w.close();
        }
    }
}

/// Blokada sejfu zamyka panel.
pub fn close() {
    if let Some(w) = crate::state::app_handle().and_then(|a| a.get_webview_window(LABEL)) {
        let _ = w.close();
    }
}
