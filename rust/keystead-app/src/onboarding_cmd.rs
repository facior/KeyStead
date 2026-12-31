//! Kreator pierwszego uruchomienia: kiedy go pokazać i domyślne miejsca na sejf i kopie.

use std::path::PathBuf;
use std::sync::Arc;

use keystead_core::{i18n, paths};
use serde_json::{json, Value};
use tauri::State;

use crate::config;
use crate::state::AppState;

fn documents_dir() -> PathBuf {
    let docs = paths::home_dir().join("Documents");
    if docs.is_dir() { docs } else { paths::home_dir() }
}

/// Kreator tylko przy naprawdę pierwszym starcie: bez znacznika z wersji 2.x, ostatnich sejfów i serwera firmy.
#[tauri::command]
pub fn onboarding_state(state: State<'_, Arc<AppState>>) -> Value {
    let show = !config::first_run_completed()
        && config::recent_vaults().is_empty()
        && keystead_sync::profile::load_profile().is_none()
        && state.unlocked.lock().unwrap().is_none();
    let docs = documents_dir();
    json!({
        "show": show,
        "vault_path": docs.join(i18n::t("Mój sejf") + ".vault").display().to_string(),
        "backup_dir": docs.join(i18n::t("Kopie sejfu")).display().to_string(),
    })
}

#[tauri::command]
pub fn onboarding_done() {
    config::mark_first_run_completed();
}

/// Czy pod wskazaną ścieżką jest już plik (kreator pyta wtedy przed nadpisaniem sejfu).
#[tauri::command]
pub fn vault_file_exists(path: String) -> bool {
    PathBuf::from(path).exists()
}
