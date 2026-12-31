//! „O programie”: wersja, zgodność z serwerem, autor i pliki licencji dołączone do programu.

use std::path::PathBuf;
use std::sync::Arc;

use keystead_core::{i18n, version};
use serde_json::{json, Value};
use tauri::State;

use crate::state::AppState;

/// Plik obok programu (instalacja) albo w katalogu repozytorium (wersja deweloperska).
fn program_file(names: &[&str]) -> Option<PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let mut dirs = vec![exe_dir.clone()];
    if cfg!(debug_assertions) {
        dirs.push(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")));
    }
    dirs.iter().flat_map(|d| names.iter().map(move |n| d.join(n))).find(|p| p.is_file())
}

fn license_file() -> Option<PathBuf> {
    let en = (i18n::current_language() == "en").then_some("LICENSE.en.txt");
    program_file(&[en.unwrap_or("LICENSE.txt"), "LICENSE.txt", "LICENSE"])
}

fn notices_file() -> Option<PathBuf> {
    program_file(&["THIRD-PARTY-NOTICES.txt"])
}

#[tauri::command]
pub fn about_info(state: State<'_, Arc<AppState>>) -> Value {
    // serwer: z bieżącej sesji (zna wersję serwera), a bez niej – z zapisanego profilu
    let session = state.unlocked.lock().unwrap().as_ref().and_then(|u| u.sync());
    let (server_url, server_version) = match session {
        Some(s) => {
            let s = s.lock().unwrap();
            (s.profile.url.clone(), s.server_version.clone())
        }
        None => (keystead_sync::profile::load_profile().map(|p| p.url).unwrap_or_default(), String::new()),
    };
    let (major, minor) = version::SERVER_LINE;
    json!({
        "name": version::APP_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "server_line": format!("{major}.{minor}"),
        "system": format!("Windows · WebView2 {}", tauri::webview_version().unwrap_or_default()),
        "server_url": server_url,
        "server_version": server_version,
        "compatibility": if server_url.is_empty() { "" } else { version::server_compatibility(&server_version) },
        "author": version::AUTHOR,
        "author_github": version::AUTHOR_GITHUB,
        "releases_url": format!("{}/releases", version::APP_REPOSITORY_URL),
        "server_repo_url": version::SERVER_REPOSITORY_URL,
        "has_license": license_file().is_some(),
        "has_notices": notices_file().is_some(),
    })
}

/// Otwiera plik licencji ("license") albo licencji bibliotek ("notices") w domyślnym programie.
#[tauri::command]
pub fn open_about_file(kind: String) -> Result<(), String> {
    let path = match kind.as_str() {
        "license" => license_file(),
        "notices" => notices_file(),
        _ => None,
    };
    let path = path.ok_or_else(|| i18n::t("Nie znaleziono pliku."))?;
    tauri_plugin_opener::open_path(path, None::<&str>).map_err(|e| e.to_string())
}
