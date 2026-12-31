//! Aktualizacje aplikacji: sprawdzanie co 12 h (wydanie z podpisem wydawcy), pobranie z kontrolą sumy,
//! ponowna kontrola tuż przed uruchomieniem instalatora w trybie cichym. Instalator po instalacji sam
//! uruchamia aplikację ponownie (tools/installer/keystead.iss).

use crate::commands::{blocking, R};
use crate::state::{self, AppState};
use keystead_core::app_update::{self as au, AppRelease};
use keystead_core::i18n;
use keystead_sync::app_update::{self as net, VerifiedInstaller};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::State;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
struct Updates {
    release: Option<AppRelease>,
    installer: Option<VerifiedInstaller>,
    busy: bool,
}

static UPDATES: Mutex<Updates> = Mutex::new(Updates { release: None, installer: None, busy: false });

/// Wersja przenośna (ZIP) – obok programu leży plik portable.txt; aktualizuje się ją ręcznie.
fn is_portable() -> bool {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("portable.txt").exists())).unwrap_or(false)
}

/// Klucz wydawcy; w wersji deweloperskiej testy mogą podać własny (nigdy w wydaniu).
fn public_key() -> String {
    #[cfg(debug_assertions)]
    if let Ok(k) = std::env::var("KEYSTEAD_TEST_UPDATE_KEY") {
        return k;
    }
    au::RELEASE_PUBLIC_KEY.to_string()
}

/// Automatyczna instalacja tylko w wersji zainstalowanej instalatorem na Windows.
fn can_self_install() -> bool {
    let build_ok = !cfg!(debug_assertions) || std::env::var_os("KEYSTEAD_TEST_UPDATE_KEY").is_some();
    cfg!(windows) && build_ok && !is_portable()
}

fn release_json(r: &AppRelease) -> Value {
    let mut v = r.to_json();
    v["current"] = json!(CURRENT);
    v
}

fn check_now() -> Result<Option<AppRelease>, String> {
    let found = net::check_for_update(CURRENT, &net::releases_api(), &public_key()).map_err(|e| e.0)?;
    let mut u = UPDATES.lock().unwrap();
    if let Some(r) = &found {
        if u.release.as_ref().map(|old| &old.version) != Some(&r.version) {
            u.installer = None;
            state::emit("app-update", release_json(r));
        }
    }
    u.release = found.clone();
    Ok(found)
}

/// Sprawdzanie w tle: 5 s po starcie, potem co 12 h. W wersji deweloperskiej tylko z KEYSTEAD_CHECK_UPDATES.
pub fn start() {
    if cfg!(debug_assertions) && std::env::var_os("KEYSTEAD_CHECK_UPDATES").is_none() {
        return;
    }
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(5));
        loop {
            let _ = check_now(); // brak sieci / limit GitHuba – spróbujemy później
            std::thread::sleep(Duration::from_secs(au::CHECK_INTERVAL_HOURS * 3600));
        }
    });
}

#[tauri::command]
pub fn update_state() -> Value {
    let u = UPDATES.lock().unwrap();
    json!({"current": CURRENT, "can_install": can_self_install(), "release": u.release.as_ref().map(release_json), "busy": u.busy})
}

/// Ręczne sprawdzenie z „O programie”: błąd sieci jest zgłaszany, brak wydania → null.
#[tauri::command]
pub async fn check_app_update() -> R<Value> {
    blocking(|| Ok(check_now()?.as_ref().map(release_json).unwrap_or(Value::Null))).await
}

/// Czy są zmiany, które jeszcze nie trafiły na dysk lub na serwer.
fn has_unsent_changes(st: &AppState) -> bool {
    if st.saver.busy() {
        return true;
    }
    let sync = st.unlocked.lock().unwrap().as_ref().and_then(|u| u.sync());
    sync.is_some_and(|s| s.lock().unwrap().status().pending)
}

fn wait_for_unsent(st: &AppState) -> R<()> {
    for _ in 0..120 {
        if !has_unsent_changes(st) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(i18n::t("Trwa wysyłanie zmian na serwer – spróbuj ponownie za chwilę."))
}

#[cfg(windows)]
fn launch(installer: &VerifiedInstaller) -> R<()> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    installer.recheck().map_err(|e| e.0)?;
    std::process::Command::new(&installer.path)
        .args(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS"])
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map(|_| ())
        .map_err(|e| i18n::tf("Nie udało się uruchomić instalatora: {error}", &[("error", &e.to_string())]))
}

#[cfg(not(windows))]
fn launch(_: &VerifiedInstaller) -> R<()> {
    Err(i18n::t("Automatyczna aktualizacja działa tylko w systemie Windows."))
}

struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        UPDATES.lock().unwrap().busy = false;
    }
}

/// Pobiera (lub bierze już pobrany) instalator, czeka na wysłanie zmian, uruchamia go i zamyka aplikację.
#[tauri::command]
pub async fn install_app_update(state: State<'_, Arc<AppState>>) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        if !can_self_install() {
            return Err(i18n::t("Tę wersję aktualizuje się ręcznie – pobierz instalator ze strony wydania."));
        }
        let (release, ready) = {
            let mut u = UPDATES.lock().unwrap();
            if u.busy {
                return Err(i18n::t("Aktualizacja już trwa."));
            }
            let release = u.release.clone().ok_or_else(|| i18n::t("Brak dostępnej aktualizacji."))?;
            u.busy = true;
            (release, u.installer.clone())
        };
        let _guard = BusyGuard;
        let installer = match ready.filter(|i| i.recheck().is_ok()) {
            Some(i) => i,
            None => {
                let mut last = 0u64;
                let mut progress = |done: u64, total: u64| {
                    if done - last >= 256 * 1024 || done == total {
                        last = done;
                        state::emit("app-update-progress", json!({"done": done, "total": total}));
                    }
                };
                let i = net::download_update(&release, &net::default_download_dir(), &public_key(), &mut progress).map_err(|e| e.0)?;
                UPDATES.lock().unwrap().installer = Some(i.clone());
                i
            }
        };
        state::emit("app-update-progress", json!({"stage": "waiting"}));
        wait_for_unsent(&st)?;
        launch(&installer)?;
        crate::shutdown(&st);
        if let Some(app) = state::app_handle() {
            app.exit(0);
        }
        Ok(())
    })
    .await
}
