//! Wtyczka „Połącz”: uruchamia Pulpit zdalny, SSH, WinBox, AnyDesk lub TeamViewer z danymi wpisu.
//! Plan (co uruchomić) liczy `keystead_core::connect`; tutaj jest proces i Menedżer poświadczeń Windows (RDP).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use keystead_core::connect::{self, LaunchPlan};
use serde_json::{json, Map, Value};
use tauri::State;

use crate::commands::{copy_text, with_vault, R};
use crate::state::AppState;

/// Dane RDP czekające na usunięcie – usuwane po 30 s albo przy zamknięciu programu.
static PENDING: Mutex<Option<HashSet<String>>> = Mutex::new(None);

#[cfg(windows)]
mod cred {
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_SESSION, CRED_TYPE_DOMAIN_PASSWORD,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn exists(target: &str) -> bool {
        let t = wide(target);
        let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: t kończy się zerem; bufor z CredReadW zwalnia CredFree.
        unsafe {
            if CredReadW(t.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0, &mut ptr) != 0 {
                CredFree(ptr as _);
                return true;
            }
        }
        false
    }

    pub fn write(target: &str, username: &str, password: &str) -> Result<(), String> {
        let mut t = wide(target);
        let mut u = wide(username);
        let mut blob: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        // SAFETY: wszystkie wskaźniki wskazują na bufory żyjące do końca wywołania.
        let ok = unsafe {
            let mut c: CREDENTIALW = std::mem::zeroed();
            c.Type = CRED_TYPE_DOMAIN_PASSWORD;
            c.TargetName = t.as_mut_ptr();
            c.UserName = u.as_mut_ptr();
            c.CredentialBlobSize = blob.len() as u32;
            c.CredentialBlob = blob.as_mut_ptr();
            c.Persist = CRED_PERSIST_SESSION;
            CredWriteW(&c, 0) != 0
        };
        blob.iter_mut().for_each(|b| *b = 0);
        if ok { Ok(()) } else { Err(format!("Windows nie zapisał danych logowania (błąd {}).", std::io::Error::last_os_error())) }
    }

    pub fn delete(target: &str) {
        let t = wide(target);
        // SAFETY: t kończy się zerem.
        unsafe {
            CredDeleteW(t.as_ptr(), CRED_TYPE_DOMAIN_PASSWORD, 0);
        }
    }
}

#[cfg(not(windows))]
mod cred {
    pub fn exists(_: &str) -> bool {
        false
    }
    pub fn write(_: &str, _: &str, _: &str) -> Result<(), String> {
        Err("Pulpit zdalny działa tylko w Windows.".into())
    }
    pub fn delete(_: &str) {}
}

fn expire(target: &str) {
    let removed = PENDING.lock().unwrap().as_mut().is_some_and(|s| s.remove(target));
    if removed {
        cred::delete(target);
    }
}

/// Usuwa dane RDP, których jeszcze nie skasował licznik (zamknięcie programu).
pub fn cleanup() {
    let pending: Vec<String> = PENDING.lock().unwrap().as_mut().map(|s| s.drain().collect()).unwrap_or_default();
    for t in pending {
        cred::delete(&t);
    }
}

/// Uruchamia program z planu; zwraca komunikaty dla użytkownika.
fn launch(plan: &LaunchPlan) -> Result<Vec<String>, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut notes = Vec::new();
    let mut written = None;
    if let Some(c) = &plan.rdp_credential {
        if cred::exists(&c.target) {
            // użytkownik ma własne zapisane dane dla tego serwera – nie nadpisujemy ich (i nie usuwamy potem)
            notes.push("Windows ma już zapisane dane logowania do tego serwera – użyto zapisanych.".to_string());
        } else {
            cred::write(&c.target, &c.username, &c.password)?;
            PENDING.lock().unwrap().get_or_insert_with(HashSet::new).insert(c.target.clone());
            let target = c.target.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(connect::CRED_LIFETIME_SECONDS));
                expire(&target);
            });
            written = Some(c.target.clone());
        }
    }
    let mut cmd = Command::new(&plan.argv[0]);
    cmd.args(&plan.argv[1..]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        cmd.creation_flags(if plan.new_console { CREATE_NEW_CONSOLE } else { 0 });
    }
    if !plan.stdin_text.is_empty() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| {
        if let Some(t) = &written {
            expire(t);
        }
        format!("Nie udało się uruchomić programu: {e}")
    })?;
    if !plan.stdin_text.is_empty() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(plan.stdin_text.as_bytes());
        }
    }
    Ok(notes)
}

#[tauri::command]
pub fn connect_entry(state: State<'_, Arc<AppState>>, id: String) -> R<Value> {
    let (target, plan) = with_vault(&state, |u| {
        if !state.plugin_on(&u.vault.settings, "connect") {
            return Err("Wtyczka „Połącz” jest wyłączona.".into());
        }
        let e = u.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        let t = connect::parse_target(e).ok_or("Adres wpisu nie jest adresem połączenia (rdp://, ssh://, winbox://, anydesk://, teamviewer://).")?;
        let plan = connect::build_plan(&t, &connect::load_prefs())?;
        Ok((t, plan))
    })?;
    let mut notes = launch(&plan)?;
    if !plan.clipboard_text.is_empty() {
        copy_text(state, plan.clipboard_text.clone(), Some(true))?;
        notes.push("Hasło jest w schowku – wklej je, gdy program o nie zapyta.".into());
    }
    Ok(json!({"label": target.label(), "address": target.address(), "notes": notes}))
}

/// Ustawienia programów na tym komputerze i ścieżki znalezione automatycznie.
#[tauri::command]
pub fn connect_prefs() -> Value {
    let prefs = connect::load_prefs();
    let none = Map::new();
    let found: Map<String, Value> = ["ssh", "putty", "winbox", "anydesk", "teamviewer", "mstsc"]
        .iter()
        .map(|n| (n.to_string(), json!(connect::find_program(n, &none).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default())))
        .collect();
    json!({"prefs": prefs, "found": found})
}

#[tauri::command]
pub fn connect_prefs_save(prefs: Map<String, Value>) -> R<()> {
    for k in ["putty", "winbox", "anydesk", "teamviewer"] {
        let p = prefs.get(k).and_then(Value::as_str).unwrap_or("").trim();
        if !p.is_empty() && !(std::path::Path::new(p).is_file() && p.to_ascii_lowercase().ends_with(".exe")) {
            return Err(format!("Nie ma takiego programu: {p}"));
        }
    }
    connect::save_prefs(&prefs).map_err(|e| format!("Nie udało się zapisać ustawień: {e}"))
}
