//! Bezpieczeństwo sesji: Windows Hello, YubiKey, polityki firmy, klucz odzyskiwania firmy
//! oraz nadzór nad blokadą (zablokowanie Windows, uśpienie komputera).

use crate::commands::{blocking, err, lock_now, open_file_vault, open_server_vault, with_vault, LOCKED, R};
use crate::state::{emit, AppState, Target, Unlocked};
use keystead_core::crypto::random_bytes;
use keystead_core::generator;
use keystead_core::keyring::{self, Keyring, YubiKey};
use keystead_core::org;
use keystead_core::policy;
use keystead_core::quick_unlock::{self, QuickUnlockError};
use keystead_core::yubikey;
use keystead_sync::profile;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, State};

/// Odcisk zaakceptowanego klucza firmy – w zaszyfrowanym sejfie (serwer go nie zmieni).
const ORG_PIN_KEY: &str = "org_recovery_key_id";

pub(crate) fn quick_target(u: &Unlocked) -> Option<String> {
    match &u.target {
        Target::File(p) => Some(quick_unlock::file_target(&p.display().to_string())),
        Target::Sync(s) => {
            let s = s.lock().unwrap();
            Some(quick_unlock::server_target(&s.profile.url, &s.profile.token))
        }
    }
}

fn hello_available(st: &AppState) -> Option<bool> {
    st.hello_available.get().copied()
}

/// Dostępność Windows Hello sprawdzana raz, w tle (WinRT bywa wolne).
pub fn probe_hello(st: Arc<AppState>) {
    std::thread::spawn(move || {
        let ok = st.hello.available();
        let _ = st.hello_available.set(ok);
        emit("hello-available", json!(ok));
    });
}

/// Zbiorcze informacje do ustawień i po odblokowaniu (polityka, Hello, YubiKey).
#[tauri::command]
pub fn security_info(state: State<'_, Arc<AppState>>) -> R<Value> {
    let pol = state.policy();
    with_vault(&state, |u| {
        let ring = u.keyring.lock().unwrap();
        let yk = ring.as_ref().and_then(|r| r.yubikey().ok().flatten()).is_some();
        let recovery = ring.as_ref().is_some_and(|r| r.has_recovery_code() || r.org_key_id().is_some());
        drop(ring);
        let target = quick_target(u);
        let user_lock = u.vault.settings.get("auto_lock_minutes").and_then(Value::as_i64).unwrap_or(5);
        let user_clip = u.vault.settings.get("clipboard_clear_seconds").and_then(Value::as_i64).unwrap_or(30);
        let min_score = policy::min_master_score(&pol);
        let score = generator::evaluate_password_strength(&u.password).score as i64;
        Ok(json!({
            "server": u.is_server(),
            "auto_lock": policy::effective_auto_lock(user_lock, &pol),
            "clipboard": policy::effective_clipboard(user_clip, &pol),
            "lock_choices": policy::lock_choices(&pol),
            "clipboard_choices": policy::clipboard_choices(&pol),
            "lock_on_session_lock": u.vault.settings.get("lock_on_session_lock").and_then(Value::as_bool).unwrap_or(true),
            "min_score": min_score,
            "min_score_label": policy::score_label(min_score),
            "master_too_weak": min_score > 0 && score < min_score,
            "hello": {
                "available": hello_available(&state),
                "allowed": policy::quick_unlock_allowed(&pol),
                "enrolled": target.as_deref().is_some_and(|t| state.hello.is_enrolled(t)),
                "days": policy::quick_unlock_days(&pol),
            },
            "yubikey": {"enabled": yk, "recovery": recovery},
            "personal_backups": policy::personal_backups_allowed(&pol),
        }))
    })
}

#[tauri::command]
pub fn set_lock_on_session_lock(state: State<'_, Arc<AppState>>, enabled: bool) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    u.vault.settings.insert("lock_on_session_lock".into(), json!(enabled));
    state.persist(u);
    Ok(())
}

// ===================================================================== Windows Hello
/// Ekran logowania: czy dla tego pliku / serwera jest zapisane szybkie odblokowanie.
#[tauri::command]
pub fn hello_login_state(state: State<'_, Arc<AppState>>, path: Option<String>) -> Value {
    let target = match path.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => Some(quick_unlock::file_target(p)),
        None => profile::load_profile().map(|p| quick_unlock::server_target(&p.url, &p.token)),
    };
    let cached_policy = profile::load_profile()
        .map(|p| keystead_sync::session::read_cached_state(&p))
        .and_then(|c| c.get("policy").and_then(Value::as_object).cloned())
        .unwrap_or_default();
    let allowed = path.is_some() || policy::quick_unlock_allowed(&cached_policy);
    json!({
        "available": hello_available(&state),
        "enrolled": allowed && target.as_deref().is_some_and(|t| state.hello.is_enrolled(t)),
    })
}

/// Odblokowanie przez Windows Hello: plik (ścieżka) albo serwer (path = null).
#[tauri::command]
pub async fn hello_unlock(app: AppHandle, state: State<'_, Arc<AppState>>, path: Option<String>) -> R<Value> {
    let st = state.inner().clone();
    blocking(move || {
        let file = path.filter(|p| !p.is_empty());
        let (target, days) = match &file {
            Some(p) => (quick_unlock::file_target(p), quick_unlock::DEFAULT_VALID_DAYS),
            None => {
                let p = profile::load_profile().ok_or("Brak zapisanego serwera.")?;
                let cached = keystead_sync::session::read_cached_state(&p);
                let pol = cached.get("policy").and_then(Value::as_object).cloned().unwrap_or_default();
                (quick_unlock::server_target(&p.url, &p.token), policy::quick_unlock_days(&pol))
            }
        };
        let (password, keyfile) = match st.hello.unlock(&target, days) {
            Ok(x) => x,
            Err(QuickUnlockError::Expired(m)) => return Ok(json!({"expired": true, "message": m})),
            Err(e) => return Err(e.to_string()),
        };
        match file {
            Some(p) => {
                open_file_vault(&st, &p, &password, keyfile)?;
                Ok(json!({"ok": true}))
            }
            None => open_server_vault(&app, &password, keyfile),
        }
    })
    .await
}

/// Po odblokowaniu: „offer” (zaproponuj Windows Hello), „renewed” (odnowiono po wpisaniu hasła) albo null.
#[tauri::command]
pub async fn hello_after_unlock(state: State<'_, Arc<AppState>>, method: String) -> R<Option<String>> {
    let st = state.inner().clone();
    blocking(move || {
        if hello_available(&st) != Some(true) {
            return Ok(None);
        }
        let pol = st.policy();
        let (target, password, keyfile) = {
            let guard = st.unlocked.lock().unwrap();
            let u = guard.as_ref().ok_or(LOCKED)?;
            (quick_target(u), u.password.clone(), u.keyfile.clone())
        };
        let Some(target) = target else { return Ok(None) };
        if !policy::quick_unlock_allowed(&pol) {
            st.hello.remove(&target); // firma wyłączyła szybkie odblokowanie
            return Ok(None);
        }
        if st.hello.is_enrolled(&target) {
            if method == "password" && st.hello.needs_renewal(&target, policy::quick_unlock_days(&pol)) {
                emit("toast", json!("🔐 Potwierdź Windows Hello – odnowienie szybkiego odblokowania"));
                st.hello.enroll(&target, &password, keyfile.as_deref().map(|k| k.as_slice())).map_err(err)?;
                return Ok(Some("renewed".into()));
            }
            return Ok(None);
        }
        Ok((!st.hello.is_declined(&target)).then(|| "offer".into()))
    })
    .await
}

#[tauri::command]
pub async fn hello_enable(state: State<'_, Arc<AppState>>) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        if hello_available(&st) == Some(false) {
            return Err("Windows Hello nie jest skonfigurowane na tym komputerze.\n\n\
                        Ustaw PIN lub odcisk palca: Ustawienia Windows → Konta → Opcje logowania.".into());
        }
        if !policy::quick_unlock_allowed(&st.policy()) {
            return Err("Polityka Twojej firmy nie pozwala na szybkie odblokowanie.".into());
        }
        let (target, password, keyfile) = {
            let guard = st.unlocked.lock().unwrap();
            let u = guard.as_ref().ok_or(LOCKED)?;
            (quick_target(u).ok_or(LOCKED)?, u.password.clone(), u.keyfile.clone())
        };
        st.hello.enroll(&target, &password, keyfile.as_deref().map(|k| k.as_slice())).map_err(err)?;
        st.hello.set_declined(&target, false);
        Ok(())
    })
    .await
}

/// Wyłączenie w ustawieniach (`declined = true`) albo odmowa propozycji po odblokowaniu.
#[tauri::command]
pub fn hello_disable(state: State<'_, Arc<AppState>>) -> R<()> {
    let target = with_vault(&state, |u| quick_target(u).ok_or_else(|| LOCKED.to_string()))?;
    state.hello.remove(&target);
    state.hello.set_declined(&target, true);
    Ok(())
}

// ===================================================================== YubiKey
/// Ekran logowania: czy plik sejfu wymaga YubiKey (podpowiedź „podłącz klucz”).
#[tauri::command]
pub fn vault_needs_yubikey(path: String) -> bool {
    std::fs::read(&path).ok().and_then(|b| keyring::password_yubikey(&b).ok().flatten()).is_some()
}

#[tauri::command]
pub async fn yubikey_devices() -> R<Vec<Value>> {
    blocking(|| {
        Ok(yubikey::list_keys()
            .into_iter()
            .map(|k| match k {
                Ok(k) => json!({"version": k.version, "slot1": k.slot1, "slot2": k.slot2}),
                Err(e) => json!({"error": e}),
            })
            .collect())
    })
    .await
}

fn ensure_keyring(st: &AppState, u: &Unlocked) -> R<()> {
    let mut ring = u.keyring.lock().unwrap();
    if ring.is_none() {
        // przejście na format v2
        *ring = Some(Keyring::new(&u.password, u.keyfile.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?);
    }
    Ok(())
}

#[tauri::command]
pub async fn yubikey_enable(state: State<'_, Arc<AppState>>, password: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        {
            let guard = st.unlocked.lock().unwrap();
            let u = guard.as_ref().ok_or(LOCKED)?;
            if password != *u.password {
                return Err("Nieprawidłowe hasło główne.".into());
            }
            let ring = u.keyring.lock().unwrap();
            if !ring.as_ref().is_some_and(|r| r.has_recovery_code() || r.org_key_id().is_some()) {
                return Err("Najpierw utwórz kod odzyskiwania (Ustawienia → Kod odzyskiwania).\n\n\
                            Bez niego zgubiony lub zepsuty YubiKey oznaczałby utratę dostępu do sejfu.".into());
            }
        }
        // odpowiedź YubiKey poza blokadą sejfu (czeka na dotknięcie)
        let challenge = random_bytes::<{ yubikey::CHALLENGE_BYTES }>();
        let mut yk = st.yubikey();
        let response = yubikey::respond(&challenge, yubikey::DEFAULT_SLOT, &mut || emit("yubikey-touch", Value::Null))
            .map_err(err)?;
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        ensure_keyring(&st, u)?;
        let kf = u.keyfile.clone();
        {
            let mut ring = u.keyring.lock().unwrap();
            let r = ring.as_mut().ok_or(LOCKED)?;
            r.enable_yubikey(&u.password, kf.as_deref().map(|k| k.as_slice()), &challenge, &response, yubikey::DEFAULT_SLOT, st.kdf)
                .map_err(err)?;
            yk.remember(&challenge, yubikey::DEFAULT_SLOT, &response);
            // kontrola przed zapisem: sejf da się otworzyć hasłem + tym YubiKey
            let test = r.encrypt(b"{}").map_err(err)?;
            if let Err(e) = keyring::unseal(&test, &u.password, kf.as_deref().map(|k| k.as_slice()), &mut yk) {
                r.disable_yubikey(&u.password, kf.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?;
                return Err(format!("Nie udało się włączyć YubiKey: {e}"));
            }
        }
        st.persist(u);
        drop(guard);
        st.saver.flush();
        st.saver.take_error().map_or(Ok(()), Err)
    })
    .await
}

#[tauri::command]
pub async fn yubikey_disable(state: State<'_, Arc<AppState>>, password: String) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        st.saver.flush();
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        if password != *u.password {
            return Err("Nieprawidłowe hasło główne.".into());
        }
        let kf = u.keyfile.clone();
        {
            let mut ring = u.keyring.lock().unwrap();
            let r = ring.as_mut().ok_or("Ten sejf nie używa YubiKey.")?;
            r.disable_yubikey(&u.password, kf.as_deref().map(|k| k.as_slice()), st.kdf).map_err(err)?;
        }
        st.persist(u);
        drop(guard);
        st.saver.flush();
        st.saver.take_error().map_or(Ok(()), Err)
    })
    .await
}

// ===================================================================== klucz odzyskiwania firmy
fn apply_org_key(st: &AppState, u: &mut Unlocked, key_text: &str, key_id: &str) -> R<()> {
    ensure_keyring(st, u)?;
    u.keyring.lock().unwrap().as_mut().ok_or(LOCKED)?.set_org_key(key_text).map_err(err)?;
    u.vault.settings.insert(ORG_PIN_KEY.into(), json!(key_id));
    st.persist(u);
    Ok(())
}

/// Klucz odzyskiwania firmy z polityki serwera → klucz dostępu w sejfie (odcisk zapamiętany w sejfie).
/// Zwraca: null (bez zmian), {removed}, {added, key_id} albo {confirm: {old, new, key}} – zmiana klucza
/// może oznaczać przejęcie serwera, więc decyduje użytkownik (`org_key_accept`).
#[tauri::command]
pub fn org_sync(state: State<'_, Arc<AppState>>) -> R<Value> {
    let pol = state.policy();
    let key_text = pol.get("recovery_public_key").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    if !u.is_server() {
        return Ok(Value::Null);
    }
    let current = u.keyring.lock().unwrap().as_ref().and_then(|r| r.org_key_id());
    if key_text.is_empty() {
        if current.is_some() {
            // firma wyłączyła odzyskiwanie – stary klucz przestaje działać dla nowych wersji
            u.keyring.lock().unwrap().as_mut().map(|r| r.remove_org_key());
            state.persist(u);
            return Ok(json!({"removed": true}));
        }
        return Ok(Value::Null);
    }
    let Ok(raw) = org::parse_org_public_key(&key_text) else { return Ok(Value::Null) };
    let key_id = org::org_key_id(&raw);
    if current.as_deref() == Some(key_id.as_str()) {
        return Ok(Value::Null);
    }
    match u.vault.settings.get(ORG_PIN_KEY).and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(pinned) if pinned != key_id => Ok(json!({"confirm": {"old": pinned, "new": key_id, "key": key_text}})),
        _ => {
            apply_org_key(&state, u, &key_text, &key_id)?;
            Ok(json!({"added": true, "key_id": key_id}))
        }
    }
}

#[tauri::command]
pub fn org_key_accept(state: State<'_, Arc<AppState>>, key: String) -> R<()> {
    let raw = org::parse_org_public_key(&key).map_err(err)?;
    let key_id = org::org_key_id(&raw);
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    apply_org_key(&state, u, &key, &key_id)
}

// ===================================================================== nadzór blokady
#[cfg(windows)]
fn is_session_locked() -> bool {
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop, SwitchDesktop, DESKTOP_SWITCHDESKTOP};
    unsafe {
        let desk = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP);
        if desk.is_null() {
            return true;
        }
        let locked = SwitchDesktop(desk) == 0;
        CloseDesktop(desk);
        locked
    }
}

#[cfg(not(windows))]
fn is_session_locked() -> bool {
    false
}

/// Co 5 s: Win+L / ekran blokady zamyka sejf razem z komputerem; dłuższa przerwa w tykaniu oznacza
/// uśpienie lub hibernację – wtedy też blokada (o ile automatyczna blokada nie jest wyłączona).
pub fn start_watchdog(st: Arc<AppState>) {
    std::thread::Builder::new()
        .name("lock-watchdog".into())
        .spawn(move || {
            let mut last = Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let now = Instant::now();
                let slept = now.duration_since(last) > Duration::from_secs(60);
                last = now;
                let pol = st.policy();
                let decision = {
                    let guard = st.unlocked.lock().unwrap();
                    guard.as_ref().map(|u| {
                        let on_session = u.vault.settings.get("lock_on_session_lock").and_then(Value::as_bool).unwrap_or(true);
                        let user = u.vault.settings.get("auto_lock_minutes").and_then(Value::as_i64).unwrap_or(5);
                        let minutes = policy::effective_auto_lock(user, &pol);
                        (on_session, minutes)
                    })
                };
                let Some((on_session, minutes)) = decision else { continue };
                let reason = if on_session && is_session_locked() {
                    Some("session")
                } else if slept && minutes > 0 {
                    Some("sleep")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    lock_now(&st);
                    emit("locked", json!(reason));
                }
            }
        })
        .expect("wątek nadzoru blokady");
}
