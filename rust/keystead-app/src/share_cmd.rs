//! Wtyczka „Bezpieczny link do hasła”: jednorazowy, zaszyfrowany w aplikacji link dla kogoś spoza KeyStead.
//! Link przechowuje serwer KeyStead – lokalny sejf (sam plik) linku wysłać nie może.

use std::sync::Arc;

use keystead_core::secure_send;
use keystead_sync::client::RemoteVaultClient;
use keystead_sync::profile::ServerProfile;
use serde_json::{json, Map, Value};
use tauri::State;

use crate::commands::{blocking, mutate, with_vault, R};
use crate::state::AppState;

const NO_SERVER: &str = "Bezpieczny link wymaga serwera KeyStead – to on przechowuje zaszyfrowany link, dopóki odbiorca go nie otworzy.\n\nTen sejf jest plikiem na tym komputerze, więc linku nie da się z niego wysłać. Pozostałe wtyczki działają normalnie.";

fn profile(state: &AppState) -> R<ServerProfile> {
    with_vault(state, |u| {
        if !state.plugin_on(&u.vault.settings, "secure_send") {
            return Err("Wtyczka „Bezpieczny link do hasła” jest wyłączona.".into());
        }
        let session = u.sync().ok_or(NO_SERVER)?;
        let p = session.lock().unwrap().profile.clone();
        Ok(p)
    })
}

fn client(p: &ServerProfile) -> R<RemoteVaultClient> {
    RemoteVaultClient::new(&p.url, &p.token, &p.ca_file, &crate::commands::language()).map_err(|e| e.to_string())
}

/// Czy ten sejf może wysyłać linki (jest na serwerze).
#[tauri::command]
pub fn share_available(state: State<'_, Arc<AppState>>) -> bool {
    profile(&state).is_ok()
}

#[tauri::command]
pub async fn share_create(state: State<'_, Arc<AppState>>, id: String, include: Map<String, Value>, hours: u32, password: String) -> R<Value> {
    let p = profile(&state)?;
    if !secure_send::EXPIRY_CHOICES.iter().any(|(h, _)| *h == hours) {
        return Err("Nieprawidłowy czas ważności linku.".into());
    }
    let (payload, title) = with_vault(&state, |u| {
        let e = u.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        Ok((secure_send::payload_from_entry(e, &include), e.title.clone()))
    })?;
    if !["username", "password", "notes", "url"].iter().any(|k| payload.contains_key(*k)) {
        return Err("Zaznacz, co wysłać.".into());
    }
    let has_password = !password.is_empty();
    let p2 = p.clone();
    let (sealed, info) = blocking(move || {
        let sealed = secure_send::seal(&payload, &password);
        let info = client(&p2)?.create_share(&sealed.ciphertext, &sealed.iv, &sealed.proof, hours, has_password).map_err(|e| e.to_string())?;
        Ok((sealed, info))
    })
    .await?;
    let share_id = info.get("id").and_then(Value::as_str).ok_or("Serwer nie zwrócił identyfikatora linku.")?.to_string();
    let public = info.get("public_url").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let url = secure_send::link(public.as_deref().unwrap_or(&p.url), &share_id, &sealed.link_key);
    mutate(&state, |v| {
        secure_send::remember_sent(&mut v.settings, &info, &title);
        Ok(())
    })?;
    Ok(json!({"url": url, "public": public.is_some(), "server": p.url}))
}

/// Wysłane linki (z sejfu) ze stanem z serwera; `state` = "unknown", gdy serwer nie odpowiedział.
#[tauri::command]
pub async fn share_list(state: State<'_, Arc<AppState>>) -> R<Vec<Value>> {
    let p = profile(&state)?;
    let sent = with_vault(&state, |u| Ok(secure_send::sent_list(&u.vault.settings)))?;
    let states: Option<Vec<Value>> = blocking(move || Ok(client(&p).ok().and_then(|c| c.list_shares().ok()))).await?;
    Ok(sent
        .into_iter()
        .take(8)
        .map(|mut s| {
            let st = match &states {
                None => "unknown".to_string(),
                Some(list) => list
                    .iter()
                    .find(|i| i.get("id") == s.get("id"))
                    .and_then(|i| i.get("state").and_then(Value::as_str))
                    .unwrap_or("expired")
                    .to_string(),
            };
            s["state"] = json!(st);
            s
        })
        .collect())
}

#[tauri::command]
pub async fn share_revoke(state: State<'_, Arc<AppState>>, id: String) -> R<bool> {
    let p = profile(&state)?;
    blocking(move || client(&p)?.revoke_share(&id).map_err(|e| e.to_string())).await
}

/// Link zawiera klucz – schowek czyszczony po 5 minutach.
#[tauri::command]
pub fn share_copy_link(url: String) -> R<()> {
    if crate::clipboard::copy_secret(&url, 300) { Ok(()) } else { Err("Schowek jest zajęty przez inny program – spróbuj ponownie.".into()) }
}
