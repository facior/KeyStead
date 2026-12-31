//! Wtyczka „Udostępnianie domownikom”: wizytówka, domownicy, wysyłanie i odbieranie paczek z wpisami.
//! Teksty paczek i wizytówek przychodzą z interfejsu (schowek, plik, kod QR) – tutaj jest kryptografia i sejf.

use std::sync::Arc;

use keystead_core::family_share as fs;
use keystead_core::qr;
use serde_json::{json, Value};
use tauri::State;

use crate::commands::{mutate, with_vault, R};
use crate::state::AppState;

const QR_LIMIT: usize = 2000;

fn require(state: &AppState) -> R<()> {
    with_vault(state, |u| {
        if state.plugin_on(&u.vault.settings, "family_share") { Ok(()) } else { Err("Wtyczka „Udostępnianie domownikom” jest wyłączona.".into()) }
    })
}

/// Wizytówka, odcisk i domownicy. Para kluczy powstaje przy pierwszym otwarciu (i od razu trafia do sejfu).
#[tauri::command]
pub fn family_info(state: State<'_, Arc<AppState>>) -> R<Value> {
    require(&state)?;
    let has = with_vault(&state, |u| Ok(u.vault.settings.get(fs::IDENTITY_KEY).and_then(|i| i.get("private")).is_some()))?;
    if !has {
        mutate(&state, |v| {
            let name = v.name.clone();
            fs::identity(&mut v.settings, &name);
            Ok(())
        })?;
    }
    with_vault(&state, |u| {
        let vault_name = u.vault.name.clone();
        let s = &mut u.vault.settings;
        let (public, name) = fs::identity(s, &vault_name);
        let fp = fs::Contact { name: String::new(), public }.fingerprint();
        Ok(json!({
            "name": if name.is_empty() { vault_name.clone() } else { name },
            "fingerprint": fp,
            "card": fs::my_card(s, &vault_name),
            "contacts": fs::contacts(s).iter().map(fs::Contact::to_value).collect::<Vec<_>>(),
        }))
    })
}

#[tauri::command]
pub fn family_set_name(state: State<'_, Arc<AppState>>, name: String) -> R<String> {
    require(&state)?;
    mutate(&state, |v| {
        let n = if name.trim().is_empty() { v.name.clone() } else { name.clone() };
        fs::set_name(&mut v.settings, &n);
        let vault_name = v.name.clone();
        Ok(fs::my_card(&mut v.settings, &vault_name))
    })
}

/// Podgląd wizytówki przed dodaniem: imię, odcisk i czy to własna.
#[tauri::command]
pub fn family_parse_card(state: State<'_, Arc<AppState>>, text: String) -> R<Value> {
    require(&state)?;
    let c = fs::parse_card(&text)?;
    let own = with_vault(&state, |u| Ok(fs::identity(&mut u.vault.settings, "").0 == c.public))?;
    Ok(json!({"name": c.name, "fingerprint": c.fingerprint(), "own": own}))
}

#[tauri::command]
pub fn family_add_contact(state: State<'_, Arc<AppState>>, text: String) -> R<bool> {
    require(&state)?;
    let c = fs::parse_card(&text)?;
    mutate(&state, |v| Ok(fs::add_contact(&mut v.settings, &c)))
}

#[tauri::command]
pub fn family_remove_contact(state: State<'_, Arc<AppState>>, public: String) -> R<()> {
    require(&state)?;
    mutate(&state, |v| {
        fs::remove_contact(&mut v.settings, &public);
        Ok(())
    })
}

/// Podgląd paczki: od kogo, co, czy nadawca jest domownikiem i czy to aktualizacja wpisu.
#[tauri::command]
pub fn family_open_package(state: State<'_, Arc<AppState>>, text: String) -> R<Value> {
    require(&state)?;
    with_vault(&state, |u| {
        let r = fs::open_package(&mut u.vault.settings, &text)?;
        let update = fs::existing_for(&u.vault.settings, &u.vault, &r).is_some();
        let title = r.payload.get("title").and_then(Value::as_str).filter(|t| !t.is_empty()).unwrap_or("Bez tytułu").to_string();
        Ok(json!({
            "title": title, "from": r.sender_name, "known": r.known_sender.as_ref().map(|c| c.name.clone()),
            "fingerprint": fs::Contact { name: String::new(), public: r.sender_public.clone() }.fingerprint(), "update": update,
        }))
    })
}

#[tauri::command]
pub fn family_accept_package(state: State<'_, Arc<AppState>>, text: String) -> R<String> {
    require(&state)?;
    mutate(&state, |v| {
        let r = fs::open_package(&mut v.settings, &text)?;
        Ok(fs::apply_received(v, &r))
    })
}

/// Komu można wysłać wpis (z informacją, czy już był wysłany tej osobie).
#[tauri::command]
pub fn family_recipients(state: State<'_, Arc<AppState>>, id: String) -> R<Vec<Value>> {
    require(&state)?;
    with_vault(&state, |u| {
        let s = &u.vault.settings;
        let sent = fs::shared_with(s, &id);
        Ok(fs::contacts(s)
            .iter()
            .map(|c| {
                let mut v = c.to_value();
                v["sent_before"] = json!(sent.iter().any(|i| i.get("public").and_then(Value::as_str) == Some(&c.public)));
                v
            })
            .collect())
    })
}

/// Paczka z wpisem dla domownika. `qr` = sprawdź, czy zmieści się w kodzie QR (i zwróć jego moduły).
#[tauri::command]
pub fn family_seal(state: State<'_, Arc<AppState>>, id: String, public: String, include_notes: bool, qr: bool) -> R<Value> {
    require(&state)?;
    mutate(&state, |v| {
        let contact = fs::contacts(&v.settings).into_iter().find(|c| c.public == public).ok_or("Nie ma takiego domownika.")?;
        let e = v.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        let payload = fs::entry_payload(e, include_notes);
        let title = e.title.clone();
        let share_id = fs::share_id_for(&v.settings, &id, &contact);
        let sender = v.settings.get(fs::IDENTITY_KEY).and_then(|i| i.get("name")).and_then(Value::as_str).filter(|n| !n.is_empty()).map(str::to_string).unwrap_or_else(|| v.name.clone());
        let package = fs::seal_package(&mut v.settings, &sender, &contact, &payload, &share_id)?;
        let matrix = if qr {
            if package.len() > QR_LIMIT {
                return Err("Ten wpis jest za długi na kod QR – użyj „Kopiuj paczkę” albo pliku (np. bez notatek).".into());
            }
            qr::matrix(&package)
        } else {
            None
        };
        fs::remember_sent(&mut v.settings, &id, &contact, &share_id);
        Ok(json!({"package": package, "name": contact.name, "title": title, "matrix": matrix}))
    })
}

/// Moduły kodu QR dla tekstu (wizytówka – publiczna, nie hasło).
#[tauri::command]
pub fn family_card_qr(state: State<'_, Arc<AppState>>) -> R<Value> {
    require(&state)?;
    let card = with_vault(&state, |u| {
        let n = u.vault.name.clone();
        Ok(fs::my_card(&mut u.vault.settings, &n))
    })?;
    Ok(json!(qr::matrix(&card)))
}

/// Wizytówki i paczki są zaszyfrowane / publiczne – schowek czyszczony po 5 minutach, żeby zdążyć wkleić.
#[tauri::command]
pub fn family_copy(text: String) -> R<()> {
    if crate::clipboard::copy_secret(&text, 300) { Ok(()) } else { Err("Schowek jest zajęty przez inny program – spróbuj ponownie.".into()) }
}

/// Tekst ze schowka, albo z kodu QR na obrazku w schowku (`qr`).
#[tauri::command]
pub fn family_read_clipboard(qr_image: bool) -> R<String> {
    if !qr_image {
        return crate::clipboard::read_text().filter(|t| !t.trim().is_empty()).ok_or("Schowek jest pusty.".into());
    }
    let dib = crate::clipboard::read_image().ok_or("W schowku nie ma obrazka. Zrób zrzut kodu QR klawiszami Win+Shift+S i kliknij ponownie.")?;
    let bmp = qr::dib_to_bmp(&dib).ok_or("Nie udało się odczytać obrazka ze schowka.")?;
    qr::read_codes(&bmp)?
        .into_iter()
        .find(|c| c.starts_with(fs::CONTACT_PREFIX) || c.starts_with(fs::PACKAGE_PREFIX))
        .ok_or("Na obrazku nie ma kodu QR z KeyStead.".into())
}

#[tauri::command]
pub fn family_read_file(path: String) -> R<String> {
    let meta = std::fs::metadata(&path).map_err(|e| format!("Nie można otworzyć pliku: {e}"))?;
    if meta.len() as usize > fs::MAX_PACKAGE_CHARS {
        return Err("Plik jest zbyt duży.".into());
    }
    std::fs::read_to_string(&path).map_err(|e| format!("Nie można odczytać pliku: {e}"))
}

#[tauri::command]
pub fn family_save_file(path: String, text: String) -> R<()> {
    std::fs::write(&path, format!("{text}\n")).map_err(|e| format!("Nie udało się zapisać pliku: {e}"))
}
