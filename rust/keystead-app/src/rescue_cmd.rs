//! Centrum ratunkowe – port `ui/rescue_view.py`: mapa domina kont i kreator „Ktoś przejął moje konto!”.
//!
//! Nowe hasło z kreatora zostaje w pamięci aplikacji (nie trafia do interfejsu): „Wygeneruj i skopiuj” kładzie je
//! do schowka, „Zapisz we wpisie” zmienia hasło wpisu (stare idzie do historii). Blokada sejfu je czyści.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use keystead_core::audit::Watchtower;
use keystead_core::generator::{generate_from_options, GeneratorOptions};
use keystead_core::vault::{EntryUpdate, VaultEntry};
use keystead_core::{domino, rescue};
use serde_json::{json, Value};
use tauri::State;
use zeroize::Zeroizing;

use crate::commands::{copy_text, mutate, with_vault, R};
use crate::security::quick_target;
use crate::state::{AppState, Unlocked};

static NEW_PASSWORD: Mutex<Option<(String, Zeroizing<String>)>> = Mutex::new(None);

pub fn clear() {
    *NEW_PASSWORD.lock().unwrap() = None;
}

fn breached(u: &Unlocked) -> HashSet<String> {
    quick_target(u).map(|t| Watchtower::new(&t).known_breached().into_iter().collect()).unwrap_or_default()
}

fn entries(u: &Unlocked) -> Vec<&VaultEntry> {
    u.vault.entries.values().collect()
}

fn brief(e: &VaultEntry) -> Value {
    json!({"id": e.id, "title": e.title, "importance": domino::importance(e), "label": domino::importance(e).map(domino::importance_label),
           "change_url": domino::change_password_url(e)})
}

#[tauri::command]
pub fn rescue_domino(state: State<'_, Arc<AppState>>) -> R<Value> {
    with_vault(&state, |u| {
        let all = entries(u);
        let keys = domino::analyze(all.iter().copied(), &breached(u));
        let find = |id: &str| all.iter().find(|e| e.id == id).copied();
        let list: Vec<Value> = keys.iter().map(|k| {
            let mut deps: Vec<&VaultEntry> = k.dependents.iter().filter_map(|id| find(id)).collect();
            deps.sort_by_key(|e| (domino::importance(e).is_none(), domino::importance(e).unwrap_or(""), e.title.to_lowercase()));
            let mut important: Vec<(&str, usize)> = k.important.iter().map(|(kind, n)| (domino::importance_label(kind), *n)).collect();
            important.sort_by(|a, b| b.1.cmp(&a.1));
            let twofa = domino::security_pages(k.provider_host()).1;
            json!({
                "email": k.email,
                "mailbox": k.mailbox.as_deref().and_then(find).map(|b| json!({"id": b.id, "title": b.title})),
                "dependents": deps.iter().map(|e| brief(e)).collect::<Vec<_>>(),
                "important": important,
                "problems": k.problems,
                "risk": k.risk,
                "enable_2fa_url": if k.problems.contains(&domino::PROBLEM_NO_2FA) { twofa } else { "" },
            })
        }).collect();
        let without = all.iter().filter(|e| domino::entry_emails(e).is_empty() && !e.username.is_empty()).count();
        Ok(json!({"keys": list, "without_email": without}))
    })
}

#[tauri::command]
pub fn rescue_steps(state: State<'_, Arc<AppState>>, id: String) -> R<Value> {
    with_vault(&state, |u| {
        let all = entries(u);
        let entry = u.vault.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        let keys = domino::analyze(all.iter().copied(), &breached(u));
        let warning = domino::mailbox_key(entry, &keys).filter(|k| !k.dependents.is_empty()).map(|k| k.dependents.len());
        let find = |id: &str| all.iter().find(|e| e.id == id).copied();
        let steps: Vec<Value> = rescue::build_steps(entry, &all, &keys).iter().map(|s| json!({
            "id": s.id, "title": s.title, "text": s.text, "kind": s.kind,
            "links": s.links.iter().map(|(l, url)| json!({"label": l, "url": url})).collect::<Vec<_>>(),
            "entries": s.entries.iter().filter_map(|id| find(id)).map(brief).collect::<Vec<_>>(),
        })).collect();
        let p = rescue::progress(&u.vault.settings, &id);
        let cases: Vec<Value> = rescue::open_cases(&u.vault.settings).iter().filter(|c| **c != id).filter_map(|c| find(c))
            .map(|e| json!({"id": e.id, "title": e.title})).collect();
        Ok(json!({"entry": {"id": entry.id, "title": entry.title}, "dependents_warning": warning, "steps": steps,
                  "done": p.done, "entries_done": p.entries_done, "open_cases": cases}))
    })
}

/// Wpisy do wyboru i rozpoczęte wcześniej przypadki.
#[tauri::command]
pub fn rescue_cases(state: State<'_, Arc<AppState>>) -> R<Value> {
    with_vault(&state, |u| {
        let mut list: Vec<&VaultEntry> = entries(u);
        list.sort_by_key(|e| e.title.to_lowercase());
        let cases: Vec<Value> = rescue::open_cases(&u.vault.settings).iter().filter_map(|c| u.vault.get_entry(c))
            .map(|e| json!({"id": e.id, "title": e.title})).collect();
        Ok(json!({"entries": list.iter().map(|e| json!({"id": e.id, "title": e.title, "username": e.username})).collect::<Vec<_>>(),
                  "open_cases": cases}))
    })
}

#[tauri::command]
pub fn rescue_set_done(state: State<'_, Arc<AppState>>, id: String, item: String, done: bool, sub: Option<String>) -> R<()> {
    mutate(&state, |v| {
        v.get_entry(&id).ok_or("Nie ma takiego wpisu.")?;
        rescue::set_done(&mut v.settings, &id, &item, done, sub.as_deref().unwrap_or("done"));
        Ok(())
    })
}

#[tauri::command]
pub fn rescue_finish(state: State<'_, Arc<AppState>>, id: String) -> R<()> {
    clear();
    mutate(&state, |v| {
        rescue::clear(&mut v.settings, &id);
        Ok(())
    })
}

/// Nowe hasło (20 znaków, bez znaków mylących) do schowka; zostaje w pamięci do zapisu we wpisie.
#[tauri::command]
pub fn rescue_generate(state: State<'_, Arc<AppState>>, id: String) -> R<u64> {
    with_vault(&state, |u| u.vault.get_entry(&id).map(|_| ()).ok_or_else(|| "Nie ma takiego wpisu.".to_string()))?;
    let opts = GeneratorOptions { length: 20, avoid_ambiguous: true, ..GeneratorOptions::default() };
    let pw = Zeroizing::new(generate_from_options(&opts).map_err(|_| "Nie udało się wygenerować hasła.".to_string())?);
    let seconds = copy_text(state, pw.to_string(), Some(true))?;
    *NEW_PASSWORD.lock().unwrap() = Some((id, pw));
    Ok(seconds)
}

#[tauri::command]
pub fn rescue_save_password(state: State<'_, Arc<AppState>>, id: String) -> R<()> {
    let pending = NEW_PASSWORD.lock().unwrap().take();
    let Some((for_id, pw)) = pending.filter(|(i, _)| *i == id) else {
        return Err("Najpierw wygeneruj nowe hasło.".into());
    };
    mutate(&state, |v| {
        let e = v.get_entry_mut(&for_id).ok_or("Nie ma takiego wpisu.")?;
        e.update(EntryUpdate { password: Some(pw.to_string()), ..Default::default() }); // stare hasło trafia do historii
        rescue::set_done(&mut v.settings, &for_id, "password", true, "done");
        Ok(())
    })
}
