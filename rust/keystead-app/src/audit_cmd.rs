//! Audyt bezpieczeństwa, monitor wycieków w tle, daty ważności haseł i raport dla serwera firmy.

use crate::commands::{blocking, with_vault, LOCKED, R};
use crate::security::quick_target;
use crate::state::{emit, AppState};
use chrono::Utc;
use keystead_core::audit::{self, AuditReport, BreachSource, Watchtower};
use keystead_core::expiry;
use keystead_core::vault::Vault;
use keystead_sync::client::RemoteVaultClient;
use keystead_sync::hibp::Hibp;
use serde_json::{json, Value};
use std::sync::Arc;
use tauri::State;

/// Kopia wpisów do audytu (bez trzymania blokady sejfu podczas zapytań sieciowych).
fn snapshot(st: &AppState) -> R<(Vault, Option<String>)> {
    let guard = st.unlocked.lock().unwrap();
    let u = guard.as_ref().ok_or(LOCKED)?;
    let mut v = Vault::new(&u.vault.name);
    v.entries = u.vault.entries.clone();
    v.settings = u.vault.settings.clone();
    Ok((v, quick_target(u)))
}

fn audit(vault: &Vault, hibp: bool) -> AuditReport {
    let mut source = Hibp::new();
    let src: Option<&mut dyn BreachSource> = if hibp { Some(&mut source) } else { None };
    audit::run_vault_audit(vault, src, Utc::now(), |done, total| {
        emit("audit-progress", json!({"done": done, "total": total}));
    })
}

/// Wysyła zbiorcze liczby na serwer firmy, jeśli firma zbiera raporty (bez danych z sejfu).
fn send_report(st: &AppState, report: &AuditReport, force: bool) {
    let Some(session) = st.unlocked.lock().unwrap().as_ref().and_then(|u| u.sync()) else { return };
    let profile = {
        let s = session.lock().unwrap();
        if !(force && s.policy.get("security_report").and_then(Value::as_bool) == Some(true)) && !s.report_due(24.0) {
            return;
        }
        s.profile.clone()
    };
    let Ok(client) = RemoteVaultClient::new(&profile.url, &profile.token, &profile.ca_file, &crate::commands::language()) else { return };
    if client.send_report(&report.server_summary()).unwrap_or(false) {
        session.lock().unwrap().mark_report_sent();
    }
}

/// Pełny audyt na żądanie (z wyciekami, jeśli `check_hibp`).
#[tauri::command]
pub async fn run_audit(state: State<'_, Arc<AppState>>, check_hibp: bool) -> R<Value> {
    let st = state.inner().clone();
    blocking(move || {
        let (vault, target) = snapshot(&st)?;
        let report = audit(&vault, check_hibp);
        if let Some(t) = target {
            Watchtower::new(&t).record(&report, check_hibp);
        }
        send_report(&st, &report, true);
        let mut out = report.to_value();
        out["expiry"] = if st.plugin_on(&vault.settings, "expiry") { expiry_list(&vault) } else { json!([]) };
        Ok(out)
    })
    .await
}

fn expiry_list(vault: &Vault) -> Value {
    let today = Utc::now().date_naive();
    Value::Array(
        expiry::attention(vault.entries.values(), today)
            .into_iter()
            .map(|(e, s, days)| json!({"entry_id": e.id, "entry_title": e.title, "status": s.as_str(), "days": days}))
            .collect(),
    )
}

/// Monitor w tle (po odblokowaniu i co 3 godziny): plakietka z liczbą problemów i NOWE wycieki.
/// Zwraca `{"ask_consent": true}`, gdy użytkownik jeszcze nie zdecydował o sprawdzaniu wycieków.
#[tauri::command]
pub async fn watch_tick(state: State<'_, Arc<AppState>>, ask: bool) -> R<Value> {
    let st = state.inner().clone();
    blocking(move || {
        let (vault, target) = snapshot(&st)?;
        let Some(target) = target else { return Ok(Value::Null) };
        let consent = audit::consent(&vault.settings);
        if consent.is_none() && ask {
            return Ok(json!({"ask_consent": true}));
        }
        let watch = Watchtower::new(&target);
        let check = consent == Some(true) && watch.breach_check_due();
        let report = audit(&vault, check);
        let new = watch.record(&report, check);
        let known: std::collections::HashSet<String> = watch.known_breached().into_iter().collect();
        let breached = vault.entries.keys().any(|id| known.contains(id));
        if check {
            send_report(&st, &report, false);
        }
        let expiring = if st.plugin_on(&vault.settings, "expiry") {
            expiry::attention(vault.entries.values(), Utc::now().date_naive()).len()
        } else {
            0
        };
        Ok(json!({
            "count": report.attention_count() + expiring,
            "breached": breached,
            "new": new.iter().map(|(_, t)| t).collect::<Vec<_>>(),
        }))
    })
    .await
}

#[tauri::command]
pub fn set_breach_consent(state: State<'_, Arc<AppState>>, agreed: bool) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    u.vault.settings.insert(audit::CONSENT_KEY.into(), json!(agreed));
    state.persist(u);
    Ok(())
}

#[tauri::command]
pub fn breach_consent(state: State<'_, Arc<AppState>>) -> R<Option<bool>> {
    with_vault(&state, |u| Ok(audit::consent(&u.vault.settings)))
}

/// Raport dla firmy raz na dobę (wywoływane kilka sekund po odblokowaniu z serwera).
#[tauri::command]
pub async fn security_report_tick(state: State<'_, Arc<AppState>>) -> R<()> {
    let st = state.inner().clone();
    blocking(move || {
        let due = st.unlocked.lock().unwrap().as_ref().and_then(|u| u.sync()).is_some_and(|s| s.lock().unwrap().report_due(24.0));
        if due {
            let (vault, _) = snapshot(&st)?;
            send_report(&st, &audit(&vault, true), false);
        }
        Ok(())
    })
    .await
}
