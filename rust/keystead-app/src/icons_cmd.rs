//! Ikony stron w interfejsie: ikony z pamięci podręcznej od razu, brakujące pobierane w tle
//! (najwyżej 4 naraz) i wysyłane zdarzeniem „site-icon”. Ustawienie „site_icons” w sejfie
//! (domyślnie włączone), polityka firmy „allow_site_icons” może je wyłączyć.

use crate::commands::{R, LOCKED};
use crate::state::{emit, AppState};
use base64::Engine;
use keystead_core::site_icons::{site_domain, IconCache};
use keystead_sync::site_icons::IconFetcher;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tauri::State;

const WORKERS: usize = 4;

static ENABLED: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static PENDING: Mutex<Option<HashSet<String>>> = Mutex::new(None);

pub fn policy_allows(policy: &Map<String, Value>) -> bool {
    !matches!(policy.get("allow_site_icons"), Some(Value::Bool(false)))
}

fn enabled(settings: &Map<String, Value>, policy: &Map<String, Value>) -> bool {
    policy_allows(policy) && settings.get("site_icons").and_then(Value::as_bool).unwrap_or(true)
}

fn cache() -> IconCache {
    IconCache::new(IconCache::default_dir())
}

fn data_url(path: &std::path::Path) -> Option<String> {
    let png = std::fs::read(path).ok()?;
    Some(format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png)))
}

/// Ikony z pamięci podręcznej dla podanych domen; brakujące i stare trafiają do kolejki pobierania.
#[tauri::command]
pub fn site_icons(state: State<'_, Arc<AppState>>, domains: Vec<String>) -> R<HashMap<String, String>> {
    let on = {
        let guard = state.unlocked.lock().unwrap();
        let u = guard.as_ref().ok_or(LOCKED)?;
        enabled(&u.vault.settings, &state.policy())
    };
    ENABLED.store(on, Ordering::SeqCst);
    let mut out = HashMap::new();
    if !on {
        return Ok(out);
    }
    let cache = cache();
    let mut queued = false;
    for domain in domains.into_iter().collect::<HashSet<_>>() {
        // Tylko domeny w postaci, jaką daje site_domain – nic innego nie trafia do sieci.
        if site_domain(&domain).as_deref() != Some(domain.as_str()) {
            continue;
        }
        if let Some(url) = cache.cached_path(&domain).and_then(|p| data_url(&p)) {
            out.insert(domain.clone(), url);
        }
        if cache.needs_fetch(&domain) {
            let mut pending = PENDING.lock().unwrap();
            if pending.get_or_insert_with(HashSet::new).insert(domain.clone()) {
                QUEUE.lock().unwrap().push_back(domain);
                queued = true;
            }
        }
    }
    if queued {
        spawn_workers();
    }
    Ok(out)
}

fn spawn_workers() {
    while RUNNING.load(Ordering::SeqCst) < WORKERS && !QUEUE.lock().unwrap().is_empty() {
        RUNNING.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(|| {
            let fetcher = IconFetcher::new();
            let cache = cache();
            loop {
                let next = QUEUE.lock().unwrap().pop_front();
                let Some(domain) = next else { break };
                if ENABLED.load(Ordering::SeqCst) {
                    if let Some(f) = &fetcher {
                        let data = f.fetch(&cache, &domain).and_then(|p| data_url(&p));
                        if ENABLED.load(Ordering::SeqCst) {
                            emit("site-icon", json!({ "domain": domain, "data": data }));
                        }
                    }
                }
                if let Some(p) = PENDING.lock().unwrap().as_mut() {
                    p.remove(&domain);
                }
            }
            RUNNING.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Blokada sejfu: porzucamy kolejkę (lista domen to też informacja o kontach).
pub fn stop() {
    ENABLED.store(false, Ordering::SeqCst);
    QUEUE.lock().unwrap().clear();
    *PENDING.lock().unwrap() = None;
}

#[tauri::command]
pub fn site_icons_setting(state: State<'_, Arc<AppState>>) -> R<Value> {
    let guard = state.unlocked.lock().unwrap();
    let u = guard.as_ref().ok_or(LOCKED)?;
    let policy = state.policy();
    Ok(json!({
        "enabled": u.vault.settings.get("site_icons").and_then(Value::as_bool).unwrap_or(true),
        "blocked": !policy_allows(&policy),
    }))
}

#[tauri::command]
pub fn set_site_icons(state: State<'_, Arc<AppState>>, enabled: bool) -> R<()> {
    let mut guard = state.unlocked.lock().unwrap();
    let u = guard.as_mut().ok_or(LOCKED)?;
    u.vault.settings.insert("site_icons".into(), json!(enabled));
    if !enabled {
        stop();
    }
    state.persist(u);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_and_policy() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert!(enabled(&m(json!({})), &m(json!({}))));
        assert!(!enabled(&m(json!({"site_icons": false})), &m(json!({}))));
        assert!(!enabled(&m(json!({"site_icons": true})), &m(json!({"allow_site_icons": false}))));
        assert!(enabled(&m(json!({})), &m(json!({"allow_site_icons": true}))));
    }
}
