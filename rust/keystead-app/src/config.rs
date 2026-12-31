//! Ustawienia aplikacji poza sejfem, wspólne z wersją 2.x: ostatnie sejfy i opcje generatora.

use keystead_core::generator::GeneratorOptions;
use keystead_core::paths;
use keystead_sync::profile::{read_config, update_config};

use std::path::PathBuf;

const MAX_RECENT: usize = 8;

pub fn recent_vaults() -> Vec<String> {
    std::fs::read(paths::recent_vaults_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|p| PathBuf::from(p).exists())
        .collect()
}

pub fn add_recent_vault(path: &str) {
    let mut list = recent_vaults();
    list.retain(|p| p != path);
    list.insert(0, path.to_string());
    list.truncate(MAX_RECENT);
    let _ = std::fs::create_dir_all(paths::app_dir());
    let _ = std::fs::write(paths::recent_vaults_file(), serde_json::to_vec(&list).unwrap_or_default());
}

pub fn remove_recent_vault(path: &str) {
    let mut list = recent_vaults();
    list.retain(|p| p != path);
    let _ = std::fs::write(paths::recent_vaults_file(), serde_json::to_vec(&list).unwrap_or_default());
}

pub fn load_generator_options() -> GeneratorOptions {
    read_config(&paths::config_file())
        .ok()
        .and_then(|c| c.get("generator").cloned())
        .map(|v| GeneratorOptions::from_value(&v))
        .unwrap_or_default()
}

/// `false`, gdy pliku ustawień nie da się odczytać (np. zablokowany) – wtedy nie jest nadpisywany.
pub fn save_generator_options(opts: &GeneratorOptions) -> bool {
    update_config(&paths::config_file(), |c| {
        c.insert("generator".into(), opts.to_value());
    })
    .is_ok()
}


/// Kreator pierwszego uruchomienia był już pokazany (klucz `first_run_completed`, wspólny z wersją 2.x).
pub fn first_run_completed_in(path: &std::path::Path) -> bool {
    read_config(path).ok().and_then(|c| c.get("first_run_completed").and_then(serde_json::Value::as_bool)).unwrap_or(false)
}

pub fn mark_first_run_completed_in(path: &std::path::Path) {
    let _ = update_config(path, |c| {
        c.insert("first_run_completed".into(), serde_json::Value::Bool(true));
    });
}

pub fn first_run_completed() -> bool {
    first_run_completed_in(&paths::config_file())
}

pub fn mark_first_run_completed() {
    mark_first_run_completed_in(&paths::config_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_flag_matches_version_2_and_keeps_other_keys() {
        let dir = std::env::temp_dir().join(format!("ks-first-run-{}", std::process::id()));
        let path = dir.join("config.json");
        assert!(!first_run_completed_in(&path), "brak pliku = pierwsze uruchomienie");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, r#"{"generator": {"length": 20}}"#).unwrap();
        assert!(!first_run_completed_in(&path));
        mark_first_run_completed_in(&path);
        assert!(first_run_completed_in(&path));
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["first_run_completed"], serde_json::json!(true));
        assert_eq!(v["generator"]["length"], 20);
        std::fs::remove_dir_all(dir).ok();
    }
}
