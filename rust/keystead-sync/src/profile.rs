//! Zapamiętany profil serwera w `~/.keystead/config.json` (klucz `sync_server`, token chroniony DPAPI) –
//! ten sam format co w wersji 2.x.

use keystead_core::paths;
use keystead_core::secret_store::{protect_secret, unprotect_secret};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServerProfile {
    pub url: String,
    pub token: String,
    pub server_id: String,
    pub device_name: String,
    /// Przypięty certyfikat serwera (samopodpisany / firmowe CA).
    pub ca_file: String,
    pub account_name: String,
    /// Katalog kopii lokalnych – nadpisywany tylko w testach.
    pub cache_dir: Option<PathBuf>,
}

impl ServerProfile {
    /// Lokalna, zaszyfrowana kopia sejfu z serwera (praca offline + źródło kopii zapasowych).
    pub fn cache_path(&self) -> PathBuf {
        let suffix: String = self.server_id.chars().filter(|c| c.is_ascii_alphanumeric()).take(12).collect();
        let suffix = if suffix.is_empty() { "nowy".to_string() } else { suffix };
        self.cache_dir.clone().unwrap_or_else(paths::cache_dir).join(format!("SejfSerwer_{suffix}.vault"))
    }
}

/// Odczyt całego config.json: `Ok(None)` gdy brak pliku lub zła treść, `Err` gdy pliku nie da się odczytać
/// (np. zablokowany) – wtedy nie wolno go nadpisywać.
pub fn read_config(path: &Path) -> std::io::Result<Map<String, Value>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(e),
    }
}

/// Zapis atomowy z zachowaniem pozostałych kluczy.
pub fn update_config(path: &Path, change: impl FnOnce(&mut Map<String, Value>)) -> std::io::Result<()> {
    let mut data = read_config(path)?;
    change(&mut data);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&Value::Object(data))?)?;
    std::fs::rename(tmp, path)
}

pub fn load_profile() -> Option<ServerProfile> {
    let cfg = read_config(&paths::config_file()).ok()?;
    let raw = cfg.get("sync_server")?.as_object()?;
    let s = |k: &str| raw.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    if s("url").is_empty() {
        return None;
    }
    // profil z innego konta/komputera – token trzeba podać ponownie
    let token = unprotect_secret(&s("token")).ok()?;
    Some(ServerProfile {
        url: s("url"),
        token,
        server_id: s("server_id"),
        device_name: s("device_name"),
        ca_file: s("ca_file"),
        account_name: s("account_name"),
        cache_dir: None,
    })
}

pub fn save_profile(p: &ServerProfile) -> std::io::Result<()> {
    let token = protect_secret(&p.token)?;
    update_config(&paths::config_file(), |data| {
        data.insert("sync_server".into(), json!({
            "url": p.url, "token": token, "server_id": p.server_id, "device_name": p.device_name,
            "ca_file": p.ca_file, "account_name": p.account_name,
        }));
    })
}

pub fn delete_profile() -> std::io::Result<()> {
    update_config(&paths::config_file(), |data| {
        data.shift_remove("sync_server");
    })
}
