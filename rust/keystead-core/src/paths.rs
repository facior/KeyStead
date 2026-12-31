//! Pliki aplikacji w katalogu użytkownika (`~/.keystead`), wspólne z wersją 2.x.

use std::path::PathBuf;

pub fn home_dir() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

pub fn app_dir() -> PathBuf {
    home_dir().join(".keystead")
}

/// Ustawienia aplikacji (profil serwera, generator, Client ID chmur…).
pub fn config_file() -> PathBuf {
    app_dir().join("config.json")
}

pub fn recent_vaults_file() -> PathBuf {
    app_dir().join("recent_vaults.json")
}

/// Lokalne, zaszyfrowane kopie sejfów z serwera synchronizacji.
pub fn cache_dir() -> PathBuf {
    app_dir().join("cache")
}

/// Przypięte certyfikaty serwerów.
pub fn certs_dir() -> PathBuf {
    app_dir().join("certs")
}

pub fn branding_logo_path(server_id: &str) -> PathBuf {
    let safe: String = server_id.chars().filter(|c| c.is_alphanumeric()).take(32).collect();
    let safe = if safe.is_empty() { "serwer".to_string() } else { safe };
    app_dir().join("branding").join(format!("{safe}.png"))
}
