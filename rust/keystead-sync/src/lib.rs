//! Synchronizacja z KeyStead Server: klient HTTP API, profil serwera, sesja synchronizacji, Tailscale.

pub mod app_update;
pub mod backup;
pub mod client;
pub mod hibp;
pub mod oauth;
pub mod profile;
pub mod session;
pub mod site_icons;
pub mod tailscale;
pub mod tls;

/// Wersja aplikacji wysyłana do serwera (zgodność X.Y z serwerem).
pub const APP_VERSION: &str = "3.0.0";
