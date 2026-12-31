//! Rdzeń KeyStead: formaty plików sejfu (v1/v2), kryptografia, klucze dostępu i model danych.
//! Pliki są zgodne bajt w bajt z aplikacją KeyStead 2.x napisaną w Pythonie.

pub mod address_bar;
pub mod app_update;
pub mod attachments;
pub mod audit;
pub mod autotype;
pub mod crypto;
pub mod domino;
pub mod emergency_card;
pub mod error;
pub mod connect;
pub mod expiry;
pub mod family_share;
pub mod generator;
pub mod i18n;
pub mod keyring;
pub mod org;
pub mod paths;
pub mod phone_handoff;
pub mod plugins;
pub mod policy;
pub mod qr;
pub mod quick_unlock;
pub mod recovery;
pub mod rescue;
pub mod secret_store;
pub mod secure_send;
pub mod site_icons;
pub mod sshsig;
pub mod ssh_agent;
pub mod ssh_keys;
pub mod storage;
pub mod templates;
pub mod totp;
pub mod vault;
pub mod version;
pub mod yubikey;

pub(crate) mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};

    pub fn e(data: &[u8]) -> String {
        STANDARD.encode(data)
    }

    /// Jak `base64.b64decode(..., validate=True)` w Pythonie: tylko poprawny alfabet i dopełnienie.
    pub fn d(text: &str) -> Option<Vec<u8>> {
        STANDARD.decode(text.as_bytes()).ok()
    }
}
