use thiserror::Error;

/// Błędy rdzenia. Treść komunikatu jest gotowa do pokazania użytkownikowi (po polsku, jak w wersji 2.x).
#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Crypto(String),
    /// Nagłówek pliku uszkodzony lub zmodyfikowany (wykryte przed liczeniem Argon2).
    #[error("{0}")]
    InvalidHeader(String),
    /// Złe hasło / klucz / kod albo plik zmodyfikowany (tag AES-GCM się nie zgadza).
    #[error("{0}")]
    InvalidPassword(String),
    /// Sejf wymaga YubiKey, a klucza nie ma lub nie odpowiedział.
    #[error("{0}")]
    YubiKeyRequired(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn crypto(msg: &str) -> Error {
    Error::Crypto(msg.to_string())
}

pub(crate) fn header(msg: &str) -> Error {
    Error::InvalidHeader(msg.to_string())
}

pub(crate) fn password(msg: &str) -> Error {
    Error::InvalidPassword(msg.to_string())
}
