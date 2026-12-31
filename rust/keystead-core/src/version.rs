//! Wersja, autor i zgodność z serwerem (odpowiednik `core/version.py`).
//!
//! Linia produktu to dwie pierwsze liczby wersji: aplikacja i serwer z tej samej linii mają te same funkcje.
//! Wersja 3 (Rust) mówi tym samym protokołem co 2.3, więc zgodność liczymy względem `SERVER_LINE`,
//! a nie numeru aplikacji.

pub const APP_NAME: &str = "KeyStead Manager";
pub const AUTHOR: &str = "Łukasz Kubieniec";
pub const AUTHOR_GITHUB: &str = "https://github.com/facior";
pub const APP_REPOSITORY_URL: &str = crate::emergency_card::APP_REPOSITORY_URL;
pub const SERVER_REPOSITORY_URL: &str = "https://github.com/facior/KeyStead-Manager";

/// Linia serwera, którą obsługuje ta wersja aplikacji (protokół synchronizacji, polityka, klucz firmy).
pub const SERVER_LINE: (u32, u32) = (2, 3);

/// (2, 3) z „2.3.1” albo „2.3.0-rc1”; nieczytelna wersja → (0, 0).
pub fn product_line(version: &str) -> (u32, u32) {
    let mut parts = version.trim().split(['.', '-', '+']);
    match (parts.next().and_then(|p| p.parse().ok()), parts.next().and_then(|p| p.parse().ok())) {
        (Some(major), Some(minor)) => (major, minor),
        _ => (0, 0),
    }
}

/// "ok" | "server_older" (serwer wymaga aktualizacji) | "app_older" (aplikacja wymaga aktualizacji) | "unknown".
pub fn server_compatibility(server_version: &str) -> &'static str {
    if server_version.trim().is_empty() {
        return "unknown";
    }
    let server = product_line(server_version);
    if server == (0, 0) {
        "unknown"
    } else if server < SERVER_LINE {
        "server_older"
    } else if server > SERVER_LINE {
        "app_older"
    } else {
        "ok"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        assert_eq!(product_line("2.3.1"), (2, 3));
        assert_eq!(product_line("3.0.0-alpha.1"), (3, 0));
        assert_eq!(product_line("2.10"), (2, 10));
        assert_eq!(product_line("dev"), (0, 0));
    }

    #[test]
    fn compatibility_against_supported_server_line() {
        assert_eq!(server_compatibility("2.3.0"), "ok");
        assert_eq!(server_compatibility("2.3.7"), "ok");
        assert_eq!(server_compatibility("2.2.9"), "server_older");
        assert_eq!(server_compatibility("2.10.0"), "app_older");
        assert_eq!(server_compatibility(""), "unknown");
        assert_eq!(server_compatibility("?"), "unknown");
    }
}
