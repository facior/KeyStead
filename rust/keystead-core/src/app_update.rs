//! Aktualizacje aplikacji – logika bez sieci (zgodna z `core/app_update.py` z 2.x).
//!
//! Wydania są publikowane w repozytorium facior/KeyStead z tagiem `vX.Y.Z`. Instalator jest uruchamiany
//! WYŁĄCZNIE wtedy, gdy plik SHA256SUMS ma poprawny podpis kluczem wydawcy, a suma SHA-256 pobranego
//! instalatora zgadza się z podpisaną listą. Pobieranie jest w `keystead_sync::app_update`.

use crate::{i18n, sshsig};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;

pub const REPOSITORY: &str = "facior/KeyStead";
pub const TAG_PREFIX: &str = "v";
pub const SIGNING_NAMESPACE: &str = "keystead-release";
pub const RELEASE_PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHg3QpcnJ86n0K1IsosYMDNlj7blzcbjdeRdrAOPcLCr KeyStead release signing";
pub const MAX_INSTALLER_BYTES: u64 = 300 * 1024 * 1024;
pub const MAX_SUMS_BYTES: usize = 64 * 1024;
pub const CHECK_INTERVAL_HOURS: u64 = 12;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UpdateError(pub String);

impl UpdateError {
    pub fn new(text: &str, kw: &[(&str, &str)]) -> Self {
        UpdateError(i18n::tf(text, kw))
    }
}

/// Wersja `X.Y.Z` z opcjonalnym przyrostkiem wydania testowego (`3.0.0-alpha.1` < `3.0.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub numbers: (u64, u64, u64),
    pub pre: Option<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let (core, pre) = match text.split_once('-') {
            Some((c, p)) if !p.is_empty() && p.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '.') => (c, Some(p.to_string())),
            Some(_) => return None,
            None => (text, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 || !parts.iter().all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit())) {
            return None;
        }
        let n = |i: usize| parts[i].parse::<u64>().unwrap();
        Some(Version { numbers: (n(0), n(1), n(2)), pre })
    }

    /// Tylko pełne wydanie `X.Y.Z` (tak jak w 2.x – tagi wydań testowych nie są oferowane).
    pub fn parse_release(text: &str) -> Option<Self> {
        Self::parse(text).filter(|v| v.pre.is_none())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(a), Some(b)) => a.cmp(b),
        })
    }
}

pub struct AssetNames {
    pub setup: String,
    pub portable: String,
    pub sums: String,
    pub sig: String,
}

pub fn asset_names(version: &str) -> AssetNames {
    AssetNames {
        setup: format!("KeyStead-Manager-Setup-{version}.exe"),
        portable: format!("KeyStead-Manager-{version}-portable.zip"),
        sums: "SHA256SUMS".into(),
        sig: "SHA256SUMS.sig".into(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppRelease {
    pub version: String,
    pub page_url: String,
    pub notes: String,
    /// nazwa pliku → adres pobierania
    pub assets: BTreeMap<String, String>,
}

impl AppRelease {
    pub fn to_json(&self) -> Value {
        serde_json::json!({"version": self.version, "page_url": self.page_url, "notes": self.notes})
    }
}

/// Najwyższe wydanie z listy GitHuba (bez szkiców, wydań testowych i nietypowych tagów).
pub fn latest_release(releases: &Value) -> Option<AppRelease> {
    let mut best: Option<(Version, AppRelease)> = None;
    for rel in releases.as_array()? {
        let tag = rel.get("tag_name").and_then(Value::as_str).unwrap_or("");
        let flag = |k: &str| rel.get(k).and_then(Value::as_bool).unwrap_or(false);
        if flag("draft") || flag("prerelease") || !tag.starts_with(TAG_PREFIX) {
            continue;
        }
        let ver_text = &tag[TAG_PREFIX.len()..];
        let Some(ver) = Version::parse_release(ver_text) else { continue };
        if best.as_ref().is_some_and(|(b, _)| *b >= ver) {
            continue;
        }
        let text = |k: &str| rel.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let assets = rel
            .get("assets")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|a| Some((a.get("name")?.as_str()?.to_string(), a.get("browser_download_url")?.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        best = Some((ver, AppRelease { version: ver_text.to_string(), page_url: text("html_url"), notes: text("body"), assets }));
    }
    best.map(|(_, r)| r)
}

/// Czy wydanie `release` jest nowsze od działającej wersji (`3.0.0` jest nowsze od `3.0.0-alpha.1`).
pub fn is_newer(release: &str, current: &str) -> bool {
    let zero = Version { numbers: (0, 0, 0), pre: None };
    match Version::parse_release(release) {
        Some(r) => r > Version::parse(current).unwrap_or(zero),
        None => false,
    }
}

/// Link „Co nowego / Pobierz” tylko do strony wydań w repozytorium aplikacji (nie z niepodpisanych danych).
pub fn safe_page_url(url: &str, repository: &str) -> String {
    let prefix = format!("https://github.com/{repository}/releases/");
    let plain = !url.is_empty() && url.chars().all(|c| c.is_alphanumeric() || c == '_' || ":/.-".contains(c));
    if url.starts_with(&prefix) && plain && url.is_ascii() {
        url.to_string()
    } else {
        format!("https://github.com/{repository}/releases/latest")
    }
}

/// Suma SHA-256 pliku `filename` z listy SHA256SUMS (`<hash>  <nazwa>` lub `<hash> *<nazwa>`).
pub fn expected_hash(sums: &[u8], filename: &str) -> Result<String, UpdateError> {
    for line in String::from_utf8_lossy(sums).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[1].trim_start_matches('*') == filename {
            let hash = parts[0].to_ascii_lowercase();
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(hash);
            }
        }
    }
    Err(UpdateError::new("Podpisana lista nie zawiera instalatora.", &[]))
}

pub fn verify_sums(sums: &[u8], sig: &[u8], public_key: &str) -> Result<(), UpdateError> {
    sshsig::verify(public_key, sums, sig, SIGNING_NAMESPACE)
        .map_err(|e| UpdateError::new("NIEPRAWIDŁOWY PODPIS aktualizacji – instalacja odrzucona ({error}).", &[("error", &e.0)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sshsig::testkit::*;
    use serde_json::json;

    fn gh(tag: &str, draft: bool, prerelease: bool) -> Value {
        json!({"tag_name": tag, "draft": draft, "prerelease": prerelease, "html_url": format!("https://github.com/{REPOSITORY}/releases/tag/{tag}"),
               "body": "", "assets": [{"name": "SHA256SUMS", "browser_download_url": format!("https://dl/{tag}/SHA256SUMS")}]})
    }

    #[test]
    fn embedded_release_key_is_the_server_key() {
        crate::sshsig::parse_public_key(RELEASE_PUBLIC_KEY).unwrap();
        let server = concat!(env!("CARGO_MANIFEST_DIR"), "/../../server/deploy/release-signing.pub");
        if let Ok(line) = std::fs::read_to_string(server) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let ours: Vec<&str> = RELEASE_PUBLIC_KEY.split_whitespace().collect();
            assert_eq!(ours[..2], words[1..3], "jeden klucz wydawcy dla aplikacji i serwera");
        }
    }

    #[test]
    fn versions_order_with_prereleases() {
        let v = |s| Version::parse(s).unwrap();
        assert!(v("1.10.0") > v("1.2.0"));
        assert!(v("3.0.0-alpha.1") < v("3.0.0"));
        assert!(v("3.0.0-alpha.1") < v("3.0.0-alpha.2"));
        assert!(v("3.0.0-alpha.2") < v("3.0.0-beta.1"));
        assert!(v("2.3.0") < v("3.0.0-alpha.1"));
        for bad in ["1.2", "1.2.3.4", "v1.2.3", "1.2.x", "", "1.2.3-", "1.2.3-a b", " 1.2.3"] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        assert!(Version::parse_release("3.0.0-rc.1").is_none());
    }

    #[test]
    fn newer_release_detection() {
        assert!(is_newer("3.0.0", "3.0.0-alpha.1"));
        assert!(is_newer("3.0.1", "3.0.0"));
        assert!(!is_newer("3.0.0", "3.0.0"));
        assert!(!is_newer("2.3.0", "3.0.0-alpha.1"));
        assert!(!is_newer("3.1.0-beta.1", "3.0.0"));
        assert!(is_newer("1.0.0", "nie-wersja"));
    }

    #[test]
    fn picks_highest_release_skipping_drafts_prereleases_and_odd_tags() {
        let list = json!([gh("v1.2.0", false, false), gh("v1.10.0", false, false), gh("nightly", false, false), gh("v2.0.0", false, true),
                          gh("v3.0.0", true, false), gh("vX", false, false), gh("v1.2", false, false), gh("v4.0.0-rc.1", false, false)]);
        let rel = latest_release(&list).unwrap();
        assert_eq!(rel.version, "1.10.0");
        assert_eq!(rel.assets["SHA256SUMS"], "https://dl/v1.10.0/SHA256SUMS");
        assert!(latest_release(&json!([])).is_none());
        assert!(latest_release(&json!({"message": "rate limit"})).is_none());
    }

    #[test]
    fn page_url_restricted_to_release_page() {
        let latest = format!("https://github.com/{REPOSITORY}/releases/latest");
        assert_eq!(safe_page_url(r"\\attacker.example\share\evil.exe", REPOSITORY), latest);
        assert_eq!(safe_page_url("https://github.com/facior/KeyStead/releases/tag/v2\"onload", REPOSITORY), latest);
        assert_eq!(safe_page_url("https://github.com/facior/KeyStead-Evil/releases/x", REPOSITORY), latest);
        let ok = format!("https://github.com/{REPOSITORY}/releases/tag/v2.0.0");
        assert_eq!(safe_page_url(&ok, REPOSITORY), ok);
    }

    #[test]
    fn expected_hash_finds_installer() {
        let h = "AB".repeat(32);
        let sums = format!("{}  other.zip\n{h} *KeyStead-Manager-Setup-3.0.0.exe\n", "cd".repeat(32));
        assert_eq!(expected_hash(sums.as_bytes(), "KeyStead-Manager-Setup-3.0.0.exe").unwrap(), "ab".repeat(32));
        let err = expected_hash(b"abc  keystead-server-1.2.1.tar.gz\n", "KeyStead-Manager-Setup-3.0.0.exe").unwrap_err();
        assert!(err.0.contains("nie zawiera instalatora"), "{err}");
        assert!(expected_hash(b"xyz  KeyStead-Manager-Setup-3.0.0.exe\n", "KeyStead-Manager-Setup-3.0.0.exe").is_err());
    }

    #[test]
    fn sums_signature_checked_with_release_namespace() {
        if ssh_keygen().is_none() {
            return;
        }
        let dir = temp_dir("sums");
        let (key, public) = make_key(&dir, "k");
        let sums = b"00  KeyStead-Manager-Setup-1.0.0.exe\n";
        verify_sums(sums, &sign(&key, sums, SIGNING_NAMESPACE), &public).unwrap();
        let err = verify_sums(sums, &sign(&key, sums, "file"), &public).unwrap_err();
        assert!(err.0.contains("PODPIS"), "{err}");
        assert!(verify_sums(sums, &sign(&key, sums, SIGNING_NAMESPACE), RELEASE_PUBLIC_KEY).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
