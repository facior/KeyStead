//! Import haseł z innych menedżerów (port `importers/*` z 2.x): Bitwarden (JSON/CSV), 1Password (.1pux/CSV),
//! LastPass (CSV), przeglądarki (Chrome/Edge/Firefox CSV) i KeePass (.kdbx 3.1/4.x, XML, CSV).
//! Plik importu to niezaufane dane: pola sprowadzane do tekstu, z limitami długości i liczby wpisów.

pub mod bitwarden;
pub mod browser;
mod csvutil;
pub mod kdbx;
pub mod keepass;
pub mod lastpass;
pub mod onepassword;

use std::collections::HashMap;
use std::path::Path;

use indexmap::IndexMap;
use keystead_core::totp::{parse_otpauth_uri, sanitize_secret};
use keystead_core::vault::{EntryUpdate, Vault, VaultEntry, MAX_FIELD_CHARS};
use serde_json::{json, Value};

pub const MAX_IMPORT_ITEMS: usize = 50_000;
const PLACEHOLDER_TITLES: [&str; 8] = ["", "-", "--", "---", "bez tytułu", "bez nazwy", "untitled", "no name"];

/// Tekst z limitem znaków (jak `str[:limit]` w Pythonie).
pub(crate) fn trunc(s: &str, limit: usize) -> String {
    match s.char_indices().nth(limit) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

/// `as_text` z 2.x dla wartości JSON: napis / liczba → tekst, reszta (bool, null, listy) → "".
pub(crate) fn json_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// `str(value)` z Pythona dla prostych wartości (pola niestandardowe Bitwarden).
pub(crate) fn py_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Klucz TOTP z pola eksportu: link otpauth:// → sekret, inaczej oczyszczony tekst.
pub(crate) fn extract_totp(raw: &str) -> String {
    if raw.starts_with("otpauth://") {
        parse_otpauth_uri(raw).map(|(s, _, _)| s).unwrap_or_else(|| raw.to_string())
    } else {
        sanitize_secret(raw)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportItem {
    pub title: String,
    pub category: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub totp_secret: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub custom_fields: IndexMap<String, String>,
    pub favorite: bool,
}

impl Default for ImportItem {
    fn default() -> Self {
        Self {
            title: String::new(),
            category: "Loginy".into(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            custom_fields: IndexMap::new(),
            favorite: false,
        }
    }
}

impl ImportItem {
    /// Limity jak w konstruktorze 2.x (tytuł 500 znaków, login 1000, hasło 10 000, adres 4000…).
    pub(crate) fn sanitized(mut self) -> Self {
        self.title = trunc(&self.title, 500);
        if self.title.is_empty() {
            self.title = "Bez tytułu".into();
        }
        self.category = trunc(&self.category, 200);
        if self.category.is_empty() {
            self.category = "Loginy".into();
        }
        self.username = trunc(&self.username, 1000);
        self.password = trunc(&self.password, 10_000);
        self.url = trunc(&self.url, 4000);
        self.totp_secret = trunc(&self.totp_secret, 1000);
        self.notes = trunc(&self.notes, MAX_FIELD_CHARS);
        self.tags = self.tags.iter().take(200).map(|t| trunc(t, 100).trim().to_string()).filter(|t| !t.is_empty()).collect();
        self.custom_fields = self
            .custom_fields
            .iter()
            .take(200)
            .map(|(k, v)| (trunc(k, 200), trunc(v, MAX_FIELD_CHARS)))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        self
    }

    pub fn to_vault_entry(&self) -> VaultEntry {
        VaultEntry::from_value(&json!({
            "title": self.title, "category": self.category, "username": self.username, "password": self.password,
            "url": self.url, "totp_secret": self.totp_secret, "notes": self.notes, "tags": self.tags,
            "custom_fields": self.custom_fields, "favorite": self.favorite,
        }))
    }

    pub fn to_value(&self) -> Value {
        json!({"title": self.title, "category": self.category, "username": self.username, "url": self.url,
               "has_password": !self.password.is_empty(), "has_totp": !self.totp_secret.is_empty()})
    }
}

#[derive(Debug, Clone)]
pub struct ImportResult {
    pub source_format: String,
    pub success: bool,
    pub items: Vec<ImportItem>,
    pub errors: Vec<String>,
    pub categories_found: Vec<String>,
}

impl ImportResult {
    pub fn new(format: &str) -> Self {
        Self { source_format: format.into(), success: false, items: Vec::new(), errors: Vec::new(), categories_found: Vec::new() }
    }

    pub fn add_item(&mut self, item: ImportItem) {
        if self.items.len() >= MAX_IMPORT_ITEMS {
            if !self.errors.iter().any(|e| e.contains("limit")) {
                self.add_error(format!(
                    "Plik zawiera więcej niż {MAX_IMPORT_ITEMS} wpisów – zaimportowano tylko pierwsze {MAX_IMPORT_ITEMS} \
                     (limit chroniący przed uszkodzonymi lub złośliwymi plikami)."
                ));
            }
            return;
        }
        let mut item = item.sanitized();
        let (t, u) = tidy_login(&item.title, &item.username, &item.url);
        item.title = t;
        item.username = u;
        if !item.category.is_empty() && !self.categories_found.contains(&item.category) {
            self.categories_found.push(item.category.clone());
        }
        self.items.push(item);
    }

    pub fn add_error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    pub(crate) fn finish(mut self) -> Self {
        self.success = !self.items.is_empty() && self.errors.is_empty();
        self
    }
}

fn host(url: &str) -> String {
    let full = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let h = url::Url::parse(&full).ok().and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_lowercase())).unwrap_or_default();
    h.strip_prefix("www.").map(String::from).unwrap_or(h)
}

/// Porządkuje typowe śmieci z eksportów: login „strona.pl, jan” (domena doklejona do loginu – usuwana tylko,
/// gdy zgadza się z adresem wpisu) oraz tytuł „--” / pusty (zastępowany domeną).
pub fn tidy_login(title: &str, username: &str, url: &str) -> (String, String) {
    let h = host(url);
    let mut username = username.to_string();
    if !h.is_empty() {
        if let Some((prefix, rest)) = site_prefix(&username) {
            let p = host(prefix);
            if !p.is_empty() && (p == h || h.ends_with(&format!(".{p}")) || p.ends_with(&format!(".{h}"))) {
                username = rest.trim().to_string();
            }
        }
    }
    let mut title = title.to_string();
    if PLACEHOLDER_TITLES.contains(&title.trim().to_lowercase().as_str()) && !h.is_empty() {
        title = h;
    }
    (title, username)
}

/// `^([^\s,]+\.[^\s,]+),\s*(\S.*)$`
fn site_prefix(s: &str) -> Option<(&str, &str)> {
    let comma = s.find(',')?;
    let (prefix, rest) = (&s[..comma], &s[comma + 1..]);
    if prefix.is_empty() || prefix.chars().any(char::is_whitespace) {
        return None;
    }
    let dot = prefix.find('.')?;
    if dot == 0 || dot == prefix.len() - 1 {
        return None;
    }
    let rest = rest.trim_start();
    if rest.is_empty() || rest.contains('\n') {
        return None;
    }
    Some((prefix, rest))
}

/// Wpisy sejfu (także w koszu), które `tidy_login` by poprawił: (id, nowy tytuł, nowy login).
pub fn untidy_entries(vault: &Vault) -> Vec<(String, String, String)> {
    vault
        .entries
        .values()
        .chain(vault.trash.values())
        .filter_map(|e| {
            let (t, u) = tidy_login(&e.title, &e.username, &e.url);
            (t != e.title || u != e.username).then(|| (e.id.clone(), t, u))
        })
        .collect()
}

// ------------------------------------------------------------------ wykrywanie formatu i import
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Importer {
    Bitwarden,
    KeePass,
    OnePassword,
    LastPass,
    Browser,
}

pub const IMPORTERS: [Importer; 5] = [Importer::Bitwarden, Importer::KeePass, Importer::OnePassword, Importer::LastPass, Importer::Browser];

impl Importer {
    pub fn name(self) -> &'static str {
        match self {
            Importer::Bitwarden => "Bitwarden (JSON / CSV)",
            Importer::KeePass => "KeePass (.kdbx / XML / CSV)",
            Importer::OnePassword => "1Password (.1pux / CSV)",
            Importer::LastPass => "LastPass (CSV)",
            Importer::Browser => "Przeglądarki (Chrome / Edge / Firefox CSV)",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        IMPORTERS.into_iter().find(|i| i.name() == name)
    }

    fn extensions(self) -> &'static [&'static str] {
        match self {
            Importer::Bitwarden => &[".json", ".csv"],
            Importer::KeePass => &[".kdbx", ".xml", ".csv"],
            Importer::OnePassword => &[".1pux", ".zip", ".csv"],
            Importer::LastPass | Importer::Browser => &[".csv"],
        }
    }

    fn can_handle(self, ext: &str, header: &[u8]) -> bool {
        let snippet = String::from_utf8_lossy(header).to_lowercase();
        match (self, ext) {
            (Importer::Bitwarden, ".json") => snippet.contains("\"items\"") || snippet.contains("\"folders\""),
            (Importer::Bitwarden, ".csv") => {
                snippet.contains("login_username") || (snippet.contains("login_uri") && snippet.contains("login_password"))
            }
            (Importer::KeePass, ".kdbx") => header.starts_with(b"\x03\xd9\xa2\x9a") || header.starts_with(b"\x67\xfb\x4b\xb5"),
            (Importer::KeePass, ".xml") => snippet.contains("<keepassfile>") || snippet.contains("<pwentry>"),
            (Importer::KeePass, ".csv") => snippet.contains("account") && (snippet.contains("login name") || snippet.contains("web site")),
            (Importer::OnePassword, ".1pux" | ".zip") => header.starts_with(b"PK\x03\x04"),
            (Importer::OnePassword, ".csv") => snippet.contains("title") && (snippet.contains("username") || snippet.contains("password")),
            (Importer::LastPass, ".csv") => snippet.contains("grouping") || (snippet.contains("extra") && snippet.contains("fav")),
            (Importer::Browser, ".csv") => {
                snippet.contains("httprealm") || snippet.contains("formactionorigin") || snippet.contains("name,url,username,password")
            }
            _ => false,
        }
    }

    pub fn parse(self, path: &Path, password: Option<&str>, keyfile: Option<&Path>) -> ImportResult {
        let ext = extension(path);
        match self {
            Importer::Bitwarden => bitwarden::parse(path, &ext),
            Importer::KeePass => keepass::parse(path, &ext, password, keyfile),
            Importer::OnePassword => onepassword::parse(path, &ext),
            Importer::LastPass => lastpass::parse(path),
            Importer::Browser => browser::parse(path),
        }
    }
}

pub(crate) fn extension(path: &Path) -> String {
    path.extension().map(|e| format!(".{}", e.to_string_lossy().to_lowercase())).unwrap_or_default()
}

/// Rozpoznaje importer po rozszerzeniu i nagłówku pliku (2 KB), a w ostateczności po samym rozszerzeniu.
pub fn detect_importer(path: &Path) -> Option<Importer> {
    if !path.exists() {
        return None;
    }
    let mut header = vec![0u8; 2048];
    let n = std::fs::File::open(path).and_then(|mut f| std::io::Read::read(&mut f, &mut header)).unwrap_or(0);
    header.truncate(n);
    let ext = extension(path);
    IMPORTERS
        .into_iter()
        .find(|i| i.can_handle(&ext, &header))
        .or_else(|| IMPORTERS.into_iter().find(|i| i.extensions().contains(&ext.as_str())))
}

pub fn run_import(path: &Path, importer: Option<Importer>, password: Option<&str>, keyfile: Option<&Path>) -> ImportResult {
    match importer.or_else(|| detect_importer(path)) {
        Some(i) => i.parse(path, password, keyfile),
        None => {
            let mut r = ImportResult::new("Nieznany format");
            r.add_error("Nie udało się rozpoznać formatu pliku ani dopasować importera.");
            r
        }
    }
}

/// Czy plik to niezaszyfrowany eksport haseł (wszystko poza bazą KeePass .kdbx).
pub fn is_plaintext_export(path: &Path) -> bool {
    matches!(extension(path).as_str(), ".csv" | ".json" | ".xml" | ".1pux" | ".zip")
}

/// Nadpisuje plik losowymi danymi i go usuwa. Na SSD i w folderach w chmurze nadpisanie nie gwarantuje
/// usunięcia wszystkich kopii – to ograniczenie sprzętu, nie aplikacji.
pub fn secure_delete_file(path: &Path) -> std::io::Result<()> {
    use rand::RngCore;
    use std::io::{Seek, Write};
    let size = std::fs::metadata(path)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        f.seek(std::io::SeekFrom::Start(0))?;
        let mut left = size;
        let mut buf = vec![0u8; 1024 * 1024];
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            rand::thread_rng().fill_bytes(&mut buf[..n]);
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
    }
    std::fs::remove_file(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// Pomiń wpisy, które już są w sejfie.
    Skip,
    /// Dodaj wszystkie jako nowe.
    AddAll,
    /// Zaktualizuj istniejące danymi z importu.
    Update,
}

impl Strategy {
    pub fn parse(s: &str) -> Self {
        match s {
            "add_all" => Strategy::AddAll,
            "update" => Strategy::Update,
            _ => Strategy::Skip,
        }
    }
}

fn duplicate_key(title: &str, username: &str, url: &str) -> (String, String, String) {
    (title.trim().to_lowercase(), username.trim().to_lowercase(), url.trim().to_lowercase().trim_end_matches('/').to_string())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImportStats {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

/// Wstawia elementy do sejfu według strategii duplikatów; nieznane kategorie są dopisywane do sejfu.
pub fn apply_import(vault: &mut Vault, items: &[ImportItem], strategy: Strategy) -> ImportStats {
    let mut stats = ImportStats::default();
    let mut existing: HashMap<(String, String, String), String> =
        vault.entries.values().map(|e| (duplicate_key(&e.title, &e.username, &e.url), e.id.clone())).collect();
    for item in items {
        let key = duplicate_key(&item.title, &item.username, &item.url);
        let current = existing.get(&key).cloned();
        if current.is_some() && strategy == Strategy::Skip {
            stats.skipped += 1;
            continue;
        }
        vault.add_category(&item.category);
        if let (Some(id), Strategy::Update) = (&current, strategy) {
            if let Some(e) = vault.entries.get_mut(id) {
                let mut fields = e.custom_fields.clone();
                for (k, v) in &item.custom_fields {
                    fields.insert(k.clone(), v.clone());
                }
                let mut tags: Vec<String> = e.tags.iter().chain(item.tags.iter()).cloned().collect();
                tags.sort();
                tags.dedup();
                let pick = |new: &str, old: &str| if new.is_empty() { old.to_string() } else { new.to_string() };
                let upd = EntryUpdate {
                    category: Some(item.category.clone()),
                    password: Some(pick(&item.password, &e.password)),
                    totp_secret: Some(pick(&item.totp_secret, &e.totp_secret)),
                    notes: Some(pick(&item.notes, &e.notes)),
                    tags: Some(tags),
                    custom_fields: Some(fields),
                    favorite: Some(e.favorite || item.favorite),
                    ..Default::default()
                };
                e.update(upd);
                stats.updated += 1;
                continue;
            }
        }
        let entry = item.to_vault_entry();
        existing.insert(key, entry.id.clone());
        vault.add_entry(entry);
        stats.added += 1;
    }
    stats
}

/// Poprawia loginy „strona.pl, jan” i tytuły „--” w istniejących wpisach. Zwraca liczbę zmienionych wpisów.
pub fn tidy_vault(vault: &mut Vault) -> usize {
    let changes = untidy_entries(vault);
    for (id, title, username) in &changes {
        let entry = match vault.entries.get_mut(id) {
            Some(e) => e,
            None => match vault.trash.get_mut(id) {
                Some(e) => e,
                None => continue,
            },
        };
        entry.update(EntryUpdate { title: Some(title.clone()), username: Some(username.clone()), ..Default::default() });
    }
    changes.len()
}
