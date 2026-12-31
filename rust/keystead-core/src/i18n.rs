//! Tłumaczenia interfejsu – ten sam schemat co `core/i18n.py` wersji 2.x.
//!
//! Teksty w kodzie są po polsku i są jednocześnie kluczami: katalog `locales/<język>/*.json` to
//! `{"tekst polski": "tłumaczenie"}`, a dla liczby mnogiej `{"forma 'wielu'": ["jeden", "wiele"]}`.
//! Brak tłumaczenia → tekst polski, więc nic nie znika z ekranu. Wybór języka leży w
//! `~/.keystead/language.json` (wspólny z wersją 2.x), domyślnie język Windows.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde_json::{Map, Value};

pub const SOURCE_LANGUAGE: &str = "pl";
pub const LANGUAGES: &[(&str, &str)] = &[("pl", "Polski"), ("en", "English")];

const EN_FILES: &[&str] = &[
    include_str!("../locales/en/core.json"),
    include_str!("../locales/en/drawer_views.json"),
    include_str!("../locales/en/family_phone.json"),
    include_str!("../locales/en/importers_kdbx.json"),
    include_str!("../locales/en/login_app.json"),
    include_str!("../locales/en/main_view.json"),
    include_str!("../locales/en/plugins.json"),
    include_str!("../locales/en/rescue.json"),
    // teksty wersji 3 (interfejs WebView) – ostatni, więc ma pierwszeństwo
    include_str!("../locales/en/app.json"),
];

pub fn is_language(lang: &str) -> bool {
    LANGUAGES.iter().any(|(code, _)| *code == lang)
}

/// Połączony katalog języka (pusty dla polskiego – języka źródłowego).
pub fn catalog(lang: &str) -> Map<String, Value> {
    let mut out = Map::new();
    if lang == "en" {
        for file in EN_FILES {
            if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(file) {
                out.extend(m);
            }
        }
    }
    out
}

pub fn prefs_file() -> PathBuf {
    crate::paths::app_dir().join("language.json")
}

pub fn saved_language_in(path: &Path) -> Option<String> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let lang = v.get("language")?.as_str()?;
    is_language(lang).then(|| lang.to_string())
}

pub fn save_language_in(path: &Path, lang: &str) -> Result<(), String> {
    if !is_language(lang) {
        return Err(format!("Nieznany język: {lang}"));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, serde_json::json!({"language": lang}).to_string()).map_err(|e| e.to_string())
}

pub fn saved_language() -> Option<String> {
    saved_language_in(&prefs_file())
}

pub fn save_language(lang: &str) -> Result<(), String> {
    save_language_in(&prefs_file(), lang)
}

/// Język systemu: polski → "pl", każdy inny → "en".
pub fn system_language() -> &'static str {
    #[cfg(windows)]
    {
        // SAFETY: funkcja bez argumentów, tylko odczyt ustawień użytkownika.
        let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
        if id & 0x3FF == 0x15 { "pl" } else { "en" }
    }
    #[cfg(not(windows))]
    {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(v) = std::env::var(var) {
                if !v.is_empty() {
                    return if v.to_lowercase().starts_with("pl") { "pl" } else { "en" };
                }
            }
        }
        "en"
    }
}

/// Katalog jednego języka z tłumaczeniem tekstów.
pub struct Catalog {
    lang: String,
    map: Map<String, Value>,
}

impl Catalog {
    pub fn new(lang: &str) -> Self {
        let lang = if is_language(lang) { lang } else { SOURCE_LANGUAGE };
        Catalog { lang: lang.to_string(), map: catalog(lang) }
    }

    pub fn from_map(lang: &str, map: Map<String, Value>) -> Self {
        Catalog { lang: lang.to_string(), map }
    }

    pub fn language(&self) -> &str {
        &self.lang
    }

    /// Tłumaczenie z podstawieniem `{nazwa}`; błędne tłumaczenie (np. bez pola) → tekst polski.
    pub fn t(&self, text: &str, kw: &[(&str, &str)]) -> String {
        match self.map.get(text) {
            Some(Value::String(tr)) if self.lang != SOURCE_LANGUAGE => format_or(tr, text, kw),
            _ => format(text, kw).unwrap_or_else(|| text.to_string()),
        }
    }

    /// Liczba mnoga: polski ma trzy formy, angielski dwie; kluczem jest forma `many`.
    pub fn tn(&self, n: i64, one: &str, few: &str, many: &str, kw: &[(&str, &str)]) -> String {
        let ns = n.to_string();
        let mut all: Vec<(&str, &str)> = vec![("n", ns.as_str())];
        all.extend_from_slice(kw);
        if self.lang != SOURCE_LANGUAGE {
            if let Some(Value::Array(forms)) = self.map.get(many) {
                if let [Value::String(a), Value::String(b)] = forms.as_slice() {
                    return format_or(if n == 1 { a } else { b }, many, &all);
                }
            }
        }
        let pl = polish_plural(n, one, few, many);
        format(pl, &all).unwrap_or_else(|| pl.to_string())
    }
}

pub fn polish_plural<'a>(n: i64, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    let n = n.unsigned_abs();
    if n == 1 {
        one
    } else if matches!(n % 10, 2..=4) && !matches!(n % 100, 12..=14) {
        few
    } else {
        many
    }
}

fn format_or(tr: &str, source: &str, kw: &[(&str, &str)]) -> String {
    format(tr, kw).or_else(|| format(source, kw)).unwrap_or_else(|| source.to_string())
}

/// Podstawia `{nazwa}`; `{{`/`}}` to klamry. Nieznane pole → None (jak KeyError w Pythonie).
fn format(text: &str, kw: &[(&str, &str)]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let c = rest.as_bytes()[i];
        let after = &rest[i + 1..];
        if after.as_bytes().first() == Some(&c) {
            out.push(c as char);
            rest = &after[1..];
            continue;
        }
        if c == b'}' {
            return None;
        }
        let end = after.find('}')?;
        let name = &after[..end];
        out.push_str(kw.iter().find(|(k, _)| *k == name)?.1);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

static ACTIVE: RwLock<Option<Catalog>> = RwLock::new(None);

/// Ustawia język bieżącego procesu (start aplikacji).
pub fn set_language(lang: &str) {
    *ACTIVE.write().unwrap() = Some(Catalog::new(lang));
}

/// Język wybrany przez użytkownika, a bez wyboru – język systemu.
pub fn preferred_language() -> String {
    saved_language().unwrap_or_else(|| system_language().to_string())
}

pub fn current_language() -> String {
    with_active(|c| c.language().to_string())
}

/// Katalog bieżącego języka (np. do całego dokumentu naraz).
pub fn with_catalog<R>(f: impl FnOnce(&Catalog) -> R) -> R {
    with_active(f)
}

fn with_active<R>(f: impl FnOnce(&Catalog) -> R) -> R {
    if ACTIVE.read().unwrap().is_none() {
        set_language(&preferred_language());
    }
    f(ACTIVE.read().unwrap().as_ref().unwrap())
}

pub fn t(text: &str) -> String {
    with_active(|c| c.t(text, &[]))
}

pub fn tf(text: &str, kw: &[(&str, &str)]) -> String {
    with_active(|c| c.t(text, kw))
}

pub fn tn(n: i64, one: &str, few: &str, many: &str, kw: &[(&str, &str)]) -> String {
    with_active(|c| c.tn(n, one, few, many, kw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn en() -> Catalog {
        let Value::Object(m) = json!({
            "Zapisz": "Save",
            "Login „{title}” skopiowany": "Username for “{title}” copied",
            "Zepsute {x}": "Broken {y}",
            "{n} wpisów": ["{n} entry", "{n} entries"],
        }) else { unreachable!() };
        Catalog::from_map("en", m)
    }

    #[test]
    fn translates_and_formats() {
        let c = en();
        assert_eq!(c.t("Zapisz", &[]), "Save");
        assert_eq!(c.t("Login „{title}” skopiowany", &[("title", "GitHub")]), "Username for “GitHub” copied");
        assert_eq!(c.t("Brak w katalogu {a}", &[("a", "1")]), "Brak w katalogu 1");
    }

    #[test]
    fn broken_translation_falls_back_to_polish() {
        assert_eq!(en().t("Zepsute {x}", &[("x", "1")]), "Zepsute 1");
    }

    #[test]
    fn polish_source_ignores_catalog() {
        let Value::Object(m) = json!({"Zapisz": "Save"}) else { unreachable!() };
        assert_eq!(Catalog::from_map("pl", m).t("Zapisz", &[]), "Zapisz");
    }

    #[test]
    fn plurals() {
        assert_eq!(polish_plural(1, "a", "b", "c"), "a");
        for (n, form) in [(2, "b"), (4, "b"), (5, "c"), (12, "c"), (14, "c"), (22, "b"), (112, "c"), (0, "c")] {
            assert_eq!(polish_plural(n, "a", "b", "c"), form, "n={n}");
        }
        let c = en();
        assert_eq!(c.tn(1, "{n} wpis", "{n} wpisy", "{n} wpisów", &[]), "1 entry");
        assert_eq!(c.tn(5, "{n} wpis", "{n} wpisy", "{n} wpisów", &[]), "5 entries");
        assert_eq!(Catalog::new("pl").tn(3, "{n} wpis", "{n} wpisy", "{n} wpisów", &[]), "3 wpisy");
    }

    #[test]
    fn braces_are_escaped() {
        assert_eq!(format("{{a}} {b}", &[("b", "x")]).as_deref(), Some("{a} x"));
        assert_eq!(format("{nieznane}", &[]), None);
    }

    #[test]
    fn language_file_roundtrip_matches_python_format() {
        let dir = std::env::temp_dir().join(format!("ks-i18n-{}", std::process::id()));
        let path = dir.join("language.json");
        assert_eq!(saved_language_in(&path), None);
        save_language_in(&path, "en").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"language":"en"}"#);
        assert_eq!(saved_language_in(&path).as_deref(), Some("en"));
        assert!(save_language_in(&path, "de").is_err());
        std::fs::write(&path, r#"{"language": "de"}"#).unwrap();
        assert_eq!(saved_language_in(&path), None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn english_catalog_loads_all_files() {
        let m = catalog("en");
        assert_eq!(m.get("+ Nowy").and_then(Value::as_str), Some("+ New"));
        assert!(m.len() > 900, "{}", m.len());
        assert!(catalog("pl").is_empty());
    }
}
