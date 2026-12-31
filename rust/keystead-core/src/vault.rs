//! Model danych sejfu: wpisy, kosz, kategorie i ustawienia, serializowane do JSON jak w wersji 2.x
//! (`json.dumps(indent=2, ensure_ascii=False)`), więc plik zapisany tu otworzy też stara aplikacja.

use crate::b64;
use crate::error::Result;
use crate::keyring::Keyring;
use indexmap::IndexMap;
use serde_json::{json, Map, Value};

pub const DEFAULT_CATEGORIES: [&str; 5] =
    ["Loginy", "Karty płatnicze", "Bezpieczne notatki", "Serwery / Wi-Fi", "Tożsamości"];
/// Pseudo-kategoria „wszystkie” w filtrze listy.
pub const ALL_CATEGORY: &str = "Wszystkie";
pub const MAX_FIELD_CHARS: usize = 100_000;

pub fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

pub fn default_settings() -> Map<String, Value> {
    let v = json!({
        "auto_lock_minutes": 5,
        "clipboard_clear_seconds": 30,
        "theme": "dark",
        "auto_backup_on_save": true,
        "backup_destinations": {
            "local": {"folder_path": "", "max_backups": 15},
            "webdav": {"enabled": false, "url": "", "username": "", "password": "", "remote_folder": "KeyStead-Backups"},
            "google_drive": {"enabled": false, "folder_path": "", "oauth": {}},
            "onedrive": {"enabled": false, "folder_path": "", "oauth": {}},
            "dropbox": {"enabled": false, "folder_path": "", "oauth": {}, "remote_path": "/KeyStead-Backups"}
        }
    });
    match v {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

/// Uzupełnia wczytane ustawienia brakującymi kluczami domyślnymi (rekurencyjnie), zachowując nieznane klucze.
fn merge_settings(defaults: Map<String, Value>, loaded: &Map<String, Value>) -> Map<String, Value> {
    let mut merged = defaults;
    for (key, value) in loaded {
        match (value, merged.get_mut(key)) {
            (Value::Object(lv), Some(Value::Object(dv))) => {
                let d = std::mem::take(dv);
                *dv = merge_settings(d, lv);
            }
            _ => {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    // Migracja starego formatu: 'local_dir' -> 'local.folder_path'
    if let Some(Value::Object(dest)) = merged.get_mut("backup_destinations") {
        if let Some(legacy) = dest.shift_remove("local_dir") {
            let legacy = legacy.as_str().unwrap_or_default().to_string();
            if let Some(Value::Object(local)) = dest.get_mut("local") {
                let empty = local.get("folder_path").and_then(Value::as_str).map_or(true, str::is_empty);
                if !legacy.is_empty() && empty {
                    local.insert("folder_path".into(), json!(legacy));
                }
            }
        }
    }
    merged
}

/// `str(value)` z Pythona dla wartości JSON.
fn py_str(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn truncate(s: &str, limit: usize) -> String {
    s.chars().take(limit).collect()
}

/// Pole tekstowe z niezaufanego źródła: tylko tekst lub liczba, z limitem długości (w znakach).
pub fn as_text(value: Option<&Value>, limit: usize) -> String {
    match value {
        Some(Value::String(s)) => truncate(s, limit),
        Some(Value::Number(n)) => truncate(&n.to_string(), limit),
        _ => String::new(),
    }
}

pub fn as_tags(value: Option<&Value>) -> Vec<String> {
    let Some(Value::Array(items)) = value else { return Vec::new() };
    items
        .iter()
        .take(200)
        .map(|v| as_text(Some(v), 100).trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

pub fn as_fields(value: Option<&Value>) -> IndexMap<String, String> {
    let Some(Value::Object(map)) = value else { return IndexMap::new() };
    map.iter()
        .take(200)
        .filter_map(|(k, v)| {
            let key = truncate(k, 200);
            (!key.is_empty()).then(|| (key, as_text(Some(v), MAX_FIELD_CHARS)))
        })
        .collect()
}

pub fn safe_filename(name: &str) -> String {
    let unified = name.replace('\\', "/");
    let base = unified.rsplit('/').next().unwrap_or_default().trim();
    let replaced: String =
        base.chars().map(|c| if "<>:\"/\\|?*".contains(c) || (c as u32) < 0x20 { '_' } else { c }).collect();
    let cut = truncate(&replaced, 200);
    let cleaned = cut.trim_matches(|c| c == '.' || c == ' ');
    if cleaned.is_empty() { "załącznik".into() } else { cleaned.into() }
}

fn py_int(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::Bool(b) => Some(*b as i64),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Metadane załącznika z niezaufanego źródła – tylko poprawne pola, albo `None`.
pub fn clean_attachment(value: &Value) -> Option<Map<String, Value>> {
    let obj = value.as_object()?;
    let id = py_str(obj.get("id").unwrap_or(&json!("")));
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let key = py_str(obj.get("key").unwrap_or(&json!("")));
    if b64::d(&key)?.len() != 32 {
        return None;
    }
    let size = py_int(obj.get("size").or(Some(&json!(0)))).unwrap_or(0).max(0);
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("name".into(), json!(safe_filename(&py_str(obj.get("name").unwrap_or(&json!(""))))));
    m.insert("size".into(), json!(size));
    m.insert("key".into(), json!(key));
    m.insert("added_at".into(), json!(truncate(&py_str(obj.get("added_at").unwrap_or(&json!(""))), 40)));
    Some(m)
}

#[derive(Debug, Clone, PartialEq)]
pub struct VaultEntry {
    pub id: String,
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
    pub created_at: String,
    pub updated_at: String,
    pub password_history: Vec<Map<String, Value>>,
    pub attachments: Vec<Map<String, Value>>,
}

/// Zmiany wpisu; `None` = bez zmian.
#[derive(Debug, Default, Clone)]
pub struct EntryUpdate {
    pub title: Option<String>,
    pub category: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub totp_secret: Option<String>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    pub custom_fields: Option<IndexMap<String, String>>,
    pub favorite: Option<bool>,
}

impl VaultEntry {
    pub fn new(title: &str) -> Self {
        Self::from_value(&json!({ "title": title }))
    }

    pub fn from_value(data: &Value) -> Self {
        let get = |k: &str| data.get(k);
        let now = now_iso();
        let text_or = |k: &str, limit: usize, default: &str| {
            let t = as_text(get(k), limit);
            if t.is_empty() { default.to_string() } else { t }
        };
        let id = as_text(get("id"), 64);
        let title = match get("title") {
            None => "Bez nazwy".to_string(),
            v => {
                let t = as_text(v, 500);
                if t.is_empty() { "Bez tytułu".into() } else { t }
            }
        };
        let favorite = match get("favorite") {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_i64().is_some_and(|i| i != 0),
            _ => false,
        };
        let password_history = match get("password_history") {
            Some(Value::Array(a)) => a.iter().filter_map(|h| h.as_object().cloned()).collect(),
            _ => Vec::new(),
        };
        let attachments = match get("attachments") {
            Some(Value::Array(a)) => a.iter().take(100).filter_map(clean_attachment).collect(),
            _ => Vec::new(),
        };
        VaultEntry {
            id: if id.is_empty() { uuid::Uuid::new_v4().to_string() } else { id },
            title,
            category: text_or("category", 200, "Loginy"),
            username: as_text(get("username"), 1000),
            password: as_text(get("password"), 10_000),
            url: as_text(get("url"), 4000),
            totp_secret: as_text(get("totp_secret"), 1000),
            notes: as_text(get("notes"), MAX_FIELD_CHARS),
            tags: as_tags(get("tags")),
            custom_fields: as_fields(get("custom_fields")),
            favorite,
            created_at: text_or("created_at", 64, &now),
            updated_at: text_or("updated_at", 64, &now),
            password_history,
            attachments,
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "totp_secret": self.totp_secret,
            "notes": self.notes,
            "tags": self.tags,
            "custom_fields": self.custom_fields,
            "favorite": self.favorite,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "password_history": self.password_history,
            "attachments": self.attachments,
        })
    }

    /// Aktualizuje wpis. Zmienione hasło trafia do historii.
    pub fn update(&mut self, u: EntryUpdate) {
        let now = now_iso();
        if let Some(pw) = u.password {
            if pw != self.password {
                if !self.password.is_empty() {
                    let mut h = Map::new();
                    h.insert("password".into(), json!(self.password));
                    h.insert("archived_at".into(), json!(now));
                    self.password_history.push(h);
                }
                self.password = pw;
            }
        }
        macro_rules! set {
            ($($f:ident),*) => { $( if let Some(v) = u.$f { self.$f = v; } )* };
        }
        set!(title, category, username, url, totp_secret, notes, tags, custom_fields, favorite);
        self.updated_at = now;
    }
}

pub struct Vault {
    pub version: Value,
    /// Licznik zapisów w zaszyfrowanej treści – wykrywa podsuniętą przez serwer starszą wersję.
    pub revision: i64,
    /// Pęk kluczy formatu v2 – tylko w pamięci, nie w JSON.
    pub keyring: Option<Keyring>,
    pub name: String,
    pub categories: Vec<String>,
    pub settings: Map<String, Value>,
    pub entries: IndexMap<String, VaultEntry>,
    pub trash: IndexMap<String, VaultEntry>,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new("Główny Sejf")
    }
}

impl Vault {
    pub fn new(name: &str) -> Self {
        Vault {
            version: json!(1),
            revision: 0,
            keyring: None,
            name: name.into(),
            categories: DEFAULT_CATEGORIES.iter().map(|s| s.to_string()).collect(),
            settings: default_settings(),
            entries: IndexMap::new(),
            trash: IndexMap::new(),
        }
    }

    pub fn add_entry(&mut self, entry: VaultEntry) {
        self.trash.shift_remove(&entry.id);
        self.entries.insert(entry.id.clone(), entry);
    }

    pub fn get_entry(&self, id: &str) -> Option<&VaultEntry> {
        self.entries.get(id).or_else(|| self.trash.get(id))
    }

    pub fn get_entry_mut(&mut self, id: &str) -> Option<&mut VaultEntry> {
        if self.entries.contains_key(id) {
            self.entries.get_mut(id)
        } else {
            self.trash.get_mut(id)
        }
    }

    /// Przenosi wpis do kosza.
    pub fn delete_entry(&mut self, id: &str) -> bool {
        match self.entries.shift_remove(id) {
            Some(e) => {
                self.trash.insert(id.into(), e);
                true
            }
            None => false,
        }
    }

    pub fn restore_from_trash(&mut self, id: &str) -> bool {
        match self.trash.shift_remove(id) {
            Some(e) => {
                self.entries.insert(id.into(), e);
                true
            }
            None => false,
        }
    }

    /// Trwale usuwa wpis z kosza albo (bez id) opróżnia kosz.
    pub fn empty_trash(&mut self, id: Option<&str>) {
        match id {
            Some(id) => {
                self.trash.shift_remove(id);
            }
            None => self.trash.clear(),
        }
    }

    pub fn attachment_in_use(&self, att_id: &str) -> bool {
        self.entries
            .values()
            .chain(self.trash.values())
            .flat_map(|e| &e.attachments)
            .any(|a| a.get("id").and_then(Value::as_str) == Some(att_id))
    }

    pub fn add_category(&mut self, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() || self.categories.iter().any(|c| c == name) {
            return false;
        }
        self.categories.push(name.into());
        true
    }

    /// Filtr wpisów (fraza, kategoria, tag, ulubione); ulubione na górze, potem alfabetycznie.
    pub fn search(
        &self,
        query: &str,
        category: Option<&str>,
        tag: Option<&str>,
        favorite_only: bool,
        in_trash: bool,
    ) -> Vec<&VaultEntry> {
        let q = query.trim().to_lowercase();
        let source = if in_trash { &self.trash } else { &self.entries };
        let mut out: Vec<&VaultEntry> = source
            .values()
            .filter(|e| !favorite_only || e.favorite)
            .filter(|e| match category {
                Some(c) if !c.is_empty() && c != ALL_CATEGORY => e.category == c,
                _ => true,
            })
            .filter(|e| match tag {
                Some(t) if !t.is_empty() => e.tags.iter().any(|x| x == t),
                _ => true,
            })
            .filter(|e| {
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.username.to_lowercase().contains(&q)
                    || e.url.to_lowercase().contains(&q)
                    || e.notes.to_lowercase().contains(&q)
                    || e.tags.iter().any(|t| t.to_lowercase().contains(&q))
                    || e.custom_fields.values().any(|v| v.to_lowercase().contains(&q))
            })
            .collect();
        out.sort_by_key(|e| (!e.favorite, e.title.to_lowercase()));
        out
    }

    pub fn to_value(&self) -> Value {
        json!({
            "version": self.version,
            "revision": self.revision,
            "name": self.name,
            "categories": self.categories,
            "settings": self.settings,
            "entries": self.entries.values().map(VaultEntry::to_value).collect::<Vec<_>>(),
            "trash": self.trash.values().map(VaultEntry::to_value).collect::<Vec<_>>(),
        })
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.to_value()).expect("JSON")
    }

    pub fn from_value(data: &Value) -> Self {
        let name = match data.get("name") {
            None => "Mój Sejf".to_string(),
            v => as_text(v, 500),
        };
        let mut vault = Vault::new(&name);
        if let Some(Value::Array(cats)) = data.get("categories") {
            if !cats.is_empty() {
                vault.categories = cats.iter().filter_map(|c| c.as_str().map(str::to_string)).collect();
            }
        }
        if let Some(Value::Object(s)) = data.get("settings") {
            vault.settings = merge_settings(default_settings(), s);
        }
        vault.version = data.get("version").cloned().unwrap_or(json!(1));
        vault.revision = py_int(data.get("revision")).unwrap_or(0).max(0);
        if let Some(Value::Array(items)) = data.get("entries") {
            for item in items {
                vault.add_entry(VaultEntry::from_value(item));
            }
        }
        if let Some(Value::Array(items)) = data.get("trash") {
            for item in items {
                let e = VaultEntry::from_value(item);
                vault.trash.insert(e.id.clone(), e);
            }
        }
        vault
    }

    pub fn from_json(text: &str) -> Result<Self> {
        Ok(Self::from_value(&serde_json::from_str(text)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_password_goes_to_history_but_first_password_does_not() {
        let mut e = VaultEntry::new("x");
        e.update(EntryUpdate { password: Some("a".into()), ..Default::default() });
        assert!(e.password_history.is_empty());
        e.update(EntryUpdate { password: Some("b".into()), ..Default::default() });
        assert_eq!(e.password_history[0]["password"], "a");
        assert_eq!(e.password, "b");
    }

    #[test]
    fn search_sorts_favorites_first_then_title_and_matches_custom_fields() {
        let mut v = Vault::default();
        let mut b = VaultEntry::new("beta");
        b.custom_fields.insert("PIN".into(), "Szukane".into());
        let mut z = VaultEntry::new("zeta");
        z.favorite = true;
        v.add_entry(VaultEntry::new("Alfa"));
        v.add_entry(b);
        v.add_entry(z);
        let titles: Vec<_> = v.search("", None, None, false, false).iter().map(|e| e.title.clone()).collect();
        assert_eq!(titles, ["zeta", "Alfa", "beta"]);
        assert_eq!(v.search("szuk", Some(ALL_CATEGORY), None, false, false).len(), 1);
    }

    #[test]
    fn trash_roundtrip() {
        let mut v = Vault::default();
        let e = VaultEntry::new("x");
        let id = e.id.clone();
        v.add_entry(e);
        assert!(v.delete_entry(&id));
        assert!(v.entries.is_empty() && v.trash.contains_key(&id));
        assert!(v.restore_from_trash(&id));
        assert!(v.entries.contains_key(&id));
    }

    #[test]
    fn legacy_local_dir_setting_is_migrated() {
        let v = Vault::from_value(&json!({"settings": {"backup_destinations": {"local_dir": "C:/kopie"}}}));
        let dest = &v.settings["backup_destinations"];
        assert_eq!(dest["local"]["folder_path"], "C:/kopie");
        assert!(dest.get("local_dir").is_none());
    }

    #[test]
    fn untrusted_fields_are_sanitized() {
        let e = VaultEntry::from_value(&json!({"title": {"x": 1}, "tags": ["  a ", 5, null, ""], "favorite": "yes",
            "attachments": [{"id": "zz", "key": ""}, {"id": "0123456789abcdef0123456789abcdef",
            "key": b64::e(&[0u8; 32]), "name": "..\\..\\evil<>.exe", "size": -5}]}));
        assert_eq!(e.title, "Bez tytułu");
        assert_eq!(e.tags, ["a", "5"]);
        assert!(!e.favorite);
        assert_eq!(e.attachments.len(), 1);
        assert_eq!(e.attachments[0]["name"], "evil__.exe");
        assert_eq!(e.attachments[0]["size"], 0);
    }
}
