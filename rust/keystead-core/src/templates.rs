//! Szablony wpisów (wtyczka „Szablony wpisów”) – port core/entry_templates.py.
//! Nazwy pól to dane sejfu (po polsku), własne szablony użytkownika są w ustawieniach sejfu.

use serde_json::{json, Map, Value};

use crate::vault::as_text;

pub const SETTINGS_KEY: &str = "entry_templates";
pub const MAX_USER_TEMPLATES: usize = 50;
const SERVERS: &str = "Serwery / Wi-Fi";
const LOGINS: &str = "Loginy";
const NOTES: &str = "Bezpieczne notatki";

#[derive(Debug, Clone, PartialEq)]
pub struct EntryTemplate {
    pub id: String,
    pub icon: String,
    pub name: String,
    pub category: String,
    /// Początek adresu, np. "rdp://" (przycisk „Połącz”).
    pub url: String,
    /// (nazwa pola, wartość domyślna)
    pub fields: Vec<(String, String)>,
    pub builtin: bool,
}

impl EntryTemplate {
    pub fn to_value(&self) -> Value {
        json!({"id": self.id, "icon": self.icon, "name": self.name, "category": self.category, "url": self.url,
               "fields": self.fields.iter().map(|(k, v)| vec![k, v]).collect::<Vec<_>>(), "builtin": self.builtin})
    }
}

fn t(id: &str, icon: &str, name: &str, category: &str, url: &str, fields: &[(&str, &str)]) -> EntryTemplate {
    EntryTemplate {
        id: id.into(),
        icon: icon.into(),
        name: name.into(),
        category: category.into(),
        url: url.into(),
        fields: fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        builtin: true,
    }
}

pub fn builtin() -> Vec<EntryTemplate> {
    vec![
        t("rdp_server", "🖥️", "Serwer Windows (Pulpit zdalny)", SERVERS, "rdp://", &[("Adres IP", ""), ("Domena", ""), ("System", "Windows Server")]),
        t("ssh_server", "🐧", "Serwer Linux (SSH)", SERVERS, "ssh://", &[("Adres IP", ""), ("System", "Ubuntu")]),
        t("mikrotik", "📶", "Router MikroTik (WinBox)", SERVERS, "winbox://", &[("Adres IP", ""), ("Model", ""), ("Numer seryjny", "")]),
        t("network_device", "🔌", "Router / switch / drukarka", SERVERS, "https://", &[("Adres IP", ""), ("Model", ""), ("Numer seryjny", ""), ("Lokalizacja", "")]),
        t("wifi", "📡", "Sieć Wi-Fi", SERVERS, "", &[("SSID", ""), ("Zabezpieczenia", "WPA2")]),
        t("remote_support", "📞", "Zdalna pomoc (AnyDesk / TeamViewer)", SERVERS, "anydesk://", &[("Numer ID", "")]),
        t("license", "📜", "Licencja oprogramowania", NOTES, "", &[("Klucz licencji", ""), ("Liczba stanowisk", ""), ("Data zakupu", ""), ("Ważna do", ""), ("Dostawca", "")]),
        t("email", "📧", "Konto e-mail (poczta)", LOGINS, "", &[("Serwer IMAP", ""), ("Serwer SMTP", ""), ("Port SMTP", "587")]),
        t("database", "🗄️", "Baza danych", SERVERS, "", &[("Typ", "SQL Server"), ("Host", ""), ("Port", ""), ("Nazwa bazy", "")]),
        t("vpn", "🔐", "VPN", SERVERS, "", &[("Serwer VPN", ""), ("Typ", ""), ("Klucz współdzielony (PSK)", "")]),
    ]
}

pub fn user_templates(settings: &Map<String, Value>) -> Vec<EntryTemplate> {
    let Some(Value::Array(raw)) = settings.get(SETTINGS_KEY) else { return Vec::new() };
    raw.iter()
        .enumerate()
        .filter_map(|(i, item)| {
            let item = item.as_object()?;
            let name = as_text(item.get("name"), 100).trim().to_string();
            if name.is_empty() {
                return None;
            }
            let fields = item
                .get("fields")
                .and_then(Value::as_array)
                .map(|f| f.iter().take(50).map(|v| as_text(Some(v), 200).trim().to_string()).filter(|s| !s.is_empty()).map(|s| (s, String::new())).collect())
                .unwrap_or_default();
            let category = as_text(item.get("category"), 200);
            Some(EntryTemplate {
                id: format!("user:{i}"),
                icon: "⭐".into(),
                name,
                category: if category.is_empty() { LOGINS.into() } else { category },
                url: as_text(item.get("url"), 100),
                fields,
                builtin: false,
            })
        })
        .collect()
}

pub fn all_templates(settings: &Map<String, Value>) -> Vec<EntryTemplate> {
    let mut all = builtin();
    all.extend(user_templates(settings));
    all
}

/// Sam schemat adresu ("rdp://") – szablon nie zapisuje konkretnych adresów.
pub fn url_prefix(url: &str) -> String {
    let url = url.trim();
    url.find("://").map(|i| url[..i + 3].to_lowercase()).unwrap_or_default()
}

/// Dodaje (albo zastępuje o tej samej nazwie) własny szablon. Zapisuje tylko nazwy pól – nigdy wartości.
pub fn save_user_template(settings: &mut Map<String, Value>, name: &str, category: &str, url: &str, field_names: &[String]) {
    let name: String = name.trim().chars().take(100).collect();
    let mut items: Vec<Value> = settings
        .get(SETTINGS_KEY)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|t| t.is_object() && t.get("name").and_then(Value::as_str) != Some(name.as_str())).cloned().collect())
        .unwrap_or_default();
    let fields: Vec<String> = field_names.iter().map(|f| f.trim()).filter(|f| !f.is_empty()).map(|f| f.chars().take(200).collect()).take(50).collect();
    items.push(json!({"name": name, "category": category, "url": url_prefix(url), "fields": fields}));
    let skip = items.len().saturating_sub(MAX_USER_TEMPLATES);
    settings.insert(SETTINGS_KEY.into(), Value::Array(items.into_iter().skip(skip).collect()));
}

pub fn delete_user_template(settings: &mut Map<String, Value>, name: &str) {
    let items: Vec<Value> = settings
        .get(SETTINGS_KEY)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|t| t.is_object() && t.get("name").and_then(Value::as_str) != Some(name)).cloned().collect())
        .unwrap_or_default();
    settings.insert(SETTINGS_KEY.into(), Value::Array(items));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_templates_roundtrip_without_values() {
        let mut s = Map::new();
        save_user_template(&mut s, " Drukarka ", "Serwery / Wi-Fi", "https://10.0.0.5/admin", &["Adres IP".into(), " ".into(), "Toner".into()]);
        save_user_template(&mut s, "Drukarka", "Loginy", "", &["Model".into()]);
        let t = user_templates(&s);
        assert_eq!(t.len(), 1, "ta sama nazwa zastępuje");
        assert_eq!((t[0].category.as_str(), t[0].fields.len()), ("Loginy", 1));
        assert_eq!(url_prefix("RDP://serwer:3389"), "rdp://");
        delete_user_template(&mut s, "Drukarka");
        assert!(user_templates(&s).is_empty());
        assert_eq!(all_templates(&s).len(), 10);
    }
}
