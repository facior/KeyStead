//! Bitwarden: niezaszyfrowany eksport JSON oraz CSV.

use std::path::Path;

use indexmap::IndexMap;
use serde_json::Value;

use crate::lastpass::or;
use crate::{csvutil, extract_totp, json_text, py_str, ImportItem, ImportResult, Importer};

pub fn parse(path: &Path, ext: &str) -> ImportResult {
    let mut result = ImportResult::new(Importer::Bitwarden.name());
    let outcome = match ext {
        ".json" => parse_json(path, &mut result),
        ".csv" => parse_csv(path, &mut result),
        _ => {
            result.add_error(format!("Nieobsługiwane rozszerzenie: {ext}"));
            Ok(())
        }
    };
    if let Err(e) = outcome {
        result.add_error(format!("Błąd podczas przetwarzania pliku Bitwarden: {e}"));
    }
    result.finish()
}

/// Prawdziwość wartości jak w Pythonie (`bool(x)`).
pub(crate) fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// `x or ""` sprowadzone do tekstu.
pub(crate) fn or_text(v: Option<&Value>) -> String {
    if truthy(v) { json_text(v) } else { String::new() }
}

fn parse_json(path: &Path, result: &mut ImportResult) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let data: Value = serde_json::from_str(&csvutil::decode_text(&bytes)).map_err(|e| e.to_string())?;
    let Some(data) = data.as_object() else { return Err("oczekiwano obiektu JSON".into()) };
    if data.get("encrypted") == Some(&Value::Bool(true)) {
        result.add_error("Plik JSON Bitwarden jest zaszyfrowany. Wyeksportuj sejf z Bitwarden jako niezaszyfrowany JSON.");
        return Ok(());
    }
    let mut folders: Vec<(&Value, &Value)> = Vec::new();
    for folder in data.get("folders").and_then(Value::as_array).into_iter().flatten() {
        if let (Some(id), Some(name)) = (folder.get("id"), folder.get("name")) {
            folders.retain(|(k, _)| *k != id);
            folders.push((id, name));
        }
    }
    for item in data.get("items").and_then(Value::as_array).into_iter().flatten() {
        let Some(item) = item.as_object() else { continue };
        let folder_name = item
            .get("folderId")
            .and_then(|id| folders.iter().find(|(k, _)| *k == id))
            .map(|(_, name)| or_text(Some(name)))
            .unwrap_or_default();
        let kind = item.get("type").map_or(Some(1.0), |t| match t {
            Value::Bool(b) => Some(f64::from(u8::from(*b))),
            other => other.as_f64(),
        });
        let category = match kind {
            Some(k) if k == 2.0 => "Bezpieczne notatki".into(),
            Some(k) if k == 3.0 => "Karty płatnicze".into(),
            Some(k) if k == 4.0 => "Tożsamości".into(),
            _ => or(&folder_name, "Loginy"),
        };
        let (mut username, mut password, mut url, mut totp) = Default::default();
        if let Some(login) = item.get("login").and_then(Value::as_object) {
            username = or_text(login.get("username"));
            password = or_text(login.get("password"));
            if let Some(first) = login.get("uris").and_then(Value::as_array).and_then(|u| u.first()).and_then(Value::as_object) {
                url = json_text(first.get("uri"));
            }
            totp = extract_totp(&or_text(login.get("totp")));
        }
        let mut fields = IndexMap::new();
        for field in item.get("fields").and_then(Value::as_array).into_iter().flatten() {
            let (name, value) = (field.get("name"), field.get("value"));
            if let (true, Some(v)) = (truthy(name), value.filter(|v| !v.is_null())) {
                fields.insert(py_str(name.unwrap()), py_str(v));
            }
        }
        if let Some(card) = item.get("card").and_then(Value::as_object) {
            let put = |fields: &mut IndexMap<String, String>, key: &str, value: Option<&Value>| {
                if truthy(value) {
                    fields.insert(key.to_string(), json_text(value));
                }
            };
            put(&mut fields, "Właściciel karty", card.get("cardholderName"));
            put(&mut fields, "Numer karty", card.get("number"));
            if truthy(card.get("expMonth")) && truthy(card.get("expYear")) {
                fields.insert("Ważność".into(), format!("{}/{}", py_str(&card["expMonth"]), py_str(&card["expYear"])));
            }
            put(&mut fields, "CVV/CVC", card.get("code"));
        }
        let title = match item.get("name") {
            None => "Bez nazwy".to_string(),
            v => json_text(v),
        };
        result.add_item(ImportItem {
            title,
            category,
            username,
            password,
            url,
            totp_secret: totp,
            notes: or_text(item.get("notes")),
            custom_fields: fields,
            favorite: truthy(item.get("favorite")),
            ..Default::default()
        });
    }
    Ok(())
}

fn parse_csv(path: &Path, result: &mut ImportResult) -> Result<(), String> {
    for row in csvutil::read_rows(path)? {
        let fav = row.raw("favorite").unwrap_or("0").to_lowercase();
        result.add_item(ImportItem {
            title: or(row.get(&["name", "Name"]), "Bez tytułu"),
            username: row.get(&["login_username", "Username"]).into(),
            password: row.get(&["login_password", "Password"]).into(),
            url: row.get(&["login_uri", "URI", "URL"]).into(),
            notes: row.get(&["notes", "Notes"]).into(),
            category: or(row.get(&["folder"]), "Loginy"),
            totp_secret: extract_totp(row.get(&["login_totp"])),
            favorite: matches!(fav.as_str(), "1" | "true" | "yes"),
            ..Default::default()
        });
    }
    Ok(())
}
