//! 1Password: archiwum .1pux (export.data w ZIP) oraz CSV.

use std::io::Read;
use std::path::Path;

use indexmap::IndexMap;
use serde_json::Value;

use crate::bitwarden::{or_text, truthy};
use crate::lastpass::or;
use crate::{csvutil, extract_totp, json_text, py_str, ImportItem, ImportResult, Importer};

/// JSON większy niż kilkadziesiąt MB to nie realny eksport (ochrona przed „bombą zip”).
const MAX_EXPORT_DATA_BYTES: u64 = 50 * 1024 * 1024;

fn category(uuid: &str) -> &'static str {
    match uuid {
        "002" | "100" => "Karty płatnicze",
        "003" => "Bezpieczne notatki",
        "004" => "Tożsamości",
        "006" => "Dokumenty",
        "101" => "Konta bankowe",
        "110" => "Bazy danych",
        "111" => "Serwery",
        _ => "Loginy",
    }
}

/// Wartości pól w .1pux są obiektami typu {"concealed": "..."}, {"totp": "..."} itp.
fn unwrap_value(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::Object(map)) => match map.values().next() {
            None | Some(Value::Null) => String::new(),
            Some(Value::Object(inner)) => {
                inner.values().filter(|v| truthy(Some(v))).map(py_str).collect::<Vec<_>>().join(", ")
            }
            Some(inner) => py_str(inner),
        },
        Some(other) => py_str(other),
    }
}

pub fn parse(path: &Path, ext: &str) -> ImportResult {
    let mut result = ImportResult::new(Importer::OnePassword.name());
    let outcome = match ext {
        ".1pux" | ".zip" => {
            parse_1pux(path, &mut result);
            Ok(())
        }
        ".csv" => parse_csv(path, &mut result),
        _ => {
            result.add_error(format!("Nieobsługiwane rozszerzenie: {ext}"));
            Ok(())
        }
    };
    if let Err(e) = outcome {
        result.add_error(format!("Błąd podczas wczytywania danych 1Password: {e}"));
    }
    result.finish()
}

fn read_export_data(path: &Path, result: &mut ImportResult) -> Option<Value> {
    let read = || -> Result<Option<Vec<u8>>, String> {
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        let Ok(entry) = zip.by_name("export.data") else { return Ok(None) };
        if entry.size() > MAX_EXPORT_DATA_BYTES {
            return Err("__too_big".into());
        }
        let mut data = Vec::new();
        entry.take(MAX_EXPORT_DATA_BYTES + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
        if data.len() as u64 > MAX_EXPORT_DATA_BYTES {
            return Err("__too_big".into());
        }
        Ok(Some(data))
    };
    match read() {
        Ok(None) => result.add_error("Archiwum .1pux nie zawiera pliku export.data."),
        Err(e) if e == "__too_big" => {
            result.add_error("Plik export.data jest podejrzanie duży (>200 MB) – import przerwany.")
        }
        Err(e) => result.add_error(format!("Błąd odczytu archiwum zip 1Password: {e}")),
        Ok(Some(data)) => match serde_json::from_slice(&data) {
            Ok(v) => return Some(v),
            Err(e) => result.add_error(format!("Błąd odczytu archiwum zip 1Password: {e}")),
        },
    }
    None
}

fn list<'a>(v: Option<&'a Value>, key: &str) -> impl Iterator<Item = &'a Value> {
    v.and_then(|v| v.get(key)).and_then(Value::as_array).into_iter().flatten()
}

fn parse_1pux(path: &Path, result: &mut ImportResult) {
    let Some(data) = read_export_data(path, result) else { return };
    for account in list(Some(&data), "accounts") {
        for vault in list(Some(account), "vaults") {
            for item in list(Some(vault), "items") {
                if !item.is_object() {
                    continue;
                }
                let empty = Value::Object(Default::default());
                let obj = |v: Option<&Value>| -> Value { v.filter(|v| v.is_object()).cloned().unwrap_or_else(|| empty.clone()) };
                let overview = obj(item.get("overview"));
                let details = obj(item.get("details"));
                let mut title = or_text(overview.get("title"));
                if title.is_empty() {
                    title = or(&or_text(item.get("title")), "Bez tytułu");
                }
                let mut url = or_text(overview.get("url"));
                if url.is_empty() {
                    if let Some(first) = overview.get("urls").and_then(Value::as_array).and_then(|u| u.first()) {
                        url = if first.is_object() { json_text(first.get("url")) } else { py_str(first) };
                    }
                }
                let mut username = String::new();
                let mut password = or_text(details.get("password"));
                let mut totp = String::new();
                let mut fields = IndexMap::new();
                let login_fields = if truthy(details.get("loginFields")) { details.get("loginFields") } else { details.get("fields") };
                for f in login_fields.and_then(Value::as_array).into_iter().flatten().filter(|f| f.is_object()) {
                    let designation = f.get("designation").and_then(Value::as_str).unwrap_or("");
                    let value = unwrap_value(f.get("value"));
                    if designation == "username" && username.is_empty() {
                        username = value;
                    } else if designation == "password" && password.is_empty() {
                        password = value;
                    } else if !value.is_empty() && !matches!(f.get("fieldType").and_then(Value::as_str), Some("B" | "I")) {
                        let label = ["name", "title", "id"]
                            .iter()
                            .find(|k| truthy(f.get(**k)))
                            .map(|k| py_str(&f[*k]))
                            .unwrap_or_else(|| "pole".into());
                        fields.insert(label, value);
                    }
                }
                for section in details.get("sections").and_then(Value::as_array).into_iter().flatten() {
                    for sf in section.get("fields").and_then(Value::as_array).into_iter().flatten().filter(|f| f.is_object()) {
                        let raw = sf.get("value");
                        let value = unwrap_value(raw);
                        let mut label = or_text(sf.get("title"));
                        if label.is_empty() {
                            label = or_text(sf.get("id"));
                        }
                        let is_totp = raw.and_then(Value::as_object).is_some_and(|o| o.contains_key("totp"));
                        if (is_totp || label.to_lowercase().contains("totp")) && !value.is_empty() && totp.is_empty() {
                            totp = extract_totp(&value);
                        } else if !label.is_empty() && !value.is_empty() {
                            fields.insert(label, value);
                        }
                    }
                }
                let tags = overview
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|t| t.iter().map(|v| json_text(Some(v))).collect())
                    .unwrap_or_default();
                result.add_item(ImportItem {
                    title,
                    category: category(item.get("categoryUuid").and_then(Value::as_str).unwrap_or("")).into(),
                    username,
                    password,
                    url,
                    totp_secret: totp,
                    notes: or_text(details.get("notesPlain")),
                    tags,
                    custom_fields: fields,
                    ..Default::default()
                });
            }
        }
    }
}

fn parse_csv(path: &Path, result: &mut ImportResult) -> Result<(), String> {
    for row in csvutil::read_rows(path)? {
        result.add_item(ImportItem {
            title: or(row.get(&["Title", "title"]), "Bez tytułu"),
            username: row.get(&["Username", "username"]).into(),
            password: row.get(&["Password", "password"]).into(),
            url: row.get(&["Url", "URL", "url"]).into(),
            notes: row.get(&["Notes", "notes"]).into(),
            category: or(row.get(&["Type", "type"]), "Loginy"),
            totp_secret: extract_totp(row.get(&["OTP", "totp", "one-time password"])),
            ..Default::default()
        });
    }
    Ok(())
}
