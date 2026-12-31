//! LastPass (eksport CSV).

use std::path::Path;

use crate::{csvutil, extract_totp, ImportItem, ImportResult, Importer};

pub fn parse(path: &Path) -> ImportResult {
    let mut result = ImportResult::new(Importer::LastPass.name());
    match csvutil::read_rows(path) {
        Ok(rows) => {
            for row in rows {
                let fav = row.raw("fav").unwrap_or("0").trim();
                result.add_item(ImportItem {
                    title: or(row.get(&["name", "Name"]), "Bez tytułu"),
                    url: row.get(&["url", "URL"]).into(),
                    username: row.get(&["username", "Username"]).into(),
                    password: row.get(&["password", "Password"]).into(),
                    notes: row.get(&["extra", "Notes"]).into(),
                    category: or(row.get(&["grouping", "Grouping"]), "Loginy"),
                    totp_secret: extract_totp(row.get(&["totp"])),
                    favorite: matches!(fav, "1" | "true" | "yes"),
                    ..Default::default()
                });
            }
        }
        Err(e) => result.add_error(format!("Błąd podczas wczytywania pliku LastPass: {e}")),
    }
    result.finish()
}

pub(crate) fn or(value: &str, default: &str) -> String {
    if value.is_empty() { default.to_string() } else { value.to_string() }
}
