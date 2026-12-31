//! Chrome / Edge / Firefox (eksport haseł do CSV).

use std::path::Path;

use crate::lastpass::or;
use crate::{csvutil, ImportItem, ImportResult, Importer};

pub fn parse(path: &Path) -> ImportResult {
    let mut result = ImportResult::new(Importer::Browser.name());
    match csvutil::read_rows(path) {
        Ok(rows) => {
            for row in rows {
                let url = row.get(&["url", "URL"]).to_string();
                result.add_item(ImportItem {
                    title: or(&or(row.get(&["name", "Name"]), &url), "Konto internetowe"),
                    username: row.get(&["username", "Username"]).into(),
                    password: row.get(&["password", "Password"]).into(),
                    url,
                    ..Default::default()
                });
            }
        }
        Err(e) => result.add_error(format!("Błąd podczas wczytywania CSV przeglądarki: {e}")),
    }
    result.finish()
}
