//! CSV jak `csv.DictReader` w Pythonie: pierwszy wiersz to nagłówki, powtórzona kolumna – wygrywa późniejsza,
//! brakujące pola w krótszym wierszu nie istnieją. Plik dekodowany jako UTF-8 (z BOM lub bez, błędne bajty → �).

use std::collections::HashMap;
use std::path::Path;

pub(crate) struct Row(HashMap<String, String>);

impl Row {
    /// Pierwsza niepusta wartość z podanych kolumn (odpowiednik `row.get(a) or row.get(b) or ""`).
    pub fn get(&self, keys: &[&str]) -> &str {
        keys.iter().filter_map(|k| self.0.get(*k)).map(String::as_str).find(|v| !v.is_empty()).unwrap_or("")
    }

    pub fn raw(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
}

pub(crate) fn decode_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
}

pub(crate) fn read_rows(path: &Path) -> Result<Vec<Row>, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = decode_text(&bytes);
    let mut reader = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(text.as_bytes());
    let mut records = reader.records();
    let Some(header) = records.next() else { return Ok(Vec::new()) };
    let header: Vec<String> = header.map_err(|e| e.to_string())?.iter().map(String::from).collect();
    let mut rows = Vec::new();
    for record in records {
        let record = record.map_err(|e| e.to_string())?;
        if record.is_empty() {
            continue;
        }
        let map = header.iter().cloned().zip(record.iter().map(String::from)).collect();
        rows.push(Row(map));
    }
    Ok(rows)
}
