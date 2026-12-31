//! KeePass: baza .kdbx (3.1 / 4.x), eksport XML (KeePass 2) i CSV (KeePass 1 / KeePassX).

use std::path::Path;

use indexmap::IndexMap;

use crate::kdbx::{self, KdbxError};
use crate::lastpass::or;
use crate::{csvutil, extract_totp, ImportItem, ImportResult, Importer};

const STANDARD_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
/// KeePassXC, wtyczka KeeOtp, KeePass 2.47+
const OTP_FIELDS: [&str; 3] = ["otp", "TOTP Seed", "TimeOtp-Secret-Base32"];

/// Limity parametrów wyprowadzania klucza z nagłówka .kdbx – sprawdzane PRZED otwarciem bazy, bo klucz liczony
/// jest jeszcze przed weryfikacją hasła (złośliwy plik mógłby zawiesić aplikację lub zająć GB RAM).
pub const MAX_KDBX_FILE_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_AES_ROUNDS: u64 = 50_000_000;
pub const MAX_ARGON2_MEMORY: u64 = 1024 * 1024 * 1024;
pub const MAX_ARGON2_ITERATIONS: u64 = 1000;
pub const MAX_ARGON2_PARALLELISM: u64 = 64;

pub fn parse(path: &Path, ext: &str, password: Option<&str>, keyfile: Option<&Path>) -> ImportResult {
    let mut result = ImportResult::new(Importer::KeePass.name());
    let outcome = match ext {
        ".kdbx" => {
            parse_kdbx(path, password, keyfile, &mut result);
            Ok(())
        }
        ".xml" => parse_xml(path, &mut result),
        ".csv" => parse_csv(path, &mut result),
        _ => {
            result.add_error(format!("Nieobsługiwane rozszerzenie: {ext}"));
            Ok(())
        }
    };
    if let Err(e) = outcome {
        result.add_error(format!("Błąd podczas wczytywania pliku KeePass: {e}"));
    }
    result.finish()
}

/// Opis problemu (plik odrzucony) albo `None`, gdy parametry nagłówka są rozsądne.
pub fn check_kdbx_header(path: &Path) -> Option<String> {
    let corrupt = || "Nie udało się odczytać nagłówka bazy KeePass – plik jest uszkodzony.".to_string();
    let Ok(meta) = std::fs::metadata(path) else { return Some(corrupt()) };
    if meta.len() > MAX_KDBX_FILE_BYTES {
        return Some("Plik bazy KeePass jest zbyt duży.".into());
    }
    let mut head = Vec::with_capacity(64 * 1024);
    let read = std::fs::File::open(path).and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 64 * 1024), &mut head));
    if read.is_err() || head.len() < 12 {
        return Some(corrupt());
    }
    if head[..8] != kdbx::SIGNATURE {
        return Some("To nie jest baza KeePass (.kdbx).".into());
    }
    let wide = u16::from_le_bytes([head[10], head[11]]) >= 4;
    let rounds = || Some("Baza KeePass ma nierealnie dużą liczbę rund szyfrowania – plik odrzucony.".to_string());
    let mut pos = 12;
    while pos < head.len() {
        let fid = head[pos];
        let (size, skip) = if wide {
            match head.get(pos + 1..pos + 5) {
                Some(b) => (u32::from_le_bytes(b.try_into().unwrap()) as usize, 5),
                None => return Some(corrupt()),
            }
        } else {
            match head.get(pos + 1..pos + 3) {
                Some(b) => (u16::from_le_bytes(b.try_into().unwrap()) as usize, 3),
                None => return Some(corrupt()),
            }
        };
        pos += skip;
        let data = &head[pos.min(head.len())..(pos.saturating_add(size)).min(head.len())];
        pos = pos.saturating_add(size);
        match fid {
            0 => break,
            6 if data.len() == 8 && u64::from_le_bytes(data.try_into().unwrap()) > MAX_AES_ROUNDS => return rounds(),
            11 => {
                let Some(params) = kdbx::variant_dict(data) else { return Some(corrupt()) };
                let int = |k: &str| params.get(k).and_then(kdbx::Variant::int).unwrap_or(0);
                if int("R") > MAX_AES_ROUNDS {
                    return rounds();
                }
                if int("M") > MAX_ARGON2_MEMORY || int("I") > MAX_ARGON2_ITERATIONS || int("P") > MAX_ARGON2_PARALLELISM {
                    return Some("Baza KeePass wymaga nierealnie dużo pamięci lub obliczeń (Argon2) – plik odrzucony.".into());
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_kdbx(path: &Path, password: Option<&str>, keyfile: Option<&Path>, result: &mut ImportResult) {
    let password = password.filter(|p| !p.is_empty());
    if password.is_none() && keyfile.is_none() {
        result.add_error("Do otwarcia bazy KeePass (.kdbx) wymagane jest hasło lub plik klucza.");
        return;
    }
    if let Some(problem) = check_kdbx_header(path) {
        result.add_error(problem);
        return;
    }
    let keyfile_data = match keyfile {
        None => None,
        Some(k) => {
            let mut data = Vec::new();
            let read = std::fs::File::open(k)
                .and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 10 * 1024 * 1024), &mut data));
            if let Err(e) = read {
                result.add_error(format!("Nie udało się odczytać pliku klucza: {e}"));
                return;
            }
            Some(data)
        }
    };
    let db = match std::fs::read(path).map_err(|e| KdbxError::Other(e.to_string())).and_then(|data| {
        kdbx::open(&data, password, keyfile_data.as_deref())
    }) {
        Ok(db) => db,
        Err(KdbxError::Password) => {
            result.add_error("Błędne hasło główne lub plik klucza bazy KeePass.");
            return;
        }
        Err(KdbxError::Other(message)) => {
            result.add_error(message);
            return;
        }
    };
    for entry in db.entries {
        let f = &entry.fields;
        let field = |k: &str| f.get(k).cloned().unwrap_or_default();
        let totp = OTP_FIELDS
            .iter()
            .map(|k| field(k).trim().to_string())
            .find(|raw| !raw.is_empty())
            .map(|raw| extract_totp(&raw))
            .unwrap_or_default();
        let custom_fields: IndexMap<String, String> = f
            .iter()
            .filter(|(k, _)| !STANDARD_FIELDS.contains(&k.as_str()) && !OTP_FIELDS.contains(&k.as_str()) && !k.starts_with("TimeOtp-"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        result.add_item(ImportItem {
            title: or(&field("Title"), "Bez tytułu"),
            category: or(&entry.group, "Loginy"),
            username: field("UserName"),
            password: field("Password"),
            url: field("URL"),
            totp_secret: totp,
            notes: field("Notes"),
            tags: entry.tags.clone(),
            custom_fields,
            ..Default::default()
        });
    }
}

fn parse_xml(path: &Path, result: &mut ImportResult) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = csvutil::decode_text(&bytes);
    let doc = roxmltree::Document::parse(&text).map_err(|e| e.to_string())?;
    let in_history = |n: &roxmltree::Node| n.ancestors().skip(1).any(|a| a.has_tag_name("History"));
    let find = |tag: &str| -> Vec<roxmltree::Node> {
        doc.root_element().descendants().skip(1).filter(|n| n.has_tag_name(tag) && !in_history(n)).collect()
    };
    let mut entries = find("Entry");
    if entries.is_empty() {
        entries = find("PwEntry");
    }
    for entry in entries {
        let mut fields: IndexMap<String, String> = IndexMap::new();
        for s in entry.children().filter(|c| c.has_tag_name("String")) {
            let child = |tag: &str| s.children().find(|c| c.has_tag_name(tag));
            let Some(key) = child("Key").and_then(|k| k.text()).filter(|k| !k.is_empty()) else { continue };
            let value = child("Value").and_then(|v| v.text()).unwrap_or("");
            fields.insert(key.to_string(), value.to_string());
        }
        let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
        let raw_totp = or(&get("otp"), &get("TOTP Seed"));
        let custom_fields = fields
            .iter()
            .filter(|(k, _)| !["Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP Seed"].contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        result.add_item(ImportItem {
            title: fields.get("Title").cloned().unwrap_or_else(|| "Bez tytułu".into()),
            username: get("UserName"),
            password: get("Password"),
            url: get("URL"),
            totp_secret: extract_totp(&raw_totp),
            notes: get("Notes"),
            custom_fields,
            ..Default::default()
        });
    }
    Ok(())
}

fn parse_csv(path: &Path, result: &mut ImportResult) -> Result<(), String> {
    for row in csvutil::read_rows(path)? {
        result.add_item(ImportItem {
            title: or(row.get(&["Account", "Title"]), "Bez tytułu"),
            username: row.get(&["Login Name", "Username"]).into(),
            password: row.get(&["Password"]).into(),
            url: row.get(&["Web Site", "URL"]).into(),
            notes: row.get(&["Comments", "Notes"]).into(),
            category: or(row.get(&["Group"]), "Loginy"),
            ..Default::default()
        });
    }
    Ok(())
}
