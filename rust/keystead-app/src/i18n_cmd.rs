//! Język interfejsu: katalog tłumaczeń dla okien WebView i zmiana języka (zapis w `~/.keystead/language.json`).

use keystead_core::i18n;
use serde_json::{json, Value};

#[tauri::command]
pub fn i18n_catalog() -> Value {
    let lang = i18n::current_language();
    json!({"lang": lang, "catalog": i18n::catalog(&lang), "languages": i18n::LANGUAGES})
}

/// Zapisuje wybór i przeładowuje wszystkie okna – stan sejfu jest po stronie Rusta, więc nic się nie gubi.
#[tauri::command]
pub fn set_ui_language(lang: String) -> Result<(), String> {
    i18n::save_language(&lang)?;
    i18n::set_language(&lang);
    crate::state::emit("language-changed", json!(lang));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    /// Klucze t("…") / tn(…, "forma wielu") z plików interfejsu (bez interpretacji sekwencji poza \n i \").
    fn ui_keys() -> (BTreeSet<String>, BTreeSet<String>) {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/ui/js");
        let lit = r#""((?:[^"\\]|\\.)*)""#;
        let t_re = fancy_regex::Regex::new(&format!(r"\bt\({lit}")).unwrap();
        let tn_re = fancy_regex::Regex::new(&format!(r"\btn\([^,]+,\s*{lit},\s*{lit},\s*{lit}")).unwrap();
        let unescape = |s: &str| s.replace("\\n", "\n").replace("\\\"", "\"").replace("\\\\", "\\");
        let (mut keys, mut plurals) = (BTreeSet::new(), BTreeSet::new());
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("js") || path.ends_with("i18n.js") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            for c in t_re.captures_iter(&src) {
                keys.insert(unescape(c.unwrap().get(1).unwrap().as_str()));
            }
            for c in tn_re.captures_iter(&src) {
                plurals.insert(unescape(c.unwrap().get(3).unwrap().as_str()));
            }
        }
        (keys, plurals)
    }

    /// Każdy tekst interfejsu ma tłumaczenie angielskie – inaczej po angielsku zostałby po polsku.
    #[test]
    fn every_ui_text_has_english_translation() {
        let catalog = keystead_core::i18n::catalog("en");
        let (keys, plurals) = ui_keys();
        assert!(keys.len() > 500, "{}", keys.len());
        let missing: Vec<_> = keys.iter().filter(|k| !catalog.get(*k).is_some_and(|v| v.is_string())).collect();
        let missing_pl: Vec<_> = plurals.iter().filter(|k| !catalog.get(*k).is_some_and(|v| v.as_array().is_some_and(|a| a.len() == 2))).collect();
        if !missing.is_empty() || !missing_pl.is_empty() {
            let dump = std::env::temp_dir().join("keystead-missing-i18n.json");
            std::fs::write(&dump, serde_json::to_string_pretty(&serde_json::json!({"t": missing, "tn": missing_pl})).unwrap()).unwrap();
            panic!("brak {} tłumaczeń i {} form mnogich – lista w {}", missing.len(), missing_pl.len(), dump.display());
        }
    }

    /// Tłumaczenie używa tych samych pól {nazwa} co tekst polski.
    #[test]
    fn translations_keep_placeholders() {
        let re = fancy_regex::Regex::new(r"\{([A-Za-z_]\w*)\}").unwrap();
        let fields = |s: &str| re.captures_iter(s).map(|c| c.unwrap()[1].to_string()).collect::<BTreeSet<_>>();
        let (keys, _) = ui_keys();
        let catalog = keystead_core::i18n::catalog("en");
        let bad: Vec<_> = keys.iter()
            .filter_map(|k| catalog.get(k).and_then(|v| v.as_str()).map(|v| (k, v)))
            .filter(|(k, v)| !fields(v).is_subset(&fields(k)))
            .collect();
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
