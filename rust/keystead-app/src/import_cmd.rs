//! Import z innych menedżerów haseł: analiza pliku (podgląd), wstawienie do sejfu według strategii duplikatów,
//! bezpieczne usunięcie niezaszyfrowanego eksportu i porządkowanie loginów „strona.pl, jan”.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keystead_import::{self as import, ImportResult, Importer, Strategy};
use serde_json::{json, Value};
use tauri::State;

use crate::commands::{blocking, mutate, R, LOCKED};
use crate::state::AppState;

struct Pending {
    source: PathBuf,
    result: ImportResult,
}

/// Wynik ostatniej analizy (z hasłami) – czyszczony po imporcie i przy blokadzie sejfu.
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
/// Plik eksportu, który wolno bezpiecznie usunąć (tylko ten, z którego właśnie zaimportowano).
static IMPORTED: Mutex<Option<PathBuf>> = Mutex::new(None);

pub(crate) fn clear() {
    PENDING.lock().unwrap().take();
    IMPORTED.lock().unwrap().take();
}

fn ensure_unlocked(st: &AppState) -> R<()> {
    st.unlocked.lock().unwrap().as_ref().map(|_| ()).ok_or_else(|| LOCKED.to_string())
}

#[tauri::command]
pub fn import_formats() -> Vec<&'static str> {
    import::IMPORTERS.iter().map(|i| i.name()).collect()
}

#[tauri::command]
pub fn import_detect(path: String) -> Option<&'static str> {
    import::detect_importer(Path::new(&path)).map(Importer::name)
}

#[tauri::command]
pub async fn import_analyze(
    state: State<'_, Arc<AppState>>,
    path: String,
    importer: Option<String>,
    password: Option<String>,
    keyfile: Option<String>,
) -> R<Value> {
    ensure_unlocked(&state)?;
    let path = PathBuf::from(path.trim());
    if !path.is_file() {
        return Err("Plik nie istnieje.".into());
    }
    let keyfile = keyfile.map(|k| PathBuf::from(k.trim())).filter(|k| !k.as_os_str().is_empty());
    if keyfile.as_ref().is_some_and(|k| !k.is_file()) {
        return Err("Wskazany plik klucza nie istnieje.".into());
    }
    let chosen = importer.as_deref().and_then(Importer::from_name);
    let source = path.clone();
    let result = blocking(move || {
        let password = password.as_deref().filter(|p| !p.is_empty());
        Ok(import::run_import(&path, chosen, password, keyfile.as_deref()))
    })
    .await?;
    let summary = json!({
        "format": result.source_format,
        "count": result.items.len(),
        "categories": result.categories_found,
        "errors": result.errors,
        "preview": result.items.iter().take(200).map(|i| i.to_value()).collect::<Vec<_>>(),
    });
    *PENDING.lock().unwrap() = (!result.items.is_empty()).then_some(Pending { source, result });
    Ok(summary)
}

#[tauri::command]
pub fn import_apply(state: State<'_, Arc<AppState>>, strategy: String) -> R<Value> {
    let pending = PENDING.lock().unwrap().take().ok_or("Najpierw przeanalizuj plik.")?;
    let stats = mutate(&state, |vault| Ok(import::apply_import(vault, &pending.result.items, Strategy::parse(&strategy))))?;
    let plaintext = import::is_plaintext_export(&pending.source) && pending.source.is_file();
    if plaintext {
        *IMPORTED.lock().unwrap() = Some(pending.source.clone());
    }
    Ok(json!({
        "added": stats.added, "updated": stats.updated, "skipped": stats.skipped,
        "plaintext": plaintext.then(|| pending.source.file_name().map(|n| n.to_string_lossy().into_owned())).flatten(),
    }))
}

/// Nadpisuje i usuwa plik eksportu, z którego właśnie zaimportowano (inne ścieżki są odrzucane).
#[tauri::command]
pub async fn import_delete_source() -> R<()> {
    let path = IMPORTED.lock().unwrap().take().ok_or("Brak pliku do usunięcia.")?;
    blocking(move || {
        import::secure_delete_file(&path)
            .map_err(|e| format!("Nie udało się usunąć pliku: {e}\nUsuń go ręcznie i opróżnij Kosz systemu."))
    })
    .await
}

#[tauri::command]
pub fn tidy_preview(state: State<'_, Arc<AppState>>) -> R<Vec<Value>> {
    crate::commands::with_vault(&state, |u| {
        Ok(import::untidy_entries(&u.vault)
            .into_iter()
            .filter_map(|(id, title, username)| {
                let e = u.vault.entries.get(&id).or_else(|| u.vault.trash.get(&id))?;
                Some(json!({"before": [e.title, e.username], "after": [title, username]}))
            })
            .collect())
    })
}

#[tauri::command]
pub fn tidy_apply(state: State<'_, Arc<AppState>>) -> R<usize> {
    mutate(&state, |vault| Ok(import::tidy_vault(vault)))
}
