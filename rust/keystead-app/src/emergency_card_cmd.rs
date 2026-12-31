//! Karta awaryjna (PDF): zbiera dane sejfu, na życzenie tworzy nowy kod odzyskiwania i zapisuje stronę A4
//! do PDF silnikiem WebView2 (PrintToPdf) – bez okna drukowania i bez dodatkowych bibliotek.

use crate::commands::{blocking, err, new_recovery_code, R, LOCKED};
use crate::state::{AppState, Target};
use keystead_core::emergency_card::{self, CardInfo};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use tauri::{AppHandle, State};

#[derive(Serialize)]
pub struct CardResult {
    /// Nowy kod odzyskiwania – interfejs pokazuje go, gdy zapis PDF się nie udał.
    code: Option<String>,
    error: Option<String>,
}

/// Porównanie hasła bez wczesnego wyjścia (jak `hmac.compare_digest` w 2.x).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[tauri::command]
pub async fn emergency_card_save(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    path: String,
    new_code: bool,
    password_box: bool,
    password: Option<String>,
) -> R<CardResult> {
    let st = state.inner().clone();
    let (info, code) = blocking(move || {
        if new_code {
            st.saver.flush();
        }
        let mut guard = st.unlocked.lock().unwrap();
        let u = guard.as_mut().ok_or(LOCKED)?;
        let mut code = String::new();
        if new_code {
            let entered = zeroize::Zeroizing::new(password.unwrap_or_default());
            if !same(entered.as_bytes(), u.password.as_bytes()) {
                return Err("Nieprawidłowe hasło główne.".into());
            }
            code = new_recovery_code(&st, u)?;
        }
        let (server, location, account) = match &u.target {
            Target::Sync(s) => {
                let s = s.lock().unwrap();
                (true, s.profile.url.clone(), s.profile.account_name.clone())
            }
            Target::File(p) => (false, p.display().to_string(), String::new()),
        };
        let ring = u.keyring.lock().unwrap();
        let info = CardInfo {
            vault_name: u.vault.name.clone(),
            server,
            download_url: emergency_card::download_url(server.then_some(location.as_str())),
            location,
            account,
            keyfile: u.keyfile.is_some(),
            yubikey: ring.as_ref().is_some_and(|r| matches!(r.yubikey(), Ok(Some(_)))),
            recovery_code: code.clone(),
            has_recovery: ring.as_ref().is_some_and(|r| r.has_recovery_code()),
            org_recovery: ring.as_ref().is_some_and(|r| r.org_key_id().is_some()),
            password_box,
        };
        Ok((info, code))
    })
    .await?;
    let html = zeroize::Zeroizing::new(emergency_card::render_html(&info, &chrono::Local::now().format("%d.%m.%Y").to_string()));
    let code = (!code.is_empty()).then_some(code);
    match write_pdf(&app, &html, PathBuf::from(&path)).await {
        Ok(()) => {
            use tauri_plugin_opener::OpenerExt;
            // Testy interfejsu (tylko kompilacja debug) nie otwierają przeglądarki PDF użytkownika.
            if !(cfg!(debug_assertions) && std::env::var_os("KEYSTEAD_TEST_NO_OPEN").is_some()) {
                let _ = app.opener().open_path(&path, None::<&str>);
            }
            Ok(CardResult { code, error: None })
        }
        Err(e) => Ok(CardResult { code, error: Some(e) }),
    }
}

/// Niewidoczne okno z kartą → PrintToPdf → zamknięcie okna.
#[cfg(windows)]
async fn write_pdf(app: &AppHandle, html: &str, path: PathBuf) -> R<()> {
    use tauri::webview::PageLoadEvent;
    use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

    const LABEL: &str = "card";
    if let Some(old) = app.get_webview_window(LABEL) {
        let _ = old.destroy();
    }
    let (tx, rx) = mpsc::channel::<R<()>>();
    // Treść trafia do pustej strony skryptem startowym – karta nie korzysta z IPC ani z sieci.
    let script = format!(
        "document.addEventListener('DOMContentLoaded',()=>{{const d=new DOMParser().parseFromString({},'text/html');\
         document.replaceChild(document.adoptNode(d.documentElement),document.documentElement);}});",
        serde_json::to_string(html).map_err(err)?
    );
    let done = Arc::new(std::sync::Mutex::new(Some(tx)));
    let target = path.clone();
    let window = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("card.html".into()))
        .title("KeyStead – karta awaryjna")
        .inner_size(800.0, 1100.0)
        .visible(false)
        .skip_taskbar(true)
        .initialization_script(&script)
        .on_page_load(move |webview, payload| {
            if payload.event() != PageLoadEvent::Finished {
                return;
            }
            let Some(tx) = done.lock().unwrap().take() else { return };
            let target = target.clone();
            let failed = tx.clone();
            if let Err(e) = webview.with_webview(move |pw| {
                if let Err(e) = print_to_pdf(pw, &target, tx.clone()) {
                    let _ = tx.send(Err(e));
                }
            }) {
                let _ = failed.send(Err(err(e)));
            }
        })
        .build()
        .map_err(err)?;
    let result = blocking(move || {
        rx.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| Err("Przekroczono czas tworzenia PDF.".into()))
    })
    .await;
    let _ = window.destroy();
    result?;
    match std::fs::metadata(&path) {
        Ok(m) if m.len() > 0 => Ok(()),
        _ => Err("Plik PDF nie został zapisany.".into()),
    }
}

#[cfg(windows)]
fn print_to_pdf(pw: tauri::webview::PlatformWebview, path: &std::path::Path, tx: mpsc::Sender<R<()>>) -> R<()> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment6, ICoreWebView2_7, COREWEBVIEW2_PRINT_ORIENTATION_PORTRAIT,
    };
    use webview2_com::PrintToPdfCompletedHandler;
    use windows::core::{Interface, HSTRING};

    let fail = |e: windows::core::Error| format!("Nie udało się utworzyć PDF ({e}).");
    unsafe {
        let core = pw.controller().CoreWebView2().map_err(fail)?;
        let webview7: ICoreWebView2_7 = core.cast().map_err(fail)?;
        let env: ICoreWebView2Environment6 = pw.environment().cast().map_err(fail)?;
        let settings = env.CreatePrintSettings().map_err(fail)?;
        settings.SetOrientation(COREWEBVIEW2_PRINT_ORIENTATION_PORTRAIT).map_err(fail)?;
        settings.SetPageWidth(8.27).map_err(fail)?; // A4 w calach
        settings.SetPageHeight(11.69).map_err(fail)?;
        settings.SetMarginTop(0.0).map_err(fail)?;
        settings.SetMarginBottom(0.0).map_err(fail)?;
        settings.SetMarginLeft(0.0).map_err(fail)?;
        settings.SetMarginRight(0.0).map_err(fail)?;
        settings.SetShouldPrintBackgrounds(true).map_err(fail)?;
        settings.SetShouldPrintHeaderAndFooter(false).map_err(fail)?;
        let handler = PrintToPdfCompletedHandler::create(Box::new(move |result, ok| {
            let _ = tx.send(match result {
                Ok(()) if ok => Ok(()),
                Ok(()) => Err("Nie udało się zapisać pliku PDF – sprawdź, czy folder istnieje i nie jest tylko do odczytu.".into()),
                Err(e) => Err(fail(e)),
            });
            Ok(())
        }));
        webview7.PrintToPdf(&HSTRING::from(path.as_os_str()), &settings, &handler).map_err(fail)?;
    }
    Ok(())
}

#[cfg(not(windows))]
async fn write_pdf(_app: &AppHandle, _html: &str, _path: PathBuf) -> R<()> {
    Err("Zapis karty do PDF działa na razie tylko w Windows.".into())
}
