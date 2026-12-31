//! Kopie zapasowe zaszyfrowanego pliku sejfu – port backups/* z 2.x: dysk lokalny / USB / udział sieciowy (z rotacją),
//! WebDAV (Nextcloud, NAS), Dysk Google, OneDrive i Dropbox (przez API po zalogowaniu OAuth albo do folderu
//! synchronizacji). Kopiowany jest zawsze zaszyfrowany plik – dostawca nigdy nie widzi haseł.

use std::path::{Path, PathBuf};
use std::time::Duration;

use keystead_core::crypto::sha256_hex;
use reqwest::blocking::Client;
use reqwest::Method;
use serde_json::{json, Map, Value};

use crate::oauth::{self, OAuthError};

pub const REMOTE_FOLDER: &str = "KeyStead-Backups";
pub const CLOUD_KEYS: [&str; 3] = ["google_drive", "onedrive", "dropbox"];
const RUNTIME_STATE_KEYS: [&str; 2] = ["oauth", "folder_id"];
const DRIVE: &str = "https://www.googleapis.com/drive/v3";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";

/// Klucz i nazwa dostawcy (kolejność jak w 2.x).
pub const PROVIDERS: [(&str, &str); 5] = [
    ("local", "Dysk lokalny / USB / Udział sieciowy"),
    ("webdav", "WebDAV (Nextcloud / ownCloud / NAS)"),
    ("google_drive", "Dysk Google"),
    ("onedrive", "Microsoft OneDrive"),
    ("dropbox", "Dropbox"),
];

pub fn provider_name(key: &str) -> &'static str {
    PROVIDERS.iter().find(|(k, _)| *k == key).map_or("?", |(_, n)| n)
}

#[derive(Debug, Clone)]
pub struct BackupStatus {
    pub provider_name: String,
    pub success: bool,
    pub destination_path: String,
    pub checksum: String,
    pub size_bytes: usize,
    pub error_message: Option<String>,
    pub timestamp: String,
}

impl BackupStatus {
    fn ok(key: &str, destination: impl Into<String>, data: &[u8]) -> Self {
        Self::new(key, true, destination.into(), sha256_hex(data), data.len(), None)
    }

    fn err(key: &str, message: impl Into<String>) -> Self {
        Self::new(key, false, String::new(), String::new(), 0, Some(message.into()))
    }

    fn new(key: &str, success: bool, destination_path: String, checksum: String, size_bytes: usize, error: Option<String>) -> Self {
        BackupStatus {
            provider_name: provider_name(key).into(),
            success,
            destination_path,
            checksum,
            size_bytes,
            error_message: error,
            timestamp: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "provider_name": self.provider_name, "success": self.success, "destination_path": self.destination_path,
            "checksum": self.checksum, "size_bytes": self.size_bytes, "error_message": self.error_message,
            "timestamp": self.timestamp,
        })
    }
}

fn text<'a>(cfg: &'a Map<String, Value>, key: &str) -> &'a str {
    cfg.get(key).and_then(Value::as_str).unwrap_or("")
}

fn local_dir(cfg: &Map<String, Value>) -> String {
    let p = text(cfg, "folder_path");
    if p.is_empty() { text(cfg, "local_dir").to_string() } else { p.to_string() }
}

fn backup_filename(vault: &Path, custom: Option<&str>) -> String {
    if let Some(c) = custom {
        return c.to_string();
    }
    let base = vault.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "sejf".into());
    format!("{base}_backup_{}.vault", chrono::Local::now().format("%Y%m%d_%H%M%S"))
}

fn client(timeout: u64) -> Client {
    Client::builder()
        .timeout(Duration::from_secs(timeout))
        .user_agent(format!("KeyStead-Desktop/{}", crate::APP_VERSION))
        .build()
        .expect("klient HTTP")
}

pub fn is_configured(key: &str, cfg: &Map<String, Value>) -> bool {
    match key {
        "local" => !local_dir(cfg).trim().is_empty(),
        "webdav" => !text(cfg, "url").trim().is_empty() && !text(cfg, "username").trim().is_empty(),
        _ => oauth::is_connected(cfg) || !text(cfg, "folder_path").trim().is_empty(),
    }
}

// ----------------------------------------------------------------- dysk lokalny
fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn local_test(cfg: &Map<String, Value>) -> (bool, String) {
    let dir = local_dir(cfg);
    if dir.is_empty() {
        return (false, "Ścieżka do katalogu kopii nie została podana.".into());
    }
    let probe = Path::new(&dir).join(format!(".keystead_write_test_{}", std::process::id()));
    let r = std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&probe, b"test")).and_then(|_| std::fs::remove_file(&probe));
    match r {
        Ok(()) => (true, format!("Katalog jest dostępny i zapisywalny: {dir}")),
        Err(e) => (false, format!("Błąd zapisu w wybranym katalogu: {e}")),
    }
}

fn local_upload(vault: &Path, data: &[u8], cfg: &Map<String, Value>, custom: Option<&str>) -> BackupStatus {
    let dir = local_dir(cfg);
    if dir.is_empty() {
        return BackupStatus::err("local", "Brak skonfigurowanego katalogu docelowego.");
    }
    let target = Path::new(&dir).join(backup_filename(vault, custom));
    let written = std::fs::create_dir_all(&dir).and_then(|_| write_synced(&target, data)).and_then(|_| std::fs::read(&target));
    match written {
        Err(e) => BackupStatus::err("local", format!("Błąd tworzenia kopii lokalnej: {e}")),
        Ok(back) if sha256_hex(&back) != sha256_hex(data) => BackupStatus {
            destination_path: target.display().to_string(),
            ..BackupStatus::err("local", "Niezgodność sumy kontrolnej SHA-256 po zapisie kopii lokalnej!")
        },
        Ok(_) => {
            let keep = cfg.get("max_backups").and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok())).unwrap_or(15);
            if keep > 0 {
                let base = vault.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                rotate(Path::new(&dir), &base, keep as usize);
            }
            BackupStatus::ok("local", target.display().to_string(), data)
        }
    }
}

/// Czy nazwa to dokładnie „<nazwa>_backup_RRRRMMDD_GGMMSS.vault” – rotacja nie rusza kopii innego sejfu.
pub fn is_rotated_name(name: &str, base: &str) -> bool {
    let Some(rest) = name.strip_prefix(base).and_then(|r| r.strip_prefix("_backup_")).and_then(|r| r.strip_suffix(".vault")) else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 15 && b[8] == b'_' && b.iter().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit())
}

fn rotate(dir: &Path, base: &str, keep: usize) {
    let Ok(read) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = read
        .flatten()
        .filter(|e| is_rotated_name(&e.file_name().to_string_lossy(), base))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, old) in files.into_iter().skip(keep) {
        let _ = std::fs::remove_file(old);
    }
}

// ----------------------------------------------------------------- WebDAV
/// Login i hasło WebDAV (Basic Auth) idą w nagłówku – bez HTTPS są widoczne w sieci.
/// (dozwolone, ostrzeżenie): http:// tylko w sieci lokalnej.
pub fn check_transport(url: &str) -> (bool, String) {
    let parsed = url::Url::parse(url).ok();
    let scheme = parsed.as_ref().map(|u| u.scheme().to_lowercase()).unwrap_or_default();
    if scheme == "https" {
        return (true, String::new());
    }
    let host = parsed.as_ref().and_then(|u| u.host_str()).map(|h| h.trim_matches(['[', ']']).to_lowercase());
    let Some(host) = host.filter(|_| scheme == "http") else {
        return (false, "Adres WebDAV musi zaczynać się od https://".into());
    };
    let local = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Ok(std::net::IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => host == "localhost" || [".local", ".lan", ".home.arpa"].iter().any(|s| host.ends_with(s)),
    };
    if !local {
        return (false, "Połączenie http:// przez internet wysłałoby login i hasło WebDAV otwartym tekstem. Użyj adresu https://".into());
    }
    (true, "⚠️ Połączenie bez szyfrowania (http://) – dopuszczalne tylko w zaufanej sieci domowej.".into())
}

fn join_url(base: &str, rel: &str) -> Option<url::Url> {
    let base = url::Url::parse(&format!("{}/", base.trim_end_matches('/'))).ok()?;
    base.join(rel.trim_start_matches('/')).ok()
}

fn webdav_request(c: &Client, method: &str, url: &str, cfg: &Map<String, Value>) -> reqwest::blocking::RequestBuilder {
    let rb = c.request(Method::from_bytes(method.as_bytes()).unwrap(), url);
    let (user, pwd) = (text(cfg, "username").trim(), text(cfg, "password").trim());
    if user.is_empty() && pwd.is_empty() { rb } else { rb.basic_auth(user, Some(pwd)) }
}

fn webdav_test(cfg: &Map<String, Value>) -> (bool, String) {
    let url = text(cfg, "url").trim();
    if url.is_empty() {
        return (false, "Brak podanego adresu URL serwera WebDAV.".into());
    }
    let (allowed, warning) = check_transport(url);
    if !allowed {
        return (false, warning);
    }
    let c = client(10);
    let resp = match webdav_request(&c, "PROPFIND", url, cfg).header("Depth", "0").send() {
        Ok(r) => r,
        Err(e) => return (false, format!("Nie można połączyć się z serwerem WebDAV: {e}")),
    };
    let code = resp.status().as_u16();
    let suffix = if warning.is_empty() { String::new() } else { format!("\n\n{warning}") };
    match code {
        200 | 207 => (true, format!("Połączenie z serwerem WebDAV udane! (Kod: {code}){suffix}")),
        401 => (false, "Błąd uwierzytelnienia: Niepoprawny login lub hasło/token aplikacji.".into()),
        404 => match webdav_request(&c, "OPTIONS", url, cfg).send() {
            Ok(r) if matches!(r.status().as_u16(), 200 | 204) => (true, "Połączenie z serwerem WebDAV udane (OPTIONS).".into()),
            _ => (false, format!("Zasób nie został odnaleziony (404): {url}")),
        },
        _ => (false, format!("Serwer zwrócił status {code}: {}", resp.status().canonical_reason().unwrap_or(""))),
    }
}

fn webdav_upload(vault: &Path, data: &[u8], cfg: &Map<String, Value>, custom: Option<&str>) -> BackupStatus {
    let base = text(cfg, "url").trim();
    if base.is_empty() {
        return BackupStatus::err("webdav", "Brak adresu URL WebDAV w konfiguracji.");
    }
    let (allowed, warning) = check_transport(base);
    if !allowed {
        return BackupStatus::err("webdav", warning);
    }
    let folder = match text(cfg, "remote_folder") {
        "" if !cfg.contains_key("remote_folder") => REMOTE_FOLDER.to_string(),
        f => f.trim_matches('/').to_string(),
    };
    let Some(folder_url) = join_url(base, &folder).map(|u| format!("{}/", u.as_str().trim_end_matches('/'))) else {
        return BackupStatus::err("webdav", "Nieprawidłowy adres WebDAV.");
    };
    let Some(target) = join_url(&folder_url, &backup_filename(vault, custom)) else {
        return BackupStatus::err("webdav", "Nieprawidłowy adres WebDAV.");
    };
    let _ = webdav_request(&client(10), "MKCOL", &folder_url, cfg).send();
    let put = webdav_request(&client(30), "PUT", target.as_str(), cfg)
        .header("Content-Type", "application/octet-stream")
        .body(data.to_vec())
        .send();
    match put {
        Ok(r) if matches!(r.status().as_u16(), 200 | 201 | 204) => BackupStatus::ok("webdav", target.as_str(), data),
        Ok(r) => BackupStatus {
            destination_path: target.to_string(),
            ..BackupStatus::err("webdav", format!("Błąd WebDAV ({}): {}", r.status().as_u16(), r.status().canonical_reason().unwrap_or("")))
        },
        Err(e) => BackupStatus::err("webdav", format!("Nieudane wysyłanie na WebDAV: {e}")),
    }
}

// ----------------------------------------------------------------- chmury
fn cloud_label(key: &str) -> &'static str {
    match key {
        "google_drive" => "Google Drive",
        "onedrive" => "OneDrive",
        _ => "Dropbox",
    }
}

fn folder_upload(key: &str, folder: &str, filename: &str, data: &[u8]) -> BackupStatus {
    let dir = Path::new(folder).join(REMOTE_FOLDER);
    let target = dir.join(filename);
    match std::fs::create_dir_all(&dir).and_then(|_| write_synced(&target, data)) {
        Ok(()) => BackupStatus::ok(key, target.display().to_string(), data),
        Err(e) => BackupStatus::err(key, format!("Błąd zapisu do folderu {}: {e}", cloud_label(key))),
    }
}

/// Nazwa konta po zalogowaniu (e-mail), pokazywana w ustawieniach.
pub fn fetch_account_name(key: &str, token: &str) -> String {
    let c = client(10);
    let fallback = match key {
        "google_drive" => "Konto Google",
        "onedrive" => "Konto Microsoft",
        _ => "Konto Dropbox",
    };
    let resp = match key {
        "google_drive" => c.get(format!("{DRIVE}/about?fields=user")).bearer_auth(token).send(),
        "onedrive" => c.get(format!("{GRAPH}/me")).bearer_auth(token).send(),
        _ => c.post("https://api.dropboxapi.com/2/users/get_current_account").bearer_auth(token).send(),
    };
    let Some(v) = resp.ok().filter(|r| r.status().as_u16() == 200).and_then(|r| r.json::<Value>().ok()) else {
        return fallback.into();
    };
    let candidates = match key {
        "google_drive" => vec![v.pointer("/user/emailAddress"), v.pointer("/user/displayName")],
        "onedrive" => vec![v.get("userPrincipalName"), v.get("mail"), v.get("displayName")],
        _ => vec![v.get("email"), v.pointer("/name/display_name")],
    };
    candidates.into_iter().flatten().filter_map(Value::as_str).find(|s| !s.is_empty()).unwrap_or(fallback).to_string()
}

fn cloud_test(key: &str, cfg: &mut Map<String, Value>) -> (bool, String) {
    let folder = text(cfg, "folder_path").trim().to_string();
    let token = match oauth::access_token(key, cfg) {
        Ok(t) => t,
        Err(OAuthError(e)) => return (false, e),
    };
    if let Some(token) = token {
        let c = client(10);
        let resp = match key {
            "google_drive" => c.get(format!("{DRIVE}/about?fields=user")).bearer_auth(&token).send(),
            "onedrive" => c.get(format!("{GRAPH}/me/drive")).bearer_auth(&token).send(),
            _ => c.post("https://api.dropboxapi.com/2/users/get_current_account").bearer_auth(&token).send(),
        };
        return match resp {
            Err(e) => (false, format!("Błąd połączenia z {}: {e}", cloud_label(key))),
            Ok(r) => match r.status().as_u16() {
                200 => {
                    let v: Value = r.json().unwrap_or_default();
                    match key {
                        "google_drive" => (true, format!("Połączono z Dyskiem Google ({}).",
                            v.pointer("/user/emailAddress").and_then(Value::as_str).unwrap_or("konto Google"))),
                        "onedrive" => {
                            let free = v.pointer("/quota/remaining").and_then(Value::as_f64).unwrap_or(0.0) / 1024f64.powi(3);
                            (true, format!("Połączono z OneDrive ({free:.1} GB wolnego miejsca)."))
                        }
                        _ => (true, format!("Połączono z Dropbox ({}).", v.get("email").and_then(Value::as_str).unwrap_or("konto Dropbox"))),
                    }
                }
                401 => (false, format!("Sesja {} wygasła – zaloguj się ponownie.", cloud_label(key))),
                code => (false, format!("Błąd {} API: {code}", cloud_label(key))),
            },
        };
    }
    if !folder.is_empty() {
        return if Path::new(&folder).is_dir() {
            (true, format!("Folder {} dostępny: {folder}", cloud_label(key)))
        } else {
            (false, format!("Folder {} nie istnieje: {folder}", cloud_label(key)))
        };
    }
    let account = match key {
        "google_drive" => "Google",
        "onedrive" => "Microsoft",
        _ => "Dropbox",
    };
    (false, format!("Zaloguj się kontem {account} lub wybierz folder {}.", cloud_label(key)))
}

fn api_error(key: &str, r: reqwest::blocking::Response) -> BackupStatus {
    let code = r.status().as_u16();
    let body: String = r.text().unwrap_or_default().chars().take(300).collect();
    BackupStatus::err(key, format!("Błąd {} API ({code}): {body}", cloud_label(key)))
}

fn drive_folder(c: &Client, token: &str, cfg: &mut Map<String, Value>) -> Option<String> {
    const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
    if let Some(cached) = cfg.get("folder_id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from) {
        let r = c.get(format!("{DRIVE}/files/{cached}?fields=id,trashed")).bearer_auth(token).send().ok();
        if let Some(v) = r.filter(|r| r.status().as_u16() == 200).and_then(|r| r.json::<Value>().ok()) {
            if v.get("trashed") != Some(&Value::Bool(true)) {
                return Some(cached);
            }
        }
    }
    let q = format!("name='{REMOTE_FOLDER}' and mimeType='{FOLDER_MIME}' and trashed=false");
    let found = c.get(format!("{DRIVE}/files")).bearer_auth(token).query(&[("q", q.as_str()), ("fields", "files(id)")]).send().ok();
    let id = found
        .filter(|r| r.status().as_u16() == 200)
        .and_then(|r| r.json::<Value>().ok())
        .and_then(|v| v.pointer("/files/0/id").and_then(Value::as_str).map(String::from));
    let id = id.or_else(|| {
        let created = c.post(format!("{DRIVE}/files?fields=id")).bearer_auth(token).json(&json!({"name": REMOTE_FOLDER, "mimeType": FOLDER_MIME})).send().ok()?;
        if !matches!(created.status().as_u16(), 200 | 201) {
            return None;
        }
        created.json::<Value>().ok()?.get("id")?.as_str().map(String::from)
    })?;
    cfg.insert("folder_id".into(), Value::String(id.clone()));
    Some(id)
}

fn cloud_api_upload(key: &str, token: &str, data: &[u8], filename: &str, cfg: &mut Map<String, Value>) -> BackupStatus {
    let c = client(60);
    let sent = match key {
        "google_drive" => {
            let folder = drive_folder(&client(10), token, cfg);
            let mut meta = json!({"name": filename, "mimeType": "application/octet-stream"});
            if let Some(id) = &folder {
                meta["parents"] = json!([id]);
            }
            let boundary = format!("keystead{}", keystead_core::crypto::sha256_hex(&keystead_core::crypto::random_bytes::<16>()));
            let mut body = format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
            body.extend_from_slice(data);
            body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let where_ = if folder.is_some() { format!("/{REMOTE_FOLDER}/{filename}") } else { filename.to_string() };
            c.post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id")
                .bearer_auth(token)
                .header("Content-Type", format!("multipart/related; boundary={boundary}"))
                .body(body)
                .send()
                .map(|r| (r, format!("Dysk Google: {where_}")))
        }
        "onedrive" => {
            let path = percent_encoding::utf8_percent_encode(&format!("{REMOTE_FOLDER}/{filename}"), PATH_SET).to_string();
            c.put(format!("{GRAPH}/me/drive/root:/{path}:/content"))
                .bearer_auth(token)
                .header("Content-Type", "application/octet-stream")
                .body(data.to_vec())
                .send()
                .map(|r| (r, format!("OneDrive: /{REMOTE_FOLDER}/{filename}")))
        }
        _ => {
            let remote = match text(cfg, "remote_path") {
                "" => format!("/{REMOTE_FOLDER}"),
                r => r.trim_end_matches('/').to_string(),
            };
            let dest = format!("{remote}/{filename}");
            let arg = json!({"path": dest, "mode": "overwrite", "autorename": false, "mute": true});
            c.post("https://content.dropboxapi.com/2/files/upload")
                .bearer_auth(token)
                .header("Dropbox-API-Arg", ascii_json(&arg))
                .header("Content-Type", "application/octet-stream")
                .body(data.to_vec())
                .send()
                .map(|r| (r, format!("Dropbox: {dest}")))
        }
    };
    match sent {
        Ok((r, dest)) if matches!(r.status().as_u16(), 200 | 201) => BackupStatus::ok(key, dest, data),
        Ok((r, _)) => api_error(key, r),
        Err(e) => BackupStatus::err(key, format!("Błąd wysyłania do {}: {e}", cloud_label(key))),
    }
}

/// Jak `quote()` z Pythona: zostawia litery, cyfry, `_.-~` i `/`.
const PATH_SET: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC.remove(b'_').remove(b'.').remove(b'-').remove(b'~').remove(b'/');

/// JSON w nagłówku HTTP musi być ASCII (jak `json.dumps` z domyślnym ensure_ascii).
fn ascii_json(v: &Value) -> String {
    v.to_string().chars().fold(String::new(), |mut out, ch| {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
        out
    })
}

fn cloud_upload(key: &str, vault: &Path, data: &[u8], cfg: &mut Map<String, Value>, custom: Option<&str>) -> BackupStatus {
    let filename = backup_filename(vault, custom);
    let folder = text(cfg, "folder_path").trim().to_string();
    match oauth::access_token(key, cfg) {
        Err(OAuthError(e)) => BackupStatus::err(key, e),
        Ok(Some(token)) => cloud_api_upload(key, &token, data, &filename, cfg),
        Ok(None) if !folder.is_empty() => folder_upload(key, &folder, &filename, data),
        Ok(None) => BackupStatus::err(key, format!("Brak konfiguracji {}.", cloud_label(key))),
    }
}

// ----------------------------------------------------------------- menedżer
pub fn test_provider(key: &str, cfg: &mut Map<String, Value>) -> (bool, String) {
    match key {
        "local" => local_test(cfg),
        "webdav" => webdav_test(cfg),
        k if CLOUD_KEYS.contains(&k) => cloud_test(k, cfg),
        _ => (false, format!("Nieznany dostawca kopii: {key}")),
    }
}

pub fn backup_to_provider(key: &str, vault: &Path, cfg: &mut Map<String, Value>, custom: Option<&str>) -> BackupStatus {
    let data = match std::fs::read(vault) {
        Ok(d) => d,
        Err(_) => return BackupStatus::err(key, "Plik źródłowy sejfu nie istnieje."),
    };
    match key {
        "local" => local_upload(vault, &data, cfg, custom),
        "webdav" => webdav_upload(vault, &data, cfg, custom),
        k if CLOUD_KEYS.contains(&k) => cloud_upload(k, vault, &data, cfg, custom),
        _ => BackupStatus::err(key, format!("Nieznany dostawca: {key}")),
    }
}

fn enabled(cfg: &Map<String, Value>) -> bool {
    cfg.get("enabled").is_some_and(|v| v.as_bool().unwrap_or(false))
}

/// Kopie na wszystkich skonfigurowanych (i włączonych) miejscach. `destinations` to ustawienie sejfu
/// „backup_destinations” – zmieniane w miejscu (odświeżone tokeny, ID folderu na Dysku Google).
pub fn backup_to_all_configured(vault: &Path, destinations: &mut Map<String, Value>) -> Vec<BackupStatus> {
    let mut results = Vec::new();
    let mut local = destinations.get("local").and_then(Value::as_object).cloned().unwrap_or_else(|| {
        let mut m = Map::new();
        m.insert("folder_path".into(), destinations.get("local_dir").cloned().unwrap_or(Value::String(String::new())));
        m
    });
    if is_configured("local", &local) {
        results.push(backup_to_provider("local", vault, &mut local, None));
    }
    for key in ["webdav", "google_drive", "onedrive", "dropbox"] {
        if let Some(Value::Object(cfg)) = destinations.get_mut(key) {
            if enabled(cfg) && is_configured(key, cfg) {
                results.push(backup_to_provider(key, vault, cfg, None));
            }
        }
    }
    results
}

/// Przenosi stan zmieniony podczas kopii (odświeżone tokeny OAuth, ID folderu w chmurze) z kopii ustawień użytej
/// w tle do ustawień sejfu. `original` – stan z chwili startu kopii: gdy użytkownik w międzyczasie wylogował się
/// albo zalogował na INNE konto, tokeny starego konta nie wracają. Zwraca true, gdy coś się zmieniło.
pub fn merge_runtime_state(target: &mut Map<String, Value>, source: &Map<String, Value>, original: Option<&Map<String, Value>>) -> bool {
    let refresh = |m: Option<&Value>| m.and_then(|c| c.get("oauth")).and_then(|o| o.get("refresh_token")).and_then(Value::as_str).unwrap_or("").to_string();
    let mut changed = false;
    for key in CLOUD_KEYS {
        let empty = Map::new();
        let src = source.get(key).and_then(Value::as_object).unwrap_or(&empty);
        let Some(Value::Object(dst)) = target.get_mut(key) else { continue };
        let live = refresh(Some(&Value::Object(dst.clone())));
        if live.is_empty() && !refresh(Some(&Value::Object(src.clone()))).is_empty() {
            continue; // użytkownik w międzyczasie się wylogował
        }
        if let Some(orig) = original {
            if live != refresh(orig.get(key)) {
                continue; // konto zmienione w trakcie kopii – zostaje nowe
            }
        }
        for field in RUNTIME_STATE_KEYS {
            if let Some(v) = src.get(field) {
                if dst.get(field) != Some(v) {
                    dst.insert(field.into(), v.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Tymczasowa kopia pliku sejfu (ta sama nazwa) na czas wysyłki – długi upload nie blokuje zapisu sejfu.
pub struct Snapshot {
    dir: PathBuf,
    pub path: PathBuf,
}

impl Snapshot {
    pub fn of(vault: &Path) -> std::io::Result<Snapshot> {
        let dir = std::env::temp_dir().join(format!("keystead_backup_{}", keystead_core::crypto::sha256_hex(&keystead_core::crypto::random_bytes::<8>())[..12].to_string()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(vault.file_name().unwrap_or_default());
        if let Err(e) = std::fs::copy(vault, &path) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok(Snapshot { dir, path })
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn transport_rules() {
        assert!(check_transport("https://cloud.example.com/dav").0);
        assert_eq!(check_transport("http://192.168.1.10/dav").0, true);
        assert_eq!(check_transport("http://nas.local/dav").0, true);
        assert!(!check_transport("http://cloud.example.com/dav").0);
        assert!(!check_transport("ftp://x").0);
    }

    #[test]
    fn rotation_name_is_exact() {
        assert!(is_rotated_name("sejf_backup_20261231_235959.vault", "sejf"));
        assert!(!is_rotated_name("a_backup_20261231_235959.vault", "sejf"));
        assert!(!is_rotated_name("sejf_backup_x_20261231_235959.vault", "sejf"));
        assert!(!is_rotated_name("sejf_backup_2026123_235959.vault", "sejf"));
    }

    #[test]
    fn local_backup_rotates_and_verifies() {
        let dir = std::env::temp_dir().join(format!("ks-backup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("sejf.vault");
        std::fs::write(&vault, b"SECVAULT-dane").unwrap();
        let out = dir.join("kopie");
        for i in 0..4 {
            let name = format!("sejf_backup_2026010{i}_120000.vault");
            let mut cfg = map(json!({"folder_path": out.display().to_string(), "max_backups": 3}));
            let s = backup_to_provider("local", &vault, &mut cfg, Some(&name));
            assert!(s.success, "{:?}", s.error_message);
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::write(out.join("inny_backup_20260101_120000.vault"), b"x").unwrap();
        let mut cfg = map(json!({"folder_path": out.display().to_string(), "max_backups": 3}));
        let s = backup_to_provider("local", &vault, &mut cfg, None);
        assert_eq!(s.checksum, sha256_hex(b"SECVAULT-dane"));
        let names: Vec<String> = std::fs::read_dir(&out).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names.iter().filter(|n| is_rotated_name(n, "sejf")).count(), 3);
        assert!(names.contains(&"inny_backup_20260101_120000.vault".to_string()), "kopie innego sejfu zostają");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn merge_keeps_new_account_and_logout() {
        let original = map(json!({"onedrive": {"oauth": {"refresh_token": "A"}}, "google_drive": {"oauth": {"refresh_token": "G"}}, "dropbox": {"oauth": {"refresh_token": "D"}}}));
        let source = map(json!({"onedrive": {"oauth": {"refresh_token": "A2"}}, "google_drive": {"oauth": {"refresh_token": "G"}, "folder_id": "f1"}, "dropbox": {"oauth": {"refresh_token": "D2"}}}));
        let mut target = map(json!({"onedrive": {"oauth": {"refresh_token": "A"}}, "google_drive": {"oauth": {"refresh_token": "NEW"}}, "dropbox": {"oauth": {}}}));
        assert!(merge_runtime_state(&mut target, &source, Some(&original)));
        assert_eq!(target["onedrive"]["oauth"]["refresh_token"], "A2", "odświeżony token wraca");
        assert_eq!(target["google_drive"]["oauth"]["refresh_token"], "NEW", "nowe konto zostaje");
        assert!(target["google_drive"].get("folder_id").is_none());
        assert_eq!(target["dropbox"]["oauth"], json!({}), "wylogowanie zostaje");
    }

    #[test]
    fn dropbox_header_is_ascii() {
        assert_eq!(ascii_json(&json!({"path": "/Kopie/sejf ż.vault"})), r#"{"path":"/Kopie/sejf \u017c.vault"}"#);
    }
}
