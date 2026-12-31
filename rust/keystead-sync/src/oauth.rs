//! Logowanie OAuth 2.0 do chmur (OneDrive, Dysk Google, Dropbox) – port backups/oauth.py z 2.x.
//!
//! Authorization Code + PKCE z przekierowaniem na lokalny port (RFC 8252): aplikacja nasłuchuje na
//! http://localhost:53682/, otwiera stronę logowania dostawcy w przeglądarce i wymienia jednorazowy kod na tokeny.
//! Hasło do konta chmury nigdy nie trafia do aplikacji. Tokeny są trzymane w ustawieniach sejfu (zaszyfrowane),
//! identyfikatory aplikacji (Client ID) w ~/.keystead/config.json, sekcja "oauth_clients".

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use keystead_core::crypto::random_bytes;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const REDIRECT_PORT: u16 = 53682;
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

pub struct Provider {
    pub key: &'static str,
    pub label: &'static str,
    auth_url: &'static str,
    token_url: &'static str,
    scope: &'static str,
    redirect_host: &'static str,
    extra_auth_params: &'static [(&'static str, &'static str)],
    pub needs_secret: bool,
}

pub const PROVIDERS: [Provider; 3] = [
    Provider {
        key: "onedrive",
        label: "Microsoft",
        auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        scope: "Files.ReadWrite User.Read offline_access",
        redirect_host: "localhost",
        extra_auth_params: &[("prompt", "select_account")],
        needs_secret: false,
    },
    Provider {
        key: "google_drive",
        label: "Google",
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
        token_url: "https://oauth2.googleapis.com/token",
        // drive.file: dostęp wyłącznie do plików utworzonych przez tę aplikację
        scope: "https://www.googleapis.com/auth/drive.file openid email",
        redirect_host: "127.0.0.1",
        extra_auth_params: &[("access_type", "offline"), ("prompt", "consent select_account")],
        needs_secret: true,
    },
    Provider {
        key: "dropbox",
        label: "Dropbox",
        auth_url: "https://www.dropbox.com/oauth2/authorize",
        token_url: "https://api.dropboxapi.com/oauth2/token",
        scope: "",
        redirect_host: "localhost",
        extra_auth_params: &[("token_access_type", "offline")],
        needs_secret: false,
    },
];

#[derive(Debug)]
pub struct OAuthError(pub String);

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OAuthError {}

fn fail<T>(message: impl Into<String>) -> Result<T, OAuthError> {
    Err(OAuthError(message.into()))
}

pub fn provider(key: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.key == key)
}

pub(crate) fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

// ----------------------------------------------------------------- Client ID
fn read_config() -> Map<String, Value> {
    std::fs::read_to_string(keystead_core::paths::config_file())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

/// (client_id, client_secret) dostawcy z konfiguracji użytkownika.
pub fn client_config(key: &str) -> (String, String) {
    let cfg = read_config();
    let user = cfg.get("oauth_clients").and_then(|c| c.get(key));
    let get = |k: &str| user.and_then(|u| u.get(k)).and_then(Value::as_str).unwrap_or("").to_string();
    (get("client_id"), get("client_secret"))
}

pub fn save_client_config(key: &str, client_id: &str, client_secret: &str) -> std::io::Result<()> {
    let mut data = read_config();
    let clients = data.entry("oauth_clients").or_insert_with(|| json!({}));
    if !clients.is_object() {
        *clients = json!({});
    }
    clients[key] = json!({"client_id": client_id.trim(), "client_secret": client_secret.trim()});
    let path = keystead_core::paths::config_file();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&Value::Object(data)).unwrap_or_default())
}

pub fn is_client_configured(key: &str) -> bool {
    let Some(p) = provider(key) else { return false };
    let (id, secret) = client_config(key);
    !id.is_empty() && (!secret.is_empty() || !p.needs_secret)
}

pub fn redirect_uri(p: &Provider) -> String {
    format!("http://{}:{REDIRECT_PORT}/", p.redirect_host)
}

fn b64url(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// (verifier, challenge) dla PKCE S256.
pub fn pkce_pair() -> (String, String) {
    let verifier = b64url(&random_bytes::<48>());
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn authorization_url(p: &Provider, client_id: &str, state: &str, challenge: &str) -> String {
    let mut url = url::Url::parse(p.auth_url).expect("adres logowania");
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect_uri(p))
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        if !p.scope.is_empty() {
            q.append_pair("scope", p.scope);
        }
        for (k, v) in p.extra_auth_params {
            q.append_pair(k, v);
        }
    }
    url.into()
}

// ----------------------------------------------------------------- serwer przekierowania
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
}

fn page(ok: bool, message: &str) -> String {
    let title = if ok { "✅ Zalogowano pomyślnie" } else { "❌ Logowanie nieudane" };
    format!(
        "<!doctype html><html lang=\"pl\"><meta charset=\"utf-8\"><title>KeyStead Manager</title>\
         <body style=\"font-family:Segoe UI,sans-serif;background:#090d16;color:#f8fafc;display:flex;align-items:center;\
         justify-content:center;height:100vh;margin:0\"><div style=\"text-align:center\"><h1>{title}</h1>\
         <p style=\"color:#94a3b8\">{}</p></div></body></html>",
        html_escape(message)
    )
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Obsługuje jedno połączenie: Some(parametry), gdy to przekierowanie z właściwym `state`.
fn handle(stream: TcpStream, expected_state: &str) -> Option<Map<String, Value>> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.by_ref().take(8192).read_line(&mut line).ok()?;
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    let parsed = url::Url::parse(&format!("http://localhost{target}")).ok();
    let mut params = Map::new();
    if let Some(u) = &parsed {
        for (k, v) in u.query_pairs() {
            params.entry(k.into_owned()).or_insert(Value::String(v.into_owned()));
        }
    }
    let text = |k: &str| params.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut stream = stream;
    // Odpowiedź bez właściwego `state` (np. obrazek z obcej strony) jest ignorowana – nie przerywa logowania
    if (!params.contains_key("code") && !params.contains_key("error")) || !constant_eq(&text("state"), expected_state) {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return None;
    }
    let ok = params.contains_key("code");
    let message = if ok {
        "Możesz zamknąć tę kartę i wrócić do KeyStead Manager.".to_string()
    } else {
        let d = text("error_description");
        if d.is_empty() { text("error") } else { d }
    };
    let body = page(ok, &message);
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    Some(params)
}

fn wait_for_redirect(listener: TcpListener, expected_state: &str, cancel: &AtomicBool) -> Result<Map<String, Value>, OAuthError> {
    listener.set_nonblocking(true).ok();
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).ok();
                if let Some(params) = handle(stream, expected_state) {
                    if let Some(e) = params.get("error") {
                        let d = params.get("error_description").and_then(Value::as_str).filter(|d| !d.is_empty());
                        return fail(format!("Dostawca odrzucił logowanie: {}", d.unwrap_or(e.as_str().unwrap_or(""))));
                    }
                    return Ok(params);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return fail("Logowanie anulowane.");
    }
    fail("Upłynął czas na zalogowanie w przeglądarce.")
}

fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(format!("KeyStead-Desktop/{}", crate::APP_VERSION))
        .build()
        .expect("klient HTTP")
}

fn token_request(p: &Provider, mut form: Vec<(&str, String)>) -> Result<Map<String, Value>, OAuthError> {
    let (id, secret) = client_config(p.key);
    form.push(("client_id", id));
    if !secret.is_empty() {
        form.push(("client_secret", secret));
    }
    let resp = http()
        .post(p.token_url)
        .form(&form)
        .send()
        .map_err(|e| OAuthError(format!("Brak połączenia z serwerem logowania: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().unwrap_or_default();
    let payload: Map<String, Value> = serde_json::from_str(&text).unwrap_or_default();
    if status != 200 || !payload.contains_key("access_token") {
        let detail = ["error_description", "error"]
            .iter()
            .find_map(|k| payload.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from))
            .unwrap_or_else(|| text.chars().take(200).collect());
        return fail(format!("Serwer logowania zwrócił błąd ({status}): {detail}"));
    }
    Ok(payload)
}

fn store_tokens(payload: &Map<String, Value>, previous: Option<&Map<String, Value>>) -> Map<String, Value> {
    let prev = |k: &str| previous.and_then(|p| p.get(k)).cloned().unwrap_or(Value::String(String::new()));
    let refresh = payload.get("refresh_token").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())).cloned();
    let expires_in = payload.get("expires_in").and_then(|v| v.as_f64().or_else(|| v.as_str()?.parse().ok())).unwrap_or(3600.0);
    let mut m = Map::new();
    m.insert("access_token".into(), payload["access_token"].clone());
    // Google i Dropbox nie zawsze zwracają nowy refresh token przy odświeżaniu
    m.insert("refresh_token".into(), refresh.unwrap_or_else(|| prev("refresh_token")));
    m.insert("expires_at".into(), json!(now() + expires_in));
    m.insert("account".into(), prev("account"));
    m
}

/// Pełne logowanie w przeglądarce (blokuje do zakończenia – uruchamiać w tle). Zwraca tokeny do config["oauth"].
pub fn login(key: &str, cancel: &AtomicBool, open_browser: impl FnOnce(&str)) -> Result<Map<String, Value>, OAuthError> {
    let Some(p) = provider(key) else { return fail(format!("Nieznany dostawca: {key}")) };
    if !is_client_configured(key) {
        return fail("Brak identyfikatora aplikacji (Client ID). Uzupełnij go w konfiguracji logowania do chmury.");
    }
    let (verifier, challenge) = pkce_pair();
    let state = b64url(&random_bytes::<18>());
    // Serwer musi nasłuchiwać, zanim przeglądarka wróci z kodem
    let listener = TcpListener::bind(("127.0.0.1", REDIRECT_PORT)).map_err(|e| {
        OAuthError(format!("Port {REDIRECT_PORT} jest zajęty – zamknij inne okno logowania i spróbuj ponownie. ({e})"))
    })?;
    open_browser(&authorization_url(p, &client_config(key).0, &state, &challenge));
    let params = wait_for_redirect(listener, &state, cancel)?;
    let code = params.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    let payload = token_request(
        p,
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code),
            ("redirect_uri", redirect_uri(p)),
            ("code_verifier", verifier),
        ],
    )?;
    Ok(store_tokens(&payload, None))
}

fn text<'a>(m: Option<&'a Map<String, Value>>, k: &str) -> &'a str {
    m.and_then(|m| m.get(k)).and_then(Value::as_str).unwrap_or("")
}

/// Ważny access token (odświeżany w razie potrzeby, nowe tokeny trafiają do config["oauth"]).
/// `None`, gdy konto nie jest połączone.
pub fn access_token(key: &str, config: &mut Map<String, Value>) -> Result<Option<String>, OAuthError> {
    let tokens = config.get("oauth").and_then(Value::as_object).cloned();
    let t = tokens.as_ref();
    if text(t, "refresh_token").is_empty() && text(t, "access_token").is_empty() {
        let legacy = config.get("api_token").and_then(Value::as_str).unwrap_or("").trim();
        return Ok((!legacy.is_empty()).then(|| legacy.to_string()));
    }
    let expires = t.and_then(|m| m.get("expires_at")).and_then(Value::as_f64).unwrap_or(0.0);
    if !text(t, "access_token").is_empty() && expires - 60.0 > now() {
        return Ok(Some(text(t, "access_token").to_string()));
    }
    if text(t, "refresh_token").is_empty() {
        return fail("Sesja wygasła – zaloguj się ponownie.");
    }
    let p = provider(key).ok_or_else(|| OAuthError(format!("Nieznany dostawca: {key}")))?;
    let mut form = vec![("grant_type", "refresh_token".to_string()), ("refresh_token", text(t, "refresh_token").to_string())];
    if key == "onedrive" {
        form.push(("scope", p.scope.to_string()));
    }
    let payload = token_request(p, form).map_err(|e| OAuthError(format!("Nie udało się odnowić sesji ({e}). Zaloguj się ponownie.")))?;
    let stored = store_tokens(&payload, t);
    let token = stored["access_token"].as_str().map(String::from);
    config.insert("oauth".into(), Value::Object(stored));
    Ok(token)
}

/// Unieważnia tokeny u dostawcy przy wylogowaniu (najlepsza próba; Microsoft nie ma takiego endpointu).
pub fn revoke(key: &str, tokens: &Map<String, Value>) -> bool {
    let t = Some(tokens);
    let token = if text(t, "refresh_token").is_empty() { text(t, "access_token") } else { text(t, "refresh_token") };
    if token.is_empty() {
        return true;
    }
    let client = http();
    let resp = match key {
        "google_drive" => client.post("https://oauth2.googleapis.com/revoke").form(&[("token", token)]).send(),
        "dropbox" if !text(t, "access_token").is_empty() => client
            .post("https://api.dropboxapi.com/2/auth/token/revoke")
            .bearer_auth(text(t, "access_token"))
            .send(),
        _ => return false,
    };
    resp.is_ok_and(|r| r.status().as_u16() == 200)
}

pub fn is_connected(config: &Map<String, Value>) -> bool {
    let t = config.get("oauth").and_then(Value::as_object);
    !text(t, "refresh_token").is_empty()
        || !text(t, "access_token").is_empty()
        || !config.get("api_token").and_then(Value::as_str).unwrap_or("").trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_sha256_of_verifier() {
        let (v, c) = pkce_pair();
        assert!(v.len() >= 43 && v.len() <= 128);
        assert_eq!(c, b64url(&Sha256::digest(v.as_bytes())));
    }

    #[test]
    fn authorization_url_has_pkce_and_extras() {
        let p = provider("google_drive").unwrap();
        let u = authorization_url(p, "id", "st", "ch");
        assert!(u.contains("code_challenge_method=S256") && u.contains("access_type=offline"));
        assert!(u.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A53682%2F"));
    }

    #[test]
    fn redirect_with_wrong_state_is_ignored() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let send = |path: &str| {
                let mut s = TcpStream::connect(addr).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                let mut out = String::new();
                std::io::Read::read_to_string(&mut s, &mut out).ok();
                out
            };
            let bad = send("/?code=zly&state=obcy");
            let good = send("/?code=kod&state=dobry");
            (bad, good)
        });
        let params = wait_for_redirect(listener, "dobry", &AtomicBool::new(false)).unwrap();
        assert_eq!(params["code"], "kod");
        let (bad, good) = client.join().unwrap();
        assert!(bad.starts_with("HTTP/1.1 400") && good.contains("Zalogowano"));
    }

    #[test]
    fn stored_tokens_keep_previous_refresh_token() {
        let prev: Map<String, Value> = serde_json::from_value(json!({"refresh_token": "r1", "account": "a@b"})).unwrap();
        let payload: Map<String, Value> = serde_json::from_value(json!({"access_token": "x", "expires_in": 10})).unwrap();
        let t = store_tokens(&payload, Some(&prev));
        assert_eq!((t["refresh_token"].as_str(), t["account"].as_str()), (Some("r1"), Some("a@b")));
    }
}
