//! Klient HTTP API serwera synchronizacji (`/api/v1`).

use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::Url;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;

pub const API: &str = "/api/v1";

#[derive(Debug, Error)]
pub enum SyncError {
    /// Serwer nieosiągalny (brak sieci, VPN/Tailscale wyłączony, serwer wyłączony).
    #[error("{0}")]
    Network(String),
    /// Certyfikat HTTPS serwera nie jest zaufany lub został podmieniony.
    #[error("{0}")]
    Certificate(String),
    /// Token urządzenia nieprawidłowy lub odwołany – dostęp odebrany.
    #[error("{0}")]
    Auth(String),
    /// Polityka firmy wymaga kodu 2FA przy dodawaniu urządzenia.
    #[error("{0}")]
    TotpRequired(String),
    /// Sejf na serwerze zmienił się od ostatniej synchronizacji (meta wersji z serwera).
    #[error("Sejf został zmieniony na innym urządzeniu.")]
    Conflict(Value),
    #[error("{0}")]
    EmptyServer(String),
    #[error("{0}")]
    OfflineExpired(String),
    #[error("{0}")]
    Vault(#[from] keystead_core::error::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl SyncError {
    pub fn is_network(&self) -> bool {
        matches!(self, SyncError::Network(_) | SyncError::Certificate(_))
    }
}

pub type Result<T> = std::result::Result<T, SyncError>;

/// Operacje serwera używane przez sesję (w testach zastępowane serwerem w pamięci).
pub trait Remote: Send {
    /// `{"exists": bool, "meta": {...}|null, "device": nazwa, "server_id": ..., "policy": ..., "branding": ...}`
    fn meta(&self) -> Result<Value>;
    /// Zwraca (zaszyfrowany sejf, numer wersji).
    fn download(&self, version: Option<i64>) -> Result<(Vec<u8>, i64)>;
    /// Wysyła sejf oparty na wersji `base`; zwraca meta nowej wersji albo `SyncError::Conflict`.
    fn upload(&self, blob: &[u8], base: i64) -> Result<Value>;
    fn history(&self) -> Result<Vec<Value>>;
}

fn is_tailscale_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..128).contains(&o[1])
        }
        IpAddr::V6(_) => false,
    }
}

fn host_of(url: &Url) -> Option<(String, Option<IpAddr>)> {
    match url.host()? {
        url::Host::Domain(d) => Some((d.to_lowercase(), d.parse().ok())),
        url::Host::Ipv4(ip) => Some((ip.to_string(), Some(IpAddr::V4(ip)))),
        url::Host::Ipv6(ip) => Some((ip.to_string(), Some(IpAddr::V6(ip)))),
    }
}

/// Dozwolone: `https://…` albo `http://` tylko w sieci Tailscale (100.64.0.0/10, *.ts.net) lub localhost.
pub fn check_server_url(url: &str) -> std::result::Result<(), String> {
    let parsed = Url::parse(url).ok();
    let host = parsed.as_ref().and_then(host_of);
    let scheme = parsed.as_ref().map(|u| u.scheme().to_string()).unwrap_or_default();
    if scheme == "https" && host.is_some() {
        return Ok(());
    }
    let Some((host, ip)) = host.filter(|_| scheme == "http") else {
        return Err("Adres serwera musi zaczynać się od https:// (np. https://serwer.twoja-siec.ts.net).".into());
    };
    if host == "localhost" || host.ends_with(".ts.net") || ip.is_some_and(|ip| ip.is_loopback() || is_tailscale_ip(&ip)) {
        return Ok(());
    }
    Err("Połączenie http:// jest dozwolone tylko w sieci Tailscale. Użyj adresu https://".into())
}

/// `http://` do adresu Tailscale – bezpieczne TYLKO, gdy ruch faktycznie idzie tunelem Tailscale.
fn plain_http_over_tailnet(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else { return false };
    if parsed.scheme() != "http" {
        return false;
    }
    match host_of(&parsed) {
        Some((h, _)) if h == "localhost" => false,
        Some((_, Some(ip))) => !ip.is_loopback(),
        _ => true,
    }
}

fn detail(resp: Response) -> String {
    let text = resp.text().unwrap_or_default();
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_string))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| text.chars().take(200).collect())
}

fn map_send_error(e: reqwest::Error) -> SyncError {
    let text = format!("{e:?}").to_lowercase();
    if text.contains("certificate") || text.contains("tls") || text.contains("ssl") {
        SyncError::Certificate("Certyfikat HTTPS serwera nie jest zaufany.".into())
    } else {
        let kind = if e.is_timeout() { "przekroczony czas" } else if e.is_connect() { "brak połączenia" } else { "błąd sieci" };
        SyncError::Network(format!("Serwer jest nieosiągalny ({kind}). Sprawdź połączenie z siecią lub VPN."))
    }
}

/// Klient HTTP: przypięty certyfikat (jedyny zaufany) albo systemowy magazyn CA; systemowe proxy,
/// z pominięciem proxy dla `http://` przez Tailscale.
pub fn build_client(url: &str, ca_file: &str, timeout: Duration, language: &str) -> Result<Client> {
    let mut b = Client::builder().timeout(timeout).user_agent(format!("KeyStead-Desktop/{}", crate::APP_VERSION));
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("X-KeyStead-Version", crate::APP_VERSION.parse().unwrap());
    if let Ok(v) = language.parse() {
        headers.insert(reqwest::header::ACCEPT_LANGUAGE, v);
    }
    b = b.default_headers(headers);
    if !ca_file.is_empty() {
        if let Ok(pem) = std::fs::read(ca_file) {
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|_| SyncError::Certificate("Uszkodzony przypięty certyfikat serwera.".into()))?;
            b = b.tls_built_in_root_certs(false).add_root_certificate(cert);
        }
    }
    if plain_http_over_tailnet(url) {
        if !crate::tailscale::tailscale_running() {
            return Err(SyncError::Network(
                "Tailscale nie jest połączony – połączenie http:// byłoby nieszyfrowane. Włącz Tailscale i spróbuj ponownie."
                    .into(),
            ));
        }
        b = b.no_proxy();
    }
    b.build().map_err(|e| SyncError::Other(e.to_string()))
}

pub struct RemoteVaultClient {
    base_url: String,
    token: String,
    http: Client,
}

pub struct EnrollResult(pub Value);

/// Dołącza urządzenie do konta kodem aktywacyjnym z panelu administratora.
pub fn enroll_device(base_url: &str, code: &str, device_name: &str, ca_file: &str, totp: &str, language: &str) -> Result<Value> {
    check_server_url(base_url).map_err(SyncError::Other)?;
    let name: String = device_name.trim().chars().take(64).collect();
    let mut payload = json!({"code": code.trim(), "device_name": if name.is_empty() { "Komputer".into() } else { name }});
    if !totp.is_empty() {
        payload["totp"] = json!(totp.trim().replace(' ', ""));
    }
    let http = build_client(base_url, ca_file, Duration::from_secs(15), language)?;
    let resp = http.post(format!("{}{API}/enroll", base_url.trim_end_matches('/'))).json(&payload).send().map_err(map_send_error)?;
    match resp.status().as_u16() {
        200 => resp.json().map_err(|e| SyncError::Other(e.to_string())),
        404 => Err(SyncError::Other(
            "Ten serwer nie obsługuje kodów aktywacyjnych – zaktualizuj serwer lub użyj tokenu urządzenia.".into(),
        )),
        401 => {
            let body: Value = resp.json().unwrap_or(Value::Null);
            let d = body.get("detail").and_then(Value::as_str).unwrap_or("Wymagany kod 2FA.").to_string();
            if body.get("totp_required").and_then(Value::as_bool) == Some(true) {
                Err(SyncError::TotpRequired(d))
            } else {
                Err(SyncError::Auth(d))
            }
        }
        _ => Err(SyncError::Auth(detail(resp))),
    }
}

impl RemoteVaultClient {
    pub fn new(base_url: &str, token: &str, ca_file: &str, language: &str) -> Result<Self> {
        check_server_url(base_url).map_err(SyncError::Other)?;
        let ca = if !ca_file.is_empty() && std::path::Path::new(ca_file).exists() { ca_file } else { "" };
        Ok(RemoteVaultClient {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            http: build_client(base_url, ca, Duration::from_secs(15), language)?,
        })
    }

    fn req(&self, method: reqwest::Method, path: &str) -> RequestBuilder {
        self.http.request(method, format!("{}{API}{path}", self.base_url)).bearer_auth(&self.token)
    }

    /// Wysyła żądanie. Tylko 401 oznacza odebranie dostępu; 403/429 to zwykły błąd (np. niedozwolona sieć).
    fn send(&self, rb: RequestBuilder) -> Result<Response> {
        let resp = rb.send().map_err(map_send_error)?;
        match resp.status().as_u16() {
            401 => {
                let d = detail(resp);
                Err(SyncError::Auth(if d.is_empty() { "Serwer odrzucił token urządzenia.".into() } else { d }))
            }
            403 | 429 => Err(SyncError::Other(detail(resp))),
            _ => Ok(resp),
        }
    }

    fn json_ok(&self, rb: RequestBuilder, what: &str) -> Result<Value> {
        let resp = self.send(rb)?;
        let code = resp.status().as_u16();
        if code != 200 {
            return Err(SyncError::Other(format!("{what} ({code}): {}", detail(resp))));
        }
        resp.json().map_err(|e| SyncError::Other(e.to_string()))
    }

    pub fn health(&self) -> Result<Value> {
        self.json_ok(self.req(reqwest::Method::GET, "/health"), "Serwer zwrócił błąd")
    }

    pub fn upload_attachment(&self, id: &str, blob: &[u8]) -> Result<()> {
        let rb = self.req(reqwest::Method::PUT, &format!("/attachments/{id}"))
            .header("Content-Type", "application/octet-stream").body(blob.to_vec());
        self.json_ok(rb, "Serwer odrzucił załącznik").map(|_| ())
    }

    pub fn download_attachment(&self, id: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let resp = self.send(self.req(reqwest::Method::GET, &format!("/attachments/{id}")))?;
        let code = resp.status().as_u16();
        if code != 200 {
            return Err(SyncError::Other(format!("Nie udało się pobrać załącznika ({code}): {}", detail(resp))));
        }
        let bytes = resp.bytes().map_err(map_send_error)?;
        if bytes.len() > max_bytes {
            return Err(SyncError::Other("Załącznik z serwera jest zbyt duży.".into()));
        }
        Ok(bytes.to_vec())
    }

    pub fn delete_attachment(&self, id: &str) {
        let _ = self.send(self.req(reqwest::Method::DELETE, &format!("/attachments/{id}")));
    }

    pub fn confirm_totp(&self, code: &str) -> Result<()> {
        let rb = self.req(reqwest::Method::POST, "/account/totp/confirm").json(&json!({"code": code.trim().replace(' ', "")}));
        let resp = rb.send().map_err(map_send_error)?;
        if resp.status().as_u16() != 200 {
            return Err(SyncError::Other(detail(resp)));
        }
        Ok(())
    }

    pub fn create_share(&self, ciphertext: &str, iv: &str, proof: &str, hours: u32, has_password: bool) -> Result<Value> {
        let rb = self.req(reqwest::Method::POST, "/shares").json(&json!({"ciphertext": ciphertext, "iv": iv,
            "proof": proof, "hours": hours, "has_password": has_password}));
        let resp = self.send(rb)?;
        match resp.status().as_u16() {
            200 => resp.json().map_err(|e| SyncError::Other(e.to_string())),
            404 => Err(SyncError::Other("Serwer firmy nie obsługuje jeszcze bezpiecznych linków – administrator musi go zaktualizować.".into())),
            code => Err(SyncError::Other(format!("Nie udało się utworzyć linku ({code}): {}", detail(resp)))),
        }
    }

    pub fn list_shares(&self) -> Result<Vec<Value>> {
        let v = self.json_ok(self.req(reqwest::Method::GET, "/shares"), "Błąd serwera")?;
        Ok(v.get("items").and_then(Value::as_array).cloned().unwrap_or_default())
    }

    pub fn revoke_share(&self, id: &str) -> Result<bool> {
        let resp = self.send(self.req(reqwest::Method::DELETE, &format!("/shares/{id}")))?;
        Ok(resp.status().as_u16() == 200
            && resp.json::<Value>().ok().and_then(|v| v.get("revoked").and_then(Value::as_bool)).unwrap_or(false))
    }

    /// Zbiorczy wynik audytu (tylko liczby). `false`, gdy raporty są wyłączone.
    pub fn send_report(&self, report: &Value) -> Result<bool> {
        let resp = self.req(reqwest::Method::POST, "/report").json(report).send().map_err(map_send_error)?;
        Ok(resp.status().as_u16() == 200)
    }

    /// Logo firmy (PNG do 512 KB) albo `None`.
    pub fn fetch_logo(&self) -> Option<Vec<u8>> {
        let resp = self.req(reqwest::Method::GET, "/branding/logo").send().ok()?;
        if resp.status().as_u16() != 200 {
            return None;
        }
        let data = resp.bytes().ok()?;
        (data.len() <= 512 * 1024 && data.starts_with(b"\x89PNG")).then(|| data.to_vec())
    }
}

impl Remote for RemoteVaultClient {
    fn meta(&self) -> Result<Value> {
        self.json_ok(self.req(reqwest::Method::GET, "/vault/meta"), "Błąd serwera")
    }

    fn download(&self, version: Option<i64>) -> Result<(Vec<u8>, i64)> {
        let path = version.map_or("/vault".to_string(), |v| format!("/vault/history/{v}"));
        let resp = self.send(self.req(reqwest::Method::GET, &path))?;
        let code = resp.status().as_u16();
        if code != 200 {
            return Err(SyncError::Other(format!("Nie udało się pobrać sejfu ({code}): {}", detail(resp))));
        }
        let ver = resp.headers().get("X-Vault-Version").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0);
        Ok((resp.bytes().map_err(map_send_error)?.to_vec(), ver))
    }

    fn upload(&self, blob: &[u8], base: i64) -> Result<Value> {
        let rb = self.req(reqwest::Method::PUT, "/vault").header("If-Match", base.to_string())
            .header("Content-Type", "application/octet-stream").body(blob.to_vec());
        let resp = self.send(rb)?;
        match resp.status().as_u16() {
            409 => Err(SyncError::Conflict(resp.json::<Value>().ok().and_then(|v| v.get("meta").cloned()).unwrap_or(Value::Null))),
            200 => {
                let v: Value = resp.json().map_err(|e| SyncError::Other(e.to_string()))?;
                Ok(v.get("meta").cloned().unwrap_or(Value::Null))
            }
            code => Err(SyncError::Other(format!("Serwer odrzucił zapis ({code}): {}", detail(resp)))),
        }
    }

    fn history(&self) -> Result<Vec<Value>> {
        let v = self.json_ok(self.req(reqwest::Method::GET, "/vault/history"), "Nie udało się pobrać historii")?;
        Ok(v.get("versions").and_then(Value::as_array).cloned().unwrap_or_default())
    }
}
