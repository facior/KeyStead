//! Tailscale na tym komputerze: czy jest połączony i jakie serwery KeyStead są w sieci.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOWS_PATHS: [&str; 2] = [r"C:\Program Files\Tailscale\tailscale.exe", r"C:\Program Files (x86)\Tailscale\tailscale.exe"];

/// Stałe ścieżki instalacji mają pierwszeństwo – `tailscale.exe` podrzucony w PATH nie zostanie użyty.
pub fn find_cli() -> Option<PathBuf> {
    if cfg!(windows) {
        if let Some(p) = WINDOWS_PATHS.iter().map(PathBuf::from).find(|p| p.exists()) {
            return Some(p);
        }
    }
    let mac = PathBuf::from("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
    if cfg!(target_os = "macos") && mac.exists() {
        return Some(mac);
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(if cfg!(windows) { "tailscale.exe" } else { "tailscale" }))
            .find(|p| p.exists())
    })
}

pub fn status() -> Result<Value, String> {
    let cli = find_cli().ok_or_else(|| {
        "Na tym komputerze nie ma Tailscale. Zainstaluj go z https://tailscale.com/download albo wpisz adres serwera ręcznie."
            .to_string()
    })?;
    let mut cmd = Command::new(cli);
    cmd.args(["status", "--json"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| format!("Nie udało się odczytać stanu Tailscale: {e}"))?;
    if !out.status.success() {
        return Err("Tailscale nie jest połączony – zaloguj się w aplikacji Tailscale.".into());
    }
    serde_json::from_slice(&out.stdout).map_err(|_| "Nieoczekiwana odpowiedź Tailscale.".into())
}

fn backend_running(status: &Value) -> bool {
    matches!(status.get("BackendState"), None | Some(Value::Null)) || status["BackendState"] == "Running"
}

static CACHE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// Czy Tailscale jest połączony (wynik pamiętany przez minutę).
pub fn tailscale_running() -> bool {
    let mut cache = CACHE.lock().unwrap();
    if let Some((at, v)) = *cache {
        if at.elapsed() < Duration::from_secs(60) {
            return v;
        }
    }
    let v = status().map(|s| backend_running(&s)).unwrap_or(false);
    *cache = Some((Instant::now(), v));
    v
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredServer {
    pub name: String,
    pub url: String,
    pub server_version: String,
}

/// Urządzenia online w sieci Tailscale, na których odpowiada serwer KeyStead.
pub fn discover_servers() -> Result<Vec<DiscoveredServer>, String> {
    let st = status()?;
    if !backend_running(&st) {
        return Err("Tailscale nie jest połączony – włącz go i spróbuj ponownie.".into());
    }
    let mut candidates = Vec::new();
    let me = st.get("Self").cloned().unwrap_or(Value::Null);
    let peers = st.get("Peer").and_then(Value::as_object).map(|m| m.values().cloned().collect()).unwrap_or_else(Vec::new);
    for (node, is_self) in peers.into_iter().map(|p| (p, false)).chain(std::iter::once((me, true))) {
        let dns = node.get("DNSName").and_then(Value::as_str).unwrap_or_default().trim_end_matches('.').to_string();
        if !dns.is_empty() && (is_self || node.get("Online").and_then(Value::as_bool) == Some(true)) {
            let host = node.get("HostName").and_then(Value::as_str).map(str::to_string)
                .unwrap_or_else(|| dns.split('.').next().unwrap_or_default().to_string());
            candidates.push((host, dns));
        }
    }
    let handles: Vec<_> = candidates
        .into_iter()
        .map(|(name, dns)| std::thread::spawn(move || probe(&name, &dns)))
        .collect();
    Ok(handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect())
}

fn probe(name: &str, dns: &str) -> Option<DiscoveredServer> {
    let url = format!("https://{dns}");
    let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(4)).build().ok()?;
    let data: Value = client.get(format!("{url}/api/v1/health")).send().ok().filter(|r| r.status().as_u16() == 200)?.json().ok()?;
    (data["status"] == "ok" && data.get("server_id").is_some_and(|v| !v.is_null())).then(|| DiscoveredServer {
        name: name.to_string(),
        url,
        server_version: data.get("server_version").and_then(Value::as_str).unwrap_or("?").to_string(),
    })
}
