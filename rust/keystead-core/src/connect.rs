//! Wtyczka „Połącz” – port `core/connect.py`: z adresu wpisu (rdp://, ssh://, winbox://, anydesk://, teamviewer://)
//! powstaje plan uruchomienia programu. Samo uruchomienie (proces, Menedżer poświadczeń Windows) robi aplikacja.
//!
//! Programy są uruchamiane bez powłoki (lista argumentów), a host, port i identyfikatory są sprawdzane – wpis
//! z „hostem” w rodzaju `x /admin` albo `-o ProxyCommand=…` nie przemyci dodatkowych opcji.

use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::paths::app_dir;
use crate::vault::VaultEntry;

pub const PROTOCOLS: [(&str, &str, u16); 5] =
    [("rdp", "Pulpit zdalny", 3389), ("ssh", "SSH", 22), ("winbox", "WinBox", 8291), ("anydesk", "AnyDesk", 0), ("teamviewer", "TeamViewer", 0)];
const HOST_FIELDS: [&str; 3] = ["Adres IP", "Host", "IP address"];
const DOMAIN_FIELDS: [&str; 2] = ["Domena", "Domain"];
const REMOTE_ID_FIELDS: [&str; 2] = ["Numer ID", "ID"];
pub const CRED_LIFETIME_SECONDS: u64 = 30;
pub const PREF_KEYS: [&str; 5] = ["ssh_client", "putty", "winbox", "anydesk", "teamviewer"];

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Target {
    pub protocol: String,
    /// Host albo identyfikator AnyDesk / TeamViewer.
    pub host: String,
    pub port: u32,
    pub username: String,
    pub password: String,
    pub domain: String,
}

impl Target {
    pub fn label(&self) -> &'static str {
        PROTOCOLS.iter().find(|p| p.0 == self.protocol).map(|p| p.1).unwrap_or("")
    }

    pub fn address(&self) -> String {
        if self.port > 0 { format!("{}:{}", self.host, self.port) } else { self.host.clone() }
    }

    fn bare_host(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct RdpCredential {
    pub target: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct LaunchPlan {
    pub argv: Vec<String>,
    /// Wysyłane na standardowe wejście programu (AnyDesk --with-password).
    pub stdin_text: String,
    /// Hasło do wklejenia (SSH) – schowek ustawia aplikacja, żeby działało jego czyszczenie.
    pub clipboard_text: String,
    /// Dane logowania RDP – w Menedżerze poświadczeń tylko na czas łączenia.
    pub rdp_credential: Option<RdpCredential>,
    pub new_console: bool,
}

fn first_field(fields: &IndexMap<String, String>, names: &[&str]) -> String {
    names.iter().filter_map(|n| fields.get(*n)).map(|v| v.trim()).find(|v| !v.is_empty()).unwrap_or("").to_string()
}

/// (schemat, login z adresu, host[:port]) – odpowiednik wzorca `^\s*([a-z]+)://(?:([^@/\s]*)@)?([^/\s?#]*)/?\s*$`.
fn split_url(url: &str) -> Option<(String, String, String)> {
    let t = url.trim();
    let (scheme, rest) = t.split_once("://")?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains('/') || rest.chars().any(char::is_whitespace) {
        return None;
    }
    let (user, host) = match rest.split_once('@') {
        Some((u, h)) => (u, h),
        None => ("", rest),
    };
    if host.contains(['?', '#']) {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), user.to_string(), host.to_string()))
}

pub fn protocol_of(url: &str) -> Option<&'static str> {
    let (scheme, _, _) = split_url(url)?;
    PROTOCOLS.iter().map(|p| p.0).find(|p| *p == scheme)
}

/// Dane połączenia z wpisu albo `None`, gdy adres nie jest adresem połączenia zdalnego.
pub fn parse_target(e: &VaultEntry) -> Option<Target> {
    let protocol = protocol_of(&e.url)?;
    let (_, url_user, hostport) = split_url(&e.url)?;
    let (mut host, mut port) = (hostport.clone(), 0u32);
    if !hostport.ends_with(']') {
        if let Some((h, p)) = hostport.rsplit_once(':') {
            if (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) {
                host = h.to_string();
                port = p.parse().unwrap_or(0);
            }
        }
    }
    if protocol == "anydesk" || protocol == "teamviewer" {
        if host.is_empty() {
            host = first_field(&e.custom_fields, &REMOTE_ID_FIELDS);
        }
        port = 0;
    } else if host.is_empty() {
        host = first_field(&e.custom_fields, &HOST_FIELDS);
    }
    Some(Target {
        protocol: protocol.into(),
        host,
        port,
        username: if url_user.is_empty() { e.username.clone() } else { url_user },
        password: e.password.clone(),
        domain: first_field(&e.custom_fields, &DOMAIN_FIELDS),
    })
}

fn valid_host(h: &str) -> bool {
    if let Some(inner) = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return (2..=45).contains(&inner.len()) && inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    }
    let edge = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let b = h.as_bytes();
    !b.is_empty()
        && b.len() <= 253
        && edge(b[0])
        && edge(b[b.len() - 1])
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_remote_id(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=64).contains(&b.len()) && b[0].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b'.' | b'_' | b'-'))
}

fn valid_domain(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len()) && b[0].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn validate(t: &Target) -> Result<(), String> {
    if t.host.is_empty() {
        return Err(format!("Wpis nie ma adresu – uzupełnij adres po {}:// albo pole „Adres IP”.", t.protocol));
    }
    if t.protocol == "anydesk" || t.protocol == "teamviewer" {
        if !valid_remote_id(&t.host) {
            return Err(format!("Nieprawidłowy numer ID: {}", t.host));
        }
        if t.protocol == "teamviewer" && !t.host.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Numer TeamViewer może zawierać tylko cyfry.".into());
        }
        return Ok(());
    }
    if !valid_host(&t.host) {
        return Err(format!("Nieprawidłowy adres serwera: {}", t.host));
    }
    if t.port >= 65536 {
        return Err(format!("Nieprawidłowy port: {}", t.port));
    }
    if !t.username.is_empty() && (t.username.starts_with('-') || t.username.chars().any(|c| (c as u32) < 0x20 || c == '"')) {
        return Err(format!("Nieprawidłowy login: {}", t.username));
    }
    if !t.domain.is_empty() && !valid_domain(&t.domain) {
        return Err(format!("Nieprawidłowa domena: {}", t.domain));
    }
    Ok(())
}

// ------------------------------------------------------------------ programy na tym komputerze
pub fn prefs_file() -> PathBuf {
    app_dir().join("connect.json")
}

/// Ścieżki programów na tym komputerze (`~/.keystead/connect.json`, nie w sejfie).
pub fn load_prefs() -> Map<String, Value> {
    let data: Map<String, Value> = std::fs::read(prefs_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    PREF_KEYS
        .iter()
        .map(|k| {
            let default = if *k == "ssh_client" { "openssh" } else { "" };
            (k.to_string(), Value::String(data.get(*k).and_then(Value::as_str).unwrap_or(default).to_string()))
        })
        .collect()
}

pub fn save_prefs(prefs: &Map<String, Value>) -> std::io::Result<()> {
    let clean: Map<String, Value> =
        PREF_KEYS.iter().map(|k| (k.to_string(), Value::String(prefs.get(*k).and_then(Value::as_str).unwrap_or("").trim().to_string()))).collect();
    std::fs::create_dir_all(app_dir())?;
    std::fs::write(prefs_file(), serde_json::to_vec_pretty(&clean).unwrap_or_default())
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn which(exe: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(exe)).find(|p| p.is_file())
}

fn system32(rel: &str) -> Option<PathBuf> {
    let p = env_dir("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join("System32").join(rel);
    p.is_file().then_some(p)
}

fn known(name: &str) -> (&'static [&'static str], &'static [(&'static str, &'static str)]) {
    match name {
        "putty" => (&["putty.exe"], &[("PuTTY", "putty.exe")]),
        "winbox" => (&["winbox64.exe", "winbox.exe"], &[("MikroTik", "winbox64.exe"), ("MikroTik", "winbox.exe"), ("WinBox", "winbox64.exe"), ("WinBox", "winbox.exe")]),
        "anydesk" => (&["AnyDesk.exe"], &[("AnyDesk", "AnyDesk.exe")]),
        "teamviewer" => (&["TeamViewer.exe"], &[("TeamViewer", "TeamViewer.exe")]),
        _ => (&[], &[]),
    }
}

/// Ścieżka programu: ustawiona ręcznie, z PATH albo ze standardowych katalogów instalacji.
pub fn find_program(name: &str, prefs: &Map<String, Value>) -> Option<PathBuf> {
    let configured = prefs.get(name).and_then(Value::as_str).unwrap_or("").trim();
    if !configured.is_empty() && Path::new(configured).is_file() {
        return Some(PathBuf::from(configured));
    }
    match name {
        "mstsc" => return system32("mstsc.exe"),
        "ssh" => return which("ssh.exe").or_else(|| system32(r"OpenSSH\ssh.exe")),
        _ => {}
    }
    let (exes, installs) = known(name);
    if let Some(p) = exes.iter().find_map(|e| which(e)) {
        return Some(p);
    }
    let mut bases: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].iter().filter_map(|n| env_dir(n)).collect();
    if let Some(local) = env_dir("LOCALAPPDATA") {
        bases.push(local.join("Programs"));
    }
    bases.iter().flat_map(|b| installs.iter().map(move |(dir, exe)| b.join(dir).join(exe))).find(|p| p.is_file())
}

fn missing(program: &str) -> String {
    format!("Nie znaleziono programu {program} na tym komputerze. Zainstaluj go albo wskaż plik programu w Ustawienia → Wtyczki → „Połącz”.")
}

fn path_str(p: PathBuf) -> String {
    p.to_string_lossy().into_owned()
}

/// Co uruchomić – bez uruchamiania (osobno, żeby dało się to sprawdzić testami).
pub fn build_plan(t: &Target, prefs: &Map<String, Value>) -> Result<LaunchPlan, String> {
    validate(t)?;
    let find = |name: &str, label: &str| find_program(name, prefs).map(path_str).ok_or_else(|| missing(label));
    let plan = |argv: Vec<String>| LaunchPlan { argv, ..Default::default() };
    match t.protocol.as_str() {
        "rdp" => {
            let mstsc = find("mstsc", "Pulpit zdalny (mstsc)")?;
            let mut user = t.username.clone();
            if !user.is_empty() && !t.domain.is_empty() && !user.contains(['\\', '@']) {
                user = format!("{}\\{}", t.domain, user);
            }
            let cred = (!user.is_empty() && !t.password.is_empty())
                .then(|| RdpCredential { target: format!("TERMSRV/{}", t.bare_host()), username: user, password: t.password.clone() });
            Ok(LaunchPlan { rdp_credential: cred, ..plan(vec![mstsc, format!("/v:{}", t.address())]) })
        }
        "ssh" => {
            if prefs.get("ssh_client").and_then(Value::as_str) == Some("putty") {
                let putty = find("putty", "PuTTY")?;
                let mut argv = vec![putty, "-ssh".into(), t.bare_host().into(), "-P".into(), (if t.port > 0 { t.port } else { 22 }).to_string()];
                if !t.username.is_empty() {
                    argv.extend(["-l".into(), t.username.clone()]);
                }
                return Ok(LaunchPlan { clipboard_text: t.password.clone(), ..plan(argv) });
            }
            let ssh = find("ssh", "OpenSSH (ssh)")?;
            let mut argv = vec![ssh];
            if t.port > 0 {
                argv.extend(["-p".into(), t.port.to_string()]);
            }
            argv.push(if t.username.is_empty() { t.bare_host().into() } else { format!("{}@{}", t.username, t.bare_host()) });
            Ok(LaunchPlan { clipboard_text: t.password.clone(), new_console: true, ..plan(argv) })
        }
        "winbox" => {
            let mut argv = vec![find("winbox", "WinBox")?, t.address()];
            if !t.username.is_empty() {
                argv.extend([t.username.clone(), t.password.clone()]);
            }
            Ok(plan(argv))
        }
        "anydesk" => {
            let anydesk = find("anydesk", "AnyDesk")?;
            if t.password.is_empty() {
                return Ok(plan(vec![anydesk, t.host.clone()]));
            }
            Ok(LaunchPlan { stdin_text: format!("{}\n", t.password), ..plan(vec![anydesk, t.host.clone(), "--with-password".into()]) })
        }
        "teamviewer" => {
            let mut argv = vec![find("teamviewer", "TeamViewer")?, "-i".into(), t.host.clone()];
            if !t.password.is_empty() {
                argv.extend(["--Password".into(), t.password.clone()]);
            }
            Ok(plan(argv))
        }
        other => Err(format!("Nieobsługiwany rodzaj połączenia: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(url: &str, user: &str, fields: &[(&str, &str)]) -> VaultEntry {
        let mut e = VaultEntry::new("x");
        e.url = url.into();
        e.username = user.into();
        e.password = "tajne".into();
        e.custom_fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        e
    }

    fn fake_prefs(dir: &Path) -> Map<String, Value> {
        let exe = dir.join("prog.exe");
        std::fs::write(&exe, b"").unwrap();
        let p = exe.to_string_lossy().to_string();
        json!({"ssh_client": "openssh", "putty": p, "winbox": p, "anydesk": p, "teamviewer": p}).as_object().unwrap().clone()
    }

    #[test]
    fn parses_url_user_port_and_fields() {
        let t = parse_target(&entry("ssh://root@10.0.0.5:2222", "jan", &[])).unwrap();
        assert_eq!((t.protocol.as_str(), t.host.as_str(), t.port, t.username.as_str()), ("ssh", "10.0.0.5", 2222, "root"));
        let t = parse_target(&entry("rdp://", "admin", &[("Adres IP", " 192.168.1.10 "), ("Domena", "FIRMA")])).unwrap();
        assert_eq!((t.host.as_str(), t.port, t.domain.as_str(), t.username.as_str()), ("192.168.1.10", 0, "FIRMA", "admin"));
        let t = parse_target(&entry("anydesk://", "", &[("Numer ID", "123456789")])).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("123456789", 0));
        let t = parse_target(&entry("RDP://[fe80::1]/", "", &[])).unwrap();
        assert_eq!((t.protocol.as_str(), t.host.as_str(), t.port), ("rdp", "[fe80::1]", 0));
        assert!(parse_target(&entry("https://example.com", "", &[])).is_none());
        assert!(parse_target(&entry("ssh://host/path", "", &[])).is_none());
        assert!(parse_target(&entry("ssh://host x", "", &[])).is_none());
    }

    #[test]
    fn rejects_option_injection() {
        let bad = [("ssh://-oProxyCommand=calc", ""), ("ssh://host", "-oProxyCommand=calc"), ("rdp://.host", ""), ("teamviewer://12ab34", "")];
        for (url, user) in bad {
            let t = parse_target(&entry(url, user, &[])).unwrap();
            assert!(validate(&t).is_err(), "{url} {user}");
        }
        let t = parse_target(&entry("rdp://srv", "jan", &[("Domena", "x y")])).unwrap();
        assert!(validate(&t).is_err());
        let t = parse_target(&entry("ssh://", "", &[])).unwrap();
        assert!(validate(&t).unwrap_err().contains("nie ma adresu"));
    }

    #[test]
    fn builds_plans() {
        let dir = std::env::temp_dir().join(format!("ks-connect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prefs = fake_prefs(&dir);
        let prog = prefs["putty"].as_str().unwrap().to_string();

        let p = build_plan(&parse_target(&entry("ssh://srv:2200", "jan", &[])).unwrap(), &prefs);
        if let Ok(p) = p {
            assert_eq!(&p.argv[1..], ["-p", "2200", "jan@srv"]);
            assert!(p.new_console);
            assert_eq!(p.clipboard_text, "tajne");
        }
        let mut putty = prefs.clone();
        putty.insert("ssh_client".into(), json!("putty"));
        let p = build_plan(&parse_target(&entry("ssh://[::1]", "jan", &[])).unwrap(), &putty).unwrap();
        assert_eq!(p.argv, [prog.as_str(), "-ssh", "::1", "-P", "22", "-l", "jan"]);

        let p = build_plan(&parse_target(&entry("winbox://10.0.0.1", "admin", &[])).unwrap(), &prefs).unwrap();
        assert_eq!(p.argv, [prog.as_str(), "10.0.0.1", "admin", "tajne"]);
        let p = build_plan(&parse_target(&entry("anydesk://123456789", "", &[])).unwrap(), &prefs).unwrap();
        assert_eq!((p.argv[2].as_str(), p.stdin_text.as_str()), ("--with-password", "tajne\n"));
        let p = build_plan(&parse_target(&entry("teamviewer://123456789", "", &[])).unwrap(), &prefs).unwrap();
        assert_eq!(&p.argv[1..], ["-i", "123456789", "--Password", "tajne"]);
        if let Ok(p) = build_plan(&parse_target(&entry("rdp://srv:3390", "jan", &[("Domena", "FIRMA")])).unwrap(), &prefs) {
            assert_eq!(p.argv[1], "/v:srv:3390");
            let c = p.rdp_credential.unwrap();
            assert_eq!((c.target.as_str(), c.username.as_str()), ("TERMSRV/srv", "FIRMA\\jan"));
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
