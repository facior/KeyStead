//! Szybki dostęp i Autotype – logika bez systemu okien (wspólna z wersją 2.x, te same pola wpisu i plik
//! `~/.keystead/hotkeys.json`).
//!
//! Bezpieczeństwo Autotype: okno docelowe jest zapamiętywane w chwili naciśnięcia skrótu i sprawdzane przed
//! wpisaniem każdego fragmentu – jeśli w międzyczasie aktywne jest inne okno, wpisywanie zostaje przerwane.
//! W przeglądarce wpis jest dobierany po prawdziwym adresie strony (z paska adresu), nie po tytule okna, który
//! może ustawić dowolna strona. Gdy adres nie pasuje do wpisu (np. fałszywa strona banku), nic nie jest
//! wpisywane bez wyraźnego potwierdzenia, a tuż przed wpisaniem adres jest sprawdzany ponownie.

use crate::vault::VaultEntry;
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use zeroize::Zeroizing;

pub const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
pub const SEQUENCE_FIELD: &str = "Sekwencja autotype";
pub const WINDOW_FIELD: &str = "Autotype okno";
/// Dodatkowe strony logowania wpisu (np. login.microsoftonline.com), po przecinku.
pub const ADDRESSES_FIELD: &str = "Autotype adresy";

/// Te same pola nazwane po angielsku (wpisy uzupełniane w angielskiej wersji).
fn alias(name: &str) -> Option<&'static str> {
    match name {
        SEQUENCE_FIELD => Some("Autotype sequence"),
        WINDOW_FIELD => Some("Autotype window"),
        ADDRESSES_FIELD => Some("Autotype addresses"),
        _ => None,
    }
}

/// Wartość pola Autotype: najpierw nazwa polska, potem jej angielski odpowiednik.
pub fn field_value<'a>(entry: &'a VaultEntry, name: &str) -> &'a str {
    let own = entry.custom_fields.get(name).map(String::as_str).unwrap_or("");
    if !own.is_empty() {
        return own;
    }
    alias(name).and_then(|a| entry.custom_fields.get(a)).map(String::as_str).unwrap_or("")
}

fn usable(e: &VaultEntry) -> bool {
    !e.password.is_empty() || !e.username.is_empty()
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or("")
    };
    host.to_lowercase()
}

const GENERIC_LABELS: [&str; 10] = ["www", "login", "auth", "app", "my", "online", "secure", "accounts", "account", "portal"];

/// Charakterystyczna część domeny: github.com → github, online.mbank.pl → mbank.
pub fn site_label(url: &str) -> String {
    let host = host_of(url.trim());
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        let candidates: Vec<&str> = parts[..parts.len() - 1].iter().copied().filter(|p| !GENERIC_LABELS.contains(p)).collect();
        let mut label = candidates.last().copied().unwrap_or(parts[parts.len() - 2]);
        if ["com", "co", "org", "net", "gov", "edu"].contains(&label) && parts.len() >= 3 {
            label = parts[parts.len() - 3];
        }
        return label.to_string();
    }
    parts.first().map(|p| p.to_string()).unwrap_or_default()
}

fn sorted<'a>(mut scored: Vec<(u8, &'a VaultEntry)>) -> Vec<(u8, &'a VaultEntry)> {
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase())));
    scored
}

/// Wpisy pasujące do tytułu okna, od najlepiej dopasowanych.
pub fn autotype_matches<'a>(entries: impl IntoIterator<Item = &'a VaultEntry>, window_title: &str) -> Vec<(u8, &'a VaultEntry)> {
    let title = window_title.to_lowercase();
    if title.is_empty() {
        return Vec::new();
    }
    let mut scored = Vec::new();
    for entry in entries.into_iter().filter(|e| usable(e)) {
        let mut score = 0;
        let pattern = field_value(entry, WINDOW_FIELD).trim().to_lowercase();
        if !pattern.is_empty() && title.contains(&pattern) {
            score = 100;
        }
        let label = if entry.url.is_empty() { String::new() } else { site_label(&entry.url) };
        if label.chars().count() >= 3 && title.contains(&label) {
            score = score.max(60);
        }
        let name = entry.title.trim().to_lowercase();
        if name.chars().count() >= 3 && title.contains(&name) {
            score = score.max(50);
        }
        if score > 0 {
            scored.push((score, entry));
        }
    }
    sorted(scored)
}

/// Jeden wpis wyraźnie najlepszy (inaczej trzeba wybrać z listy).
pub fn single_best_match<'a>(matches: &[(u8, &'a VaultEntry)]) -> Option<&'a VaultEntry> {
    match matches {
        [] => None,
        [only] => Some(only.1),
        [first, second, ..] => (first.0 > second.0).then_some(first.1),
    }
}

// ------------------------------------------------------------------ adres strony w przeglądarce

/// Nazwa hosta z adresu (także bez „https://”, jak pokazują go przeglądarki): www.mbank.pl/x → mbank.pl.
pub fn page_host(url: &str) -> Option<String> {
    let text = url.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None; // pasek adresu z wpisywaną frazą wyszukiwania, nie adres
    }
    let scheme = text.split_once("://").map(|(s, _)| s.to_lowercase());
    if !matches!(scheme.as_deref(), None | Some("http") | Some("https")) {
        return None;
    }
    let host = host_of(text);
    let host = host.trim_matches('.');
    if host.is_empty() {
        return None;
    }
    Some(host.strip_prefix("www.").unwrap_or(host).to_string())
}

/// Ta sama domena albo jej poddomena (online.mbank.pl pasuje do mbank.pl; mbank.pl.evil.com – nie).
pub fn host_matches(page: &str, allowed: &str) -> bool {
    if page.is_empty() || allowed.is_empty() {
        return false;
    }
    if page == allowed {
        return true;
    }
    if page.parse::<IpAddr>().is_ok() || allowed.parse::<IpAddr>().is_ok() || !allowed.contains('.') {
        return false;
    }
    page.ends_with(&format!(".{allowed}"))
}

pub fn allowed_hosts<'a>(urls: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in urls.into_iter().filter_map(page_host) {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

fn split_list(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', ';', ' ', '\t', '\n', '\r']).filter(|s| !s.is_empty())
}

/// Strony, na których wolno wpisać dane wpisu: adres wpisu + pole „Autotype adresy”.
pub fn entry_hosts(entry: &VaultEntry) -> Vec<String> {
    allowed_hosts(std::iter::once(entry.url.as_str()).chain(split_list(field_value(entry, ADDRESSES_FIELD))))
}

/// `Some(true/false)` – czy strona pasuje do wpisu; `None` – wpis nie ma żadnego adresu.
pub fn entry_allowed_on(entry: &VaultEntry, host: &str) -> Option<bool> {
    let hosts = entry_hosts(entry);
    if hosts.is_empty() {
        return None;
    }
    Some(hosts.iter().any(|h| host_matches(host, h)))
}

/// Wpisy pasujące do adresu strony (dokładny adres przed domeną nadrzędną).
pub fn browser_matches<'a>(entries: impl IntoIterator<Item = &'a VaultEntry>, host: &str) -> Vec<(u8, &'a VaultEntry)> {
    let mut scored = Vec::new();
    for entry in entries.into_iter().filter(|e| usable(e)) {
        let hosts = entry_hosts(entry);
        if hosts.iter().any(|h| h == host) {
            scored.push((2, entry));
        } else if hosts.iter().any(|h| host_matches(host, h)) {
            scored.push((1, entry));
        }
    }
    sorted(scored)
}

/// Po potwierdzeniu „To moja strona – wpisz”: (nazwa pola, nowa wartość) z dopisanym adresem albo `None`,
/// gdy adres już tam jest. Dopisujemy do pola, które wpis już ma (polskie albo angielskie).
pub fn remember_host(entry: &VaultEntry, host: &str) -> Option<(String, String)> {
    let mut known: Vec<&str> = split_list(field_value(entry, ADDRESSES_FIELD)).collect();
    if known.contains(&host) {
        return None;
    }
    let english = alias(ADDRESSES_FIELD).unwrap();
    let has = |n: &str| entry.custom_fields.get(n).is_some_and(|v| !v.is_empty());
    let field = if !has(ADDRESSES_FIELD) && has(english) { english } else { ADDRESSES_FIELD };
    known.push(host);
    Some((field.to_string(), known.join(", ")))
}

// ------------------------------------------------------------------ decyzja po skrócie

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Wpisz od razu; `expected_host` – adres sprawdzany ponownie tuż przed wpisaniem.
    Type { entry_id: String, expected_host: Option<String> },
    /// Strona nie pasuje do wpisu – ostrzeżenie, domyślnie nic nie jest wpisywane.
    Warn { entry_id: String, host: String },
    /// Okienko wyboru wpisu.
    Choose { query: String, candidates: Vec<String>, note: String, host: Option<String> },
}

/// Zwykły program (nie przeglądarka): dopasowanie po tytule okna.
pub fn decide_window<'a>(entries: impl IntoIterator<Item = &'a VaultEntry>, title: &str) -> Decision {
    let matches = autotype_matches(entries, title);
    if let Some(best) = single_best_match(&matches) {
        return Decision::Type { entry_id: best.id.clone(), expected_host: None };
    }
    Decision::Choose {
        query: matches.first().map(|m| m.1.title.clone()).unwrap_or_default(),
        candidates: Vec::new(),
        note: String::new(),
        host: None,
    }
}

/// Przeglądarka: wpis dobierany po prawdziwym adresie strony, nie po tytule okna.
pub fn decide_browser(entries: &[&VaultEntry], title: &str, url: Option<&str>) -> Decision {
    let Some(host) = url.and_then(page_host) else {
        // Adresu nie udało się odczytać – nigdy automatycznie, tylko świadomy wybór z listy.
        let matches = autotype_matches(entries.iter().copied(), title);
        return Decision::Choose {
            query: matches.first().map(|m| m.1.title.clone()).unwrap_or_default(),
            candidates: Vec::new(),
            note: "Nie udało się sprawdzić adresu strony – upewnij się, że to właściwa strona, i wybierz wpis.".into(),
            host: None,
        };
    };
    let matches = browser_matches(entries.iter().copied(), &host);
    if let Some(best) = single_best_match(&matches) {
        return Decision::Type { entry_id: best.id.clone(), expected_host: Some(host) };
    }
    if matches.is_empty() {
        let by_title = autotype_matches(entries.iter().copied(), title);
        if let Some(e) = single_best_match(&by_title) {
            if entry_allowed_on(e, &host) == Some(false) {
                // Tytuł udaje znaną stronę, ale adres jest inny – typowy fałszywy formularz logowania.
                return Decision::Warn { entry_id: e.id.clone(), host };
            }
        }
    }
    let note = if matches.is_empty() {
        format!("Strona: {host} – żaden wpis nie ma tego adresu.")
    } else {
        format!("Strona: {host}")
    };
    Decision::Choose { query: String::new(), candidates: matches.iter().map(|m| m.1.id.clone()).collect(), note, host: Some(host) }
}

/// Wpis wybrany ręcznie z listy; w przeglądarce o innym adresie niż strona – najpierw ostrzeżenie.
pub fn decide_choice(entry: &VaultEntry, host: Option<&str>) -> Decision {
    match host {
        Some(h) if entry_allowed_on(entry, h) == Some(false) => Decision::Warn { entry_id: entry.id.clone(), host: h.to_string() },
        _ => Decision::Type { entry_id: entry.id.clone(), expected_host: host.map(str::to_string) },
    }
}

// ------------------------------------------------------------------ sekwencja i wpisywanie

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Tab,
    Enter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Username,
    Password,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Text(String),
    Field(Field),
    Key(Key),
    DelayMs(u64),
}

/// `{USERNAME}{TAB}{PASSWORD}` → kroki; zwykły tekst między znacznikami jest wpisywany dosłownie.
pub fn parse_sequence(sequence: &str) -> Vec<Step> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut rest = sequence;
    while let Some(open) = rest.find('{') {
        let token = rest[open + 1..].split_once('}').map(|(t, _)| t);
        let step = token.and_then(|t| {
            let up = t.to_ascii_uppercase();
            match up.as_str() {
                "USERNAME" => Some(Step::Field(Field::Username)),
                "PASSWORD" => Some(Step::Field(Field::Password)),
                "TOTP" => Some(Step::Field(Field::Totp)),
                "TAB" => Some(Step::Key(Key::Tab)),
                "ENTER" => Some(Step::Key(Key::Enter)),
                _ => up
                    .strip_prefix("DELAY=")
                    .filter(|d| (1..=4).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
                    .map(|d| Step::DelayMs(d.parse().unwrap())),
            }
        });
        match (step, token) {
            (Some(step), Some(t)) => {
                text.push_str(&rest[..open]);
                if !text.is_empty() {
                    out.push(Step::Text(std::mem::take(&mut text)));
                }
                out.push(step);
                rest = &rest[open + t.len() + 2..];
            }
            _ => {
                text.push_str(&rest[..=open]);
                rest = &rest[open + 1..];
            }
        }
    }
    text.push_str(rest);
    if !text.is_empty() {
        out.push(Step::Text(text));
    }
    out
}

pub fn entry_sequence(entry: &VaultEntry) -> String {
    let own = field_value(entry, SEQUENCE_FIELD).trim();
    if own.is_empty() { DEFAULT_SEQUENCE.to_string() } else { own.to_string() }
}

/// Wartości do wpisania – kopia z sejfu na czas wpisywania (czyszczona z pamięci).
pub struct Values {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub totp: Zeroizing<String>,
}

impl Values {
    pub fn of(entry: &VaultEntry) -> Self {
        let totp = if entry.totp_secret.is_empty() { None } else { crate::totp::current_totp(&entry.totp_secret) };
        Self {
            username: Zeroizing::new(entry.username.clone()),
            password: Zeroizing::new(entry.password.clone()),
            totp: Zeroizing::new(totp.unwrap_or_default()),
        }
    }
}

/// Klawiatura i okna – w aplikacji Windows, w testach atrapa.
pub trait Keyboard {
    fn foreground(&mut self) -> isize;
    fn activate(&mut self, hwnd: isize) -> bool;
    fn wait_modifiers_released(&mut self);
    fn type_text(&mut self, text: &str);
    fn press(&mut self, key: Key);
    fn sleep_ms(&mut self, ms: u64);
}

pub const WINDOW_CHANGED: &str = "Okno docelowe przestało być aktywne – przerwano, aby nie wpisać danych w inne okno.";

/// Wpisuje dane w okno `target`. `verify` – ostatnie sprawdzenie tuż przed wpisaniem (np. czy przeglądarka
/// nadal jest na tej samej stronie). Przed każdym krokiem: okno docelowe musi być aktywne.
pub fn perform(
    kb: &mut dyn Keyboard,
    target: isize,
    steps: &[Step],
    values: &Values,
    verify: Option<&mut dyn FnMut() -> Result<(), String>>,
) -> Result<(), String> {
    kb.wait_modifiers_released();
    if kb.foreground() != target {
        kb.activate(target);
        kb.sleep_ms(250);
    }
    if let Some(verify) = verify {
        verify()?;
    }
    for step in steps {
        if kb.foreground() != target {
            return Err(WINDOW_CHANGED.into());
        }
        match step {
            Step::Text(t) => kb.type_text(t),
            Step::Field(Field::Username) => kb.type_text(&values.username),
            Step::Field(Field::Password) => kb.type_text(&values.password),
            Step::Field(Field::Totp) => kb.type_text(&values.totp),
            Step::Key(k) => {
                kb.press(*k);
                kb.sleep_ms(50);
            }
            Step::DelayMs(ms) => kb.sleep_ms((*ms).min(5000)),
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ skróty klawiszowe

pub const MOD_ALT: u32 = 0x1;
pub const MOD_CONTROL: u32 = 0x2;
pub const MOD_SHIFT: u32 = 0x4;
pub const MOD_WIN: u32 = 0x8;

/// `Ctrl+Shift+Space` → (modyfikatory, kod klawisza Windows).
pub fn parse_hotkey(text: &str) -> Result<(u32, u32), String> {
    let (mut mods, mut key) = (0, 0);
    for part in text.split('+').map(|p| p.trim().to_uppercase()).filter(|p| !p.is_empty()) {
        match part.as_str() {
            "CTRL" | "CONTROL" => mods |= MOD_CONTROL,
            "SHIFT" => mods |= MOD_SHIFT,
            "ALT" => mods |= MOD_ALT,
            "WIN" => mods |= MOD_WIN,
            "SPACE" => key = 0x20,
            "TAB" => key = 0x09,
            "ENTER" => key = 0x0D,
            p if p.len() == 1 && p.as_bytes()[0].is_ascii_alphanumeric() => key = u32::from(p.as_bytes()[0]),
            p if p.starts_with('F') && p[1..].parse::<u32>().is_ok_and(|n| (1..=24).contains(&n)) => {
                key = 0x70 + p[1..].parse::<u32>().unwrap() - 1
            }
            p => return Err(format!("Nieznany klawisz: {p}")),
        }
    }
    if key == 0 || mods == 0 {
        return Err("Skrót musi zawierać klawisz modyfikujący (Ctrl/Alt/Shift/Win) i zwykły klawisz.".into());
    }
    Ok((mods, key))
}

pub fn default_prefs() -> Map<String, Value> {
    json!({"enabled": true, "search": "Ctrl+Shift+Space", "autotype": "Ctrl+Shift+L"}).as_object().unwrap().clone()
}

pub fn prefs_file() -> std::path::PathBuf {
    crate::paths::app_dir().join("hotkeys.json")
}

/// Ustawienia skrótów (plik wspólny z 2.x); brakujące klucze – domyślne.
pub fn load_prefs(path: &std::path::Path) -> Map<String, Value> {
    let mut prefs = default_prefs();
    if let Ok(Value::Object(saved)) = std::fs::read(path).map_err(|_| ()).and_then(|b| serde_json::from_slice(&b).map_err(|_| ())) {
        for (k, v) in saved {
            prefs.insert(k, v);
        }
    }
    prefs
}

pub fn save_prefs(path: &std::path::Path, prefs: &Map<String, Value>) -> std::io::Result<()> {
    let mut out = Map::new();
    for (k, default) in default_prefs() {
        out.insert(k.clone(), prefs.get(&k).cloned().unwrap_or(default));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(&Value::Object(out)).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, user: &str, pw: &str, url: &str) -> VaultEntry {
        let mut e = VaultEntry::new(title);
        e.username = user.into();
        e.password = pw.into();
        e.url = url.into();
        e
    }

    fn with_field(mut e: VaultEntry, k: &str, v: &str) -> VaultEntry {
        e.custom_fields.insert(k.into(), v.into());
        e
    }

    #[test]
    fn site_labels() {
        assert_eq!(site_label("https://github.com/login"), "github");
        assert_eq!(site_label("https://online.mbank.pl"), "mbank");
        assert_eq!(site_label("www.allegro.pl"), "allegro");
        assert_eq!(site_label("https://login.microsoftonline.com"), "microsoftonline");
    }

    #[test]
    fn matches_by_domain_title_and_custom_pattern() {
        let gh = entry("GitHub praca", "jan", "p", "https://github.com");
        let bank = entry("Bank", "u", "p", "https://online.mbank.pl");
        let vpn = with_field(entry("VPN", "u", "p", ""), "Autotype okno", "FortiClient");
        let all = [&gh, &bank, &vpn];
        let best = |t: &str| single_best_match(&autotype_matches(all, t)).map(|e| e.id.clone());
        assert_eq!(best("Sign in to GitHub · GitHub - Google Chrome"), Some(gh.id.clone()));
        assert_eq!(best("mBank – bankowość internetowa"), Some(bank.id.clone()));
        assert_eq!(best("FortiClient -- Zero Trust Fabric Agent"), Some(vpn.id.clone()));
        assert!(autotype_matches(all, "Notatnik").is_empty());
    }

    #[test]
    fn ambiguous_match_needs_choice() {
        let a = entry("Google prywatne", "a", "p", "https://accounts.google.com");
        let b = entry("Google firma", "b", "p", "https://accounts.google.com");
        let m = autotype_matches([&a, &b], "Zaloguj się – Konta Google");
        assert_eq!(m.len(), 2);
        assert!(single_best_match(&m).is_none());
    }

    #[test]
    fn sequence_parsing() {
        use Step::*;
        assert_eq!(parse_sequence("{USERNAME}{TAB}{PASSWORD}{ENTER}"),
                   vec![Field(super::Field::Username), Key(super::Key::Tab), Field(super::Field::Password), Key(super::Key::Enter)]);
        assert_eq!(parse_sequence("x{DELAY=200}{totp}"), vec![Text("x".into()), DelayMs(200), Field(super::Field::Totp)]);
        assert_eq!(parse_sequence("a{b}{DELAY=12345}c"), vec![Text("a{b}{DELAY=12345}c".into())]);
        assert_eq!(parse_sequence("{"), vec![Text("{".into())]);
    }

    struct Fake {
        out: Vec<String>,
        windows: Vec<isize>,
        activate_ok: bool,
    }

    impl Keyboard for Fake {
        fn foreground(&mut self) -> isize {
            if self.windows.len() > 1 { self.windows.remove(0) } else { self.windows[0] }
        }
        fn activate(&mut self, _: isize) -> bool {
            self.activate_ok
        }
        fn wait_modifiers_released(&mut self) {}
        fn type_text(&mut self, text: &str) {
            self.out.push(format!("text:{text}"));
        }
        fn press(&mut self, key: Key) {
            self.out.push(format!("key:{key:?}"));
        }
        fn sleep_ms(&mut self, _: u64) {}
    }

    fn fake(windows: &[isize]) -> Fake {
        Fake { out: Vec::new(), windows: windows.to_vec(), activate_ok: true }
    }

    #[test]
    fn types_into_target_window() {
        let e = entry("X", "jan@firma.pl", "Zażółć!1", "");
        let mut kb = fake(&[42]);
        perform(&mut kb, 42, &parse_sequence(&entry_sequence(&e)), &Values::of(&e), None).unwrap();
        assert_eq!(kb.out, ["text:jan@firma.pl", "key:Tab", "text:Zażółć!1", "key:Enter"]);
    }

    #[test]
    fn window_change_aborts_before_password() {
        let e = entry("X", "jan", "TAJNE", "");
        // po wpisaniu loginu użytkownik przełączył okno
        let mut kb = fake(&[42, 42, 42, 99]);
        let err = perform(&mut kb, 42, &parse_sequence(DEFAULT_SEQUENCE), &Values::of(&e), None).unwrap_err();
        assert_eq!(err, WINDOW_CHANGED);
        assert!(!kb.out.iter().any(|o| o.contains("TAJNE")));
    }

    #[test]
    fn target_not_activatable() {
        let e = entry("X", "a", "b", "");
        let mut kb = Fake { out: Vec::new(), windows: vec![7], activate_ok: false };
        assert!(perform(&mut kb, 42, &parse_sequence(DEFAULT_SEQUENCE), &Values::of(&e), None).is_err());
        assert!(kb.out.is_empty());
    }

    #[test]
    fn verify_runs_before_anything_is_typed() {
        let e = entry("X", "a", "TAJNE", "");
        let mut kb = fake(&[42]);
        let mut changed = || Err("zmiana strony".to_string());
        assert!(perform(&mut kb, 42, &parse_sequence(DEFAULT_SEQUENCE), &Values::of(&e), Some(&mut changed)).is_err());
        assert!(kb.out.is_empty());
    }

    #[test]
    fn hotkeys() {
        assert_eq!(parse_hotkey("Ctrl+Shift+Space"), Ok((MOD_CONTROL | MOD_SHIFT, 0x20)));
        assert_eq!(parse_hotkey("alt+F5"), Ok((MOD_ALT, 0x74)));
        assert_eq!(parse_hotkey("Ctrl+Shift+L"), Ok((MOD_CONTROL | MOD_SHIFT, 0x4C)));
        for bad in ["Space", "Ctrl+", "Ctrl+Shift+Ąę", "Ctrl+F25"] {
            assert!(parse_hotkey(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn page_hosts() {
        assert_eq!(page_host("https://www.mbank.pl/logowanie").as_deref(), Some("mbank.pl"));
        assert_eq!(page_host("online.mbank.pl/x?y").as_deref(), Some("online.mbank.pl"));
        assert_eq!(page_host("http://192.168.0.1:8080/").as_deref(), Some("192.168.0.1"));
        assert_eq!(page_host("jak zalogować się do banku"), None);
        assert_eq!(page_host("file:///C:/x.html"), None);
        assert_eq!(page_host(""), None);
    }

    #[test]
    fn host_matching_blocks_lookalikes() {
        assert!(host_matches("mbank.pl", "mbank.pl"));
        assert!(host_matches("online.mbank.pl", "mbank.pl"));
        for fake in ["mbank.pl.evil.com", "evilmbank.pl", "mbank-logowanie.xyz", "mbank.pl.co"] {
            assert!(!host_matches(fake, "mbank.pl"), "{fake}");
        }
        assert!(!host_matches("mbank.pl", "online.mbank.pl"));
        assert!(!host_matches("10.192.168.0.1", "192.168.0.1"));
        assert!(!host_matches("evil.pl", "pl"));
    }

    #[test]
    fn entry_matching_by_address() {
        let bank = entry("Bank", "u", "p", "https://www.mbank.pl");
        let ms = with_field(entry("Office", "u", "p", "https://outlook.office.com"), ADDRESSES_FIELD, "login.microsoftonline.com, account.live.com");
        let nourl = entry("VPN", "u", "p", "");
        let all = [&bank, &ms, &nourl];
        assert_eq!(single_best_match(&browser_matches(all, "online.mbank.pl")).map(|e| &e.id), Some(&bank.id));
        assert_eq!(single_best_match(&browser_matches(all, "login.microsoftonline.com")).map(|e| &e.id), Some(&ms.id));
        assert!(browser_matches(all, "mbank-logowanie.xyz").is_empty());
        assert_eq!(entry_allowed_on(&bank, "mbank-logowanie.xyz"), Some(false));
        assert_eq!(entry_allowed_on(&nourl, "cokolwiek.pl"), None);
    }

    #[test]
    fn english_field_aliases() {
        let mut e = entry("Intranet", "u", "p", "https://intranet.firma.pl");
        for (k, v) in [("Autotype addresses", "sso.firma.pl"), ("Autotype window", "Portal SSO"), ("Autotype sequence", "{PASSWORD}{ENTER}")] {
            e = with_field(e, k, v);
        }
        assert_eq!(single_best_match(&browser_matches([&e], "sso.firma.pl")).map(|x| &x.id), Some(&e.id));
        assert_eq!(single_best_match(&autotype_matches([&e], "Portal SSO - Chrome")).map(|x| &x.id), Some(&e.id));
        assert_eq!(entry_sequence(&e), "{PASSWORD}{ENTER}");
        e = with_field(e, SEQUENCE_FIELD, "{USERNAME}{ENTER}");
        assert_eq!(entry_sequence(&e), "{USERNAME}{ENTER}");
        assert_eq!(remember_host(&e, "nowa.pl"), Some(("Autotype addresses".into(), "sso.firma.pl, nowa.pl".into())));
        assert_eq!(remember_host(&e, "sso.firma.pl"), None);
        assert_eq!(remember_host(&entry("A", "u", "p", ""), "x.pl"), Some((ADDRESSES_FIELD.into(), "x.pl".into())));
    }

    #[test]
    fn exact_address_beats_parent_domain() {
        let a = entry("Google", "a", "p", "https://google.com");
        let b = entry("Google Ads", "b", "p", "https://ads.google.com");
        assert_eq!(single_best_match(&browser_matches([&a, &b], "ads.google.com")).map(|e| &e.id), Some(&b.id));
    }

    fn bank_vault() -> (VaultEntry, VaultEntry) {
        (entry("mBank", "jan", "TAJNE", "https://www.mbank.pl"), entry("GitHub", "g", "p", "github.com"))
    }

    #[test]
    fn browser_matching_address_types_automatically() {
        let (bank, gh) = bank_vault();
        assert_eq!(decide_browser(&[&bank, &gh], "Logowanie – Chrome", Some("online.mbank.pl/login")),
                   Decision::Type { entry_id: bank.id.clone(), expected_host: Some("online.mbank.pl".into()) });
    }

    #[test]
    fn fake_page_with_bank_title_is_not_typed() {
        let (bank, gh) = bank_vault();
        assert_eq!(decide_browser(&[&bank, &gh], "mBank – logowanie - Google Chrome", Some("https://mbank-logowanie.xyz/")),
                   Decision::Warn { entry_id: bank.id.clone(), host: "mbank-logowanie.xyz".into() });
    }

    #[test]
    fn manual_choice_of_other_site_entry_warns() {
        let (bank, gh) = bank_vault();
        let d = decide_browser(&[&bank, &gh], "Jakaś strona", Some("https://inna.pl/"));
        let Decision::Choose { host, note, .. } = d else { panic!("{d:?}") };
        assert_eq!(host.as_deref(), Some("inna.pl"));
        assert!(note.contains("żaden wpis"));
        assert_eq!(decide_choice(&bank, host.as_deref()), Decision::Warn { entry_id: bank.id.clone(), host: "inna.pl".into() });
    }

    #[test]
    fn unreadable_address_never_types_automatically() {
        let (bank, gh) = bank_vault();
        let d = decide_browser(&[&bank, &gh], "mBank – logowanie", None);
        let Decision::Choose { note, host, query, .. } = d else { panic!("{d:?}") };
        assert!(note.contains("Nie udało się sprawdzić adresu"));
        assert_eq!(query, "mBank");
        assert_eq!(decide_choice(&bank, host.as_deref()), Decision::Type { entry_id: bank.id.clone(), expected_host: None });
    }

    #[test]
    fn prefs_file_roundtrip_and_defaults() {
        let path = std::env::temp_dir().join(format!("ks-hotkeys-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(load_prefs(&path), default_prefs());
        let mut p = default_prefs();
        p.insert("search".into(), json!("Ctrl+Alt+K"));
        p.insert("obce".into(), json!(1));
        save_prefs(&path, &p).unwrap();
        let back = load_prefs(&path);
        assert_eq!(back["search"], "Ctrl+Alt+K");
        assert!(!back.contains_key("obce"));
        std::fs::write(&path, b"zepsute").unwrap();
        assert_eq!(load_prefs(&path), default_prefs());
        let _ = std::fs::remove_file(&path);
    }
}
