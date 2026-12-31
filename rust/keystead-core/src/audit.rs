//! Audyt bezpieczeństwa sejfu (port `core/security_audit.py` i `core/watchtower.py`).
//!
//! Wycieki (Have I Been Pwned z k-anonimowością: do sieci trafia tylko 5 znaków skrótu SHA-1),
//! powtórzone, słabe i stare hasła oraz brak 2FA. Stan „już zgłoszonych” wycieków zapisywany lokalnie
//! (identyfikatory wpisów, bez haseł), żeby powiadamiać tylko o nowych.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use chrono::{DateTime, NaiveDateTime, Utc};
use indexmap::IndexMap;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};

use crate::generator::evaluate_password_strength;
use crate::vault::{Vault, VaultEntry};

pub const CONSENT_KEY: &str = "auto_breach_check";
pub const CHECK_INTERVAL_HOURS: f64 = 24.0;

/// Źródło list skrótów HIBP: `range("ABCDE")` → treść odpowiedzi API albo `None` przy błędzie sieci.
pub trait BreachSource {
    fn range(&mut self, prefix: &str) -> Option<String>;
}

/// Bez sprawdzania wycieków.
pub struct NoBreachCheck;
impl BreachSource for NoBreachCheck {
    fn range(&mut self, _prefix: &str) -> Option<String> {
        None
    }
}

/// Sprawdzanie haseł z pamięcią prefiksów (jedno zapytanie na prefiks w czasie audytu).
pub struct BreachChecker<'a> {
    source: &'a mut dyn BreachSource,
    cache: HashMap<String, HashMap<String, i64>>,
}

impl<'a> BreachChecker<'a> {
    pub fn new(source: &'a mut dyn BreachSource) -> Self {
        Self { source, cache: HashMap::new() }
    }

    /// Liczba wycieków hasła; `-1`, gdy API było niedostępne.
    pub fn count(&mut self, password: &str) -> i64 {
        if password.is_empty() {
            return 0;
        }
        let hex: String = Sha1::digest(password.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
        let (prefix, suffix) = hex.split_at(5);
        if !self.cache.contains_key(prefix) {
            let Some(body) = self.source.range(prefix) else { return -1 };
            let map = body
                .lines()
                .filter_map(|l| {
                    let (s, c) = l.trim().split_once(':')?;
                    Some((s.trim().to_uppercase(), c.trim().parse::<i64>().ok()?))
                })
                .collect();
            self.cache.insert(prefix.to_string(), map);
        }
        self.cache[prefix].get(suffix).copied().unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct AuditIssue {
    pub entry_id: String,
    pub entry_title: String,
    pub entry_username: String,
    pub entry_category: String,
    pub issue_type: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub description: String,
    pub leak_count: i64,
    pub shared_with: Vec<String>,
}

impl AuditIssue {
    fn new(e: &VaultEntry, issue_type: &'static str, severity: &'static str, title: String, description: String) -> Self {
        Self {
            entry_id: e.id.clone(),
            entry_title: e.title.clone(),
            entry_username: e.username.clone(),
            entry_category: e.category.clone(),
            issue_type,
            severity,
            title,
            description,
            leak_count: 0,
            shared_with: Vec::new(),
        }
    }

    pub fn to_value(&self) -> Value {
        json!({"entry_id": self.entry_id, "entry_title": self.entry_title, "entry_username": self.entry_username,
               "entry_category": self.entry_category, "issue_type": self.issue_type, "severity": self.severity,
               "title": self.title, "description": self.description, "leak_count": self.leak_count,
               "shared_with": self.shared_with})
    }
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub total_entries: usize,
    pub score: i64,
    pub rating_label: &'static str,
    pub rating_color: &'static str,
    pub issues: Vec<AuditIssue>,
    pub hibp_failures: usize,
}

impl AuditReport {
    pub fn of_type(&self, t: &str) -> impl Iterator<Item = &AuditIssue> {
        let t = t.to_string();
        self.issues.iter().filter(move |i| i.issue_type == t)
    }

    fn count(&self, t: &str) -> i64 {
        self.of_type(t).count() as i64
    }

    fn calculate_score(&mut self) {
        if self.total_entries == 0 {
            self.score = 100;
            self.rating_label = "Pusty sejf";
            self.rating_color = "#9ca3af";
            return;
        }
        let penalty = self.count("breached") * 25 + self.count("reused") * 10 + self.count("weak") * 8
            + self.count("missing_totp") * 3 + self.count("stale") * 2;
        self.score = (100 - penalty).clamp(0, 100);
        (self.rating_label, self.rating_color) = match self.score {
            85.. => ("Doskonały (Wysoki poziom ochrony)", "#10b981"),
            65.. => ("Dobry (Zalecane drobne poprawki)", "#f59e0b"),
            40.. => ("Średni (Wykryto zagrożenia)", "#f97316"),
            _ => ("Krytyczny (Pilnie zmień wyciekłe hasła!)", "#ef4444"),
        };
    }

    /// Liczba wpisów wymagających uwagi (bez „brak 2FA” – to zalecenie, nie zagrożenie).
    pub fn attention_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| matches!(i.issue_type, "breached" | "reused" | "weak" | "stale"))
            .map(|i| i.entry_id.as_str())
            .collect::<HashSet<_>>()
            .len()
    }

    /// Zbiorcze liczby wysyłane na serwer firmy (bez żadnych danych z sejfu) – jak `build_security_report`.
    pub fn server_summary(&self) -> Value {
        let reused: HashSet<&str> = self.of_type("reused").map(|i| i.entry_id.as_str()).collect();
        json!({
            "score": self.score,
            "total": self.total_entries,
            "breached": self.count("breached"),
            "reused": reused.len(),
            "weak": self.count("weak"),
            "missing_totp": self.count("missing_totp"),
            "stale": self.count("stale"),
            "hibp_checked": self.hibp_failures < self.total_entries.max(1),
        })
    }

    pub fn to_value(&self) -> Value {
        json!({"total_entries": self.total_entries, "score": self.score, "rating_label": self.rating_label,
               "rating_color": self.rating_color, "hibp_failures": self.hibp_failures,
               "attention": self.attention_count(),
               "issues": self.issues.iter().map(AuditIssue::to_value).collect::<Vec<_>>()})
    }
}

/// `datetime.fromisoformat` dla dat z sejfu (z przesunięciem albo bez – wtedy UTC).
pub fn parse_iso(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(value) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(value, fmt) {
            return Some(n.and_utc());
        }
    }
    chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|n| n.and_utc())
}

/// Data ustawienia bieżącego hasła: archiwizacja poprzedniego hasła lub utworzenie wpisu.
fn password_changed_at(e: &VaultEntry) -> Option<DateTime<Utc>> {
    if let Some(last) = e.password_history.last() {
        if let Some(d) = last.get("archived_at").and_then(Value::as_str).and_then(parse_iso) {
            return Some(d);
        }
    }
    parse_iso(&e.created_at)
}

/// Liczba z separatorem tysięcy jak `{:,}` w Pythonie.
fn thousands(n: i64) -> String {
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if n < 0 { format!("-{out}") } else { out }
}

pub fn run_vault_audit(vault: &Vault, breaches: Option<&mut dyn BreachSource>, now: DateTime<Utc>,
                       mut progress: impl FnMut(usize, usize)) -> AuditReport {
    let entries: Vec<&VaultEntry> = vault.entries.values().collect();
    let mut report = AuditReport { total_entries: entries.len(), score: 100, rating_label: "Doskonały", rating_color: "#10b981",
                                   issues: Vec::new(), hibp_failures: 0 };
    if entries.is_empty() {
        report.calculate_score();
        return report;
    }
    let mut checker = breaches.map(BreachChecker::new);
    let mut password_map: IndexMap<&str, Vec<&VaultEntry>> = IndexMap::new();
    for e in &entries {
        if !e.password.is_empty() {
            password_map.entry(e.password.as_str()).or_default().push(e);
        }
    }
    let total = entries.len();
    for (idx, e) in entries.iter().enumerate() {
        progress(idx + 1, total);
        let pwd = e.password.as_str();
        if let (Some(c), false) = (checker.as_mut(), pwd.is_empty()) {
            let leaks = c.count(pwd);
            if leaks < 0 {
                report.hibp_failures += 1;
            }
            if leaks > 0 {
                let mut i = AuditIssue::new(e, "breached", "critical", "Hasło znalezione w wyciekach danych!".into(),
                    format!("To hasło pojawiło się w znanych wyciekach danych {} razy. Hakerzy posiadają je w swoich słownikach ataku.", thousands(leaks)));
                i.leak_count = leaks;
                report.issues.push(i);
            }
        }
        if !pwd.is_empty() {
            let s = evaluate_password_strength(pwd);
            if s.score <= 2 || s.entropy < 45.0 {
                report.issues.push(AuditIssue::new(e, "weak", if s.score <= 1 { "high" } else { "medium" },
                    format!("Słabe hasło ({})", s.label),
                    format!("Hasło ma niską entropię ({} bitów). {}", s.entropy, s.feedback.join(" "))));
            }
        } else if e.category == "Loginy" {
            report.issues.push(AuditIssue::new(e, "weak", "critical", "Brak hasła we wpisie logowania".into(),
                "Ten wpis nie posiada zapisanego hasła.".into()));
        }
        if (e.category == "Loginy" || e.category == "Konta internetowe") && e.totp_secret.is_empty() {
            report.issues.push(AuditIssue::new(e, "missing_totp", "low", "Brak skonfigurowanego 2FA (TOTP)".into(),
                "Dla tego konta nie skonfigurowano jednorazowych kodów dwuskładnikowych.".into()));
        }
        if !pwd.is_empty() {
            if let Some(changed) = password_changed_at(e) {
                let age = (now - changed).num_days();
                if age > 180 {
                    report.issues.push(AuditIssue::new(e, "stale", "low", format!("Hasło niezmieniane od {age} dni"),
                        format!("Ostatnia zmiana hasła miała miejsce {age} dni temu ({}).", changed.date_naive())));
                }
            }
        }
    }
    for matched in password_map.values() {
        if matched.len() > 1 {
            for e in matched {
                let others: Vec<String> = matched.iter().filter(|o| o.id != e.id).map(|o| o.title.clone()).collect();
                let mut i = AuditIssue::new(e, "reused", "high", format!("Hasło używane na {} różnych kontach!", matched.len()),
                    format!("Identyczne hasło jest współdzielone z kontami: {}.", others.join(", ")));
                i.shared_with = others;
                report.issues.push(i);
            }
        }
    }
    report.calculate_score();
    report
}

/// Zgoda na automatyczne sprawdzanie wycieków: `None` = nie pytano.
pub fn consent(settings: &Map<String, Value>) -> Option<bool> {
    settings.get(CONSENT_KEY).and_then(Value::as_bool)
}

// ------------------------------------------------------------------ monitor wycieków (stan lokalny)
pub struct Watchtower {
    path: PathBuf,
}

impl Watchtower {
    pub fn new(target: &str) -> Self {
        Self::in_dir(target, crate::paths::app_dir().join("watch"))
    }

    pub fn in_dir(target: &str, dir: PathBuf) -> Self {
        Self { path: dir.join(format!("{target}.json")) }
    }

    fn load(&self) -> Map<String, Value> {
        std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    }

    fn save(&self, data: &Map<String, Value>) {
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, serde_json::to_vec(data).expect("JSON")).is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }

    fn now() -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    }

    pub fn breach_check_due(&self) -> bool {
        Self::now() - self.load().get("last_breach_check").and_then(Value::as_f64).unwrap_or(0.0) > CHECK_INTERVAL_HOURS * 3600.0
    }

    pub fn known_breached(&self) -> Vec<String> {
        self.load()
            .get("known_breached")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default()
    }

    /// Zapisuje wynik i zwraca NOWE wycieki [(id, tytuł)] – tylko gdy faktycznie sprawdzano wycieki.
    pub fn record(&self, report: &AuditReport, breach_checked: bool) -> Vec<(String, String)> {
        if !breach_checked {
            return Vec::new();
        }
        let mut state = self.load();
        let current: IndexMap<&str, &str> =
            report.of_type("breached").map(|i| (i.entry_id.as_str(), i.entry_title.as_str())).collect();
        let known: HashSet<String> = self.known_breached().into_iter().collect();
        let new = current.iter().filter(|(id, _)| !known.contains(**id)).map(|(id, t)| (id.to_string(), t.to_string())).collect();
        let mut ids: Vec<&str> = current.keys().copied().collect();
        ids.sort();
        state.insert("known_breached".into(), json!(ids));
        let mut last = Self::now();
        if report.hibp_failures > 0 && current.is_empty() {
            last -= (CHECK_INTERVAL_HOURS - 1.0) * 3600.0; // ponów za godzinę
        }
        state.insert("last_breach_check".into(), json!(last));
        self.save(&state);
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{EntryUpdate, Vault, VaultEntry};

    struct FakeHibp(Vec<String>);
    impl BreachSource for FakeHibp {
        fn range(&mut self, prefix: &str) -> Option<String> {
            self.0.push(prefix.to_string());
            // "password" → SHA1 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
            (prefix == "5BAA6").then(|| "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n0000000000000000000000000000000000A:1".into())
        }
    }

    fn entry(v: &mut Vault, title: &str, category: &str, password: &str) -> String {
        let mut e = VaultEntry::new(title);
        e.update(EntryUpdate { category: Some(category.into()), password: Some(password.into()), ..Default::default() });
        let id = e.id.clone();
        v.add_entry(e);
        id
    }

    #[test]
    fn finds_breached_weak_reused_and_missing_totp() {
        let mut v = Vault::new("t");
        let a = entry(&mut v, "A", "Loginy", "password");
        entry(&mut v, "B", "Loginy", "password");
        entry(&mut v, "C", "Bezpieczne notatki", "Xk9#mQ2$vL7!pR4@zT8&");
        let mut src = FakeHibp(vec![]);
        let r = run_vault_audit(&v, Some(&mut src), Utc::now(), |_, _| {});
        assert_eq!(src.0.iter().filter(|p| *p == "5BAA6").count(), 1, "jeden zapytanie na prefiks");
        assert_eq!(src.0.len(), 2);
        let breached: Vec<_> = r.of_type("breached").collect();
        assert_eq!(breached.len(), 2);
        assert_eq!(breached[0].leak_count, 3861493);
        assert!(breached[0].description.contains("3,861,493"));
        assert_eq!(r.of_type("reused").count(), 2);
        assert_eq!(r.of_type("missing_totp").count(), 2);
        assert!(r.of_type("weak").any(|i| i.entry_id == a));
        // 2×25 + 2×10 + 2×8 + 2×3 = 92 → 8
        assert_eq!(r.score, 8);
        assert_eq!(r.rating_label, "Krytyczny (Pilnie zmień wyciekłe hasła!)");
        assert_eq!(r.attention_count(), 2);
        let s = r.server_summary();
        assert_eq!((s["breached"].as_i64(), s["reused"].as_i64(), s["hibp_checked"].as_bool()), (Some(2), Some(2), Some(true)));
    }

    #[test]
    fn network_failure_counts_and_stale_passwords() {
        let mut v = Vault::new("t");
        let id = entry(&mut v, "Stare", "Bezpieczne notatki", "Xk9#mQ2$vL7!pR4@zT8&");
        v.entries.get_mut(&id).unwrap().created_at = "2020-01-01T00:00:00".into();
        let r = run_vault_audit(&v, Some(&mut NoBreachCheck), Utc::now(), |_, _| {});
        assert_eq!(r.hibp_failures, 1);
        assert_eq!(r.of_type("stale").count(), 1);
        assert!(!r.server_summary()["hibp_checked"].as_bool().unwrap());
    }

    #[test]
    fn empty_vault_scores_100() {
        let r = run_vault_audit(&Vault::new("t"), None, Utc::now(), |_, _| {});
        assert_eq!((r.score, r.rating_label), (100, "Pusty sejf"));
    }

    #[test]
    fn watchtower_reports_only_new_breaches() {
        let dir = std::env::temp_dir().join(format!("ks-watch-{}", uuid::Uuid::new_v4()));
        let w = Watchtower::in_dir("t", dir);
        assert!(w.breach_check_due());
        let mut v = Vault::new("t");
        entry(&mut v, "A", "Loginy", "password");
        let r = run_vault_audit(&v, Some(&mut FakeHibp(vec![])), Utc::now(), |_, _| {});
        assert_eq!(w.record(&r, true).len(), 1);
        assert!(w.record(&r, true).is_empty(), "drugi raz bez powiadomienia");
        assert!(!w.breach_check_due());
        assert_eq!(w.known_breached().len(), 1);
    }

    #[test]
    fn thousands_separator() {
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(999), "999");
    }
}
