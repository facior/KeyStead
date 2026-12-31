//! Polityki bezpieczeństwa firmy (z serwera KeyStead), jak `ui/policy.py` w wersji 2.x.
//!
//! Użytkownik może ustawić coś bezpieczniej niż wymaga polityka, ale nie mniej bezpiecznie:
//! krótszy czas blokady, szybsze czyszczenie schowka, silniejsze hasło główne.

use serde_json::{Map, Value};

pub const LOCK_CHOICES: [i64; 6] = [1, 5, 10, 15, 30, 0];
pub const CLIPBOARD_CHOICES: [i64; 4] = [10, 30, 60, 0];

/// Sensowne zakresy limitów. Wartość spoza zakresu (np. ujemna) znaczy „bez limitu” – inaczej
/// złośliwy serwer mógłby ustawić -1 i wyłączyć tym automatyczną blokadę oraz czyszczenie schowka.
fn range(key: &str) -> (i64, i64) {
    match key {
        "max_auto_lock_minutes" => (1, 1440),
        "max_clipboard_seconds" => (5, 600),
        _ => (1, 1_000_000),
    }
}

/// Liczba jak `int(value or 0)` w Pythonie: liczby całkowite, ułamki (obcięte), napisy z liczbą, bool.
fn as_int(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite() && f.abs() < 9e18).map(|f| f.trunc() as i64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        Some(Value::Bool(b)) => *b as i64,
        _ => 0,
    }
}

pub fn limit(policy: &Map<String, Value>, key: &str) -> i64 {
    let value = as_int(policy.get(key));
    let (low, high) = range(key);
    if (low..=high).contains(&value) { value } else { 0 }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Czas blokady w minutach (0 = nigdy) po zastosowaniu polityki.
pub fn effective_auto_lock(user_minutes: i64, policy: &Map<String, Value>) -> i64 {
    let lim = limit(policy, "max_auto_lock_minutes");
    if lim == 0 {
        return user_minutes;
    }
    if user_minutes == 0 {
        return if truthy(policy.get("allow_never_lock")) { 0 } else { lim };
    }
    user_minutes.min(lim)
}

pub fn effective_clipboard(user_seconds: i64, policy: &Map<String, Value>) -> i64 {
    let lim = limit(policy, "max_clipboard_seconds");
    if lim == 0 {
        return user_seconds;
    }
    if user_seconds == 0 { lim } else { user_seconds.min(lim) }
}

/// Dozwolone czasy blokady (minuty, 0 = nigdy) – kolejność jak w formularzu 2.x.
pub fn lock_choices(policy: &Map<String, Value>) -> Vec<i64> {
    let lim = limit(policy, "max_auto_lock_minutes");
    if lim == 0 {
        return LOCK_CHOICES.to_vec();
    }
    let mut allowed: Vec<i64> = LOCK_CHOICES.iter().copied().filter(|&m| m > 0 && m <= lim).collect();
    if truthy(policy.get("allow_never_lock")) {
        allowed.push(0);
    }
    if !allowed.contains(&lim) {
        allowed.insert(0, lim);
    }
    allowed
}

pub fn clipboard_choices(policy: &Map<String, Value>) -> Vec<i64> {
    let lim = limit(policy, "max_clipboard_seconds");
    if lim == 0 {
        return CLIPBOARD_CHOICES.to_vec();
    }
    let mut allowed: Vec<i64> = CLIPBOARD_CHOICES.iter().copied().filter(|&s| s > 0 && s <= lim).collect();
    if !allowed.contains(&lim) {
        allowed.push(lim);
    }
    allowed
}

pub fn min_master_score(policy: &Map<String, Value>) -> i64 {
    limit(policy, "min_master_score").clamp(0, 4)
}

pub fn personal_backups_allowed(policy: &Map<String, Value>) -> bool {
    match policy.get("allow_personal_backups") {
        None => true,
        v => truthy(v),
    }
}

pub fn quick_unlock_allowed(policy: &Map<String, Value>) -> bool {
    !matches!(policy.get("allow_quick_unlock"), Some(Value::Bool(false)))
}

/// Okres ważności szybkiego odblokowania (dni, 1–90; domyślnie 14).
pub fn quick_unlock_days(policy: &Map<String, Value>) -> i64 {
    let days = match policy.get("quick_unlock_days") {
        v if truthy(v) => match v {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(crate::quick_unlock::DEFAULT_VALID_DAYS),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(crate::quick_unlock::DEFAULT_VALID_DAYS),
            _ => crate::quick_unlock::DEFAULT_VALID_DAYS,
        },
        _ => crate::quick_unlock::DEFAULT_VALID_DAYS,
    };
    days.clamp(1, 90)
}

pub fn score_label(score: i64) -> &'static str {
    match score {
        1 => "słabe",
        2 => "średnie",
        3 => "silne",
        4 => "bardzo silne",
        _ => "bez wymagań",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn auto_lock_respects_limit() {
        let pol = p(json!({"max_auto_lock_minutes": 10}));
        assert_eq!(effective_auto_lock(5, &pol), 5);
        assert_eq!(effective_auto_lock(30, &pol), 10);
        assert_eq!(effective_auto_lock(0, &pol), 10);
        assert_eq!(effective_auto_lock(0, &p(json!({"max_auto_lock_minutes": 10, "allow_never_lock": true}))), 0);
        assert_eq!(effective_auto_lock(0, &Map::new()), 0);
    }

    #[test]
    fn hostile_limits_mean_no_limit() {
        assert_eq!(effective_auto_lock(5, &p(json!({"max_auto_lock_minutes": -1}))), 5);
        assert_eq!(effective_clipboard(0, &p(json!({"max_clipboard_seconds": 2}))), 0);
        assert_eq!(effective_clipboard(0, &p(json!({"max_clipboard_seconds": "abc"}))), 0);
        assert_eq!(effective_clipboard(60, &p(json!({"max_clipboard_seconds": "20"}))), 20);
    }

    #[test]
    fn choices_like_python() {
        assert_eq!(lock_choices(&p(json!({"max_auto_lock_minutes": 12}))), vec![12, 1, 5, 10]);
        assert_eq!(lock_choices(&p(json!({"max_auto_lock_minutes": 15, "allow_never_lock": 1}))), vec![1, 5, 10, 15, 0]);
        assert_eq!(clipboard_choices(&p(json!({"max_clipboard_seconds": 45}))), vec![10, 30, 45]);
        assert_eq!(min_master_score(&p(json!({"min_master_score": 9}))), 4);
        assert_eq!(min_master_score(&p(json!({"min_master_score": 3}))), 3);
    }

    #[test]
    fn quick_unlock_policy() {
        assert!(quick_unlock_allowed(&Map::new()));
        assert!(!quick_unlock_allowed(&p(json!({"allow_quick_unlock": false}))));
        assert_eq!(quick_unlock_days(&p(json!({"quick_unlock_days": 500}))), 90);
        assert_eq!(quick_unlock_days(&p(json!({"quick_unlock_days": null}))), 14);
        assert!(personal_backups_allowed(&Map::new()));
        assert!(!personal_backups_allowed(&p(json!({"allow_personal_backups": false}))));
    }
}
