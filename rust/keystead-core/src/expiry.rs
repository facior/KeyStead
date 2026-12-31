//! Data ważności hasła (port `core/expiry.py`). Data siedzi w polu niestandardowym wpisu, więc starsze
//! wersje aplikacji zachowują ją przy zapisie i pokazują jako zwykłe pole. Format RRRR-MM-DD; odczytywane
//! są też DD.MM.RRRR i DD-MM-RRRR (wpisane ręcznie).

use chrono::{Duration, NaiveDate};
use indexmap::IndexMap;

use crate::vault::VaultEntry;

pub const EXPIRY_FIELD: &str = "Hasło ważne do";
pub const EXPIRY_ALIASES: [&str; 1] = ["Password expires"];
pub const SOON_DAYS: i64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Expired,
    Soon,
    Ok,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Expired => "expired",
            Status::Soon => "soon",
            Status::Ok => "ok",
        }
    }
}

pub fn parse_date(text: &str) -> Option<NaiveDate> {
    let t = text.trim();
    let nums: Vec<&str> = t.split(|c| c == '-' || c == '.' || c == '/').collect();
    if nums.len() != 3 || nums.iter().any(|n| n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let iso = nums[0].len() == 4 && t.matches('-').count() == 2 && nums[1].len() <= 2 && nums[2].len() <= 2;
    let eu = nums[2].len() == 4 && nums[0].len() <= 2 && nums[1].len() <= 2;
    let n = |s: &str| s.parse::<u32>().ok();
    if iso {
        NaiveDate::from_ymd_opt(nums[0].parse().ok()?, n(nums[1])?, n(nums[2])?)
    } else if eu {
        NaiveDate::from_ymd_opt(nums[2].parse().ok()?, n(nums[1])?, n(nums[0])?)
    } else {
        None
    }
}

pub fn field_name(e: &VaultEntry) -> Option<&'static str> {
    std::iter::once(EXPIRY_FIELD).chain(EXPIRY_ALIASES).find(|n| e.custom_fields.contains_key(*n))
}

pub fn get_expiry(e: &VaultEntry) -> Option<NaiveDate> {
    field_name(e).and_then(|n| parse_date(&e.custom_fields[n]))
}

/// Ustawia (albo usuwa przy `None`) datę w polach niestandardowych.
pub fn set_expiry_field(fields: &mut IndexMap<String, String>, value: Option<NaiveDate>) {
    for n in std::iter::once(EXPIRY_FIELD).chain(EXPIRY_ALIASES) {
        fields.shift_remove(n);
    }
    if let Some(d) = value {
        fields.insert(EXPIRY_FIELD.into(), d.format("%Y-%m-%d").to_string());
    }
}

/// (stan, dni do wygaśnięcia – ujemne po terminie) albo `None`, gdy wpis nie ma daty.
pub fn status(e: &VaultEntry, today: NaiveDate) -> Option<(Status, i64)> {
    let days = (get_expiry(e)? - today).num_days();
    Some(if days < 0 {
        (Status::Expired, days)
    } else if days <= SOON_DAYS {
        (Status::Soon, days)
    } else {
        (Status::Ok, days)
    })
}

/// Wpisy z hasłem wygasłym lub wkrótce wygasającym – najpilniejsze najpierw.
pub fn attention<'a>(entries: impl Iterator<Item = &'a VaultEntry>, today: NaiveDate) -> Vec<(&'a VaultEntry, Status, i64)> {
    let mut out: Vec<_> = entries
        .filter_map(|e| status(e, today).filter(|(s, _)| *s != Status::Ok).map(|(s, d)| (e, s, d)))
        .collect();
    out.sort_by_key(|x| x.2);
    out
}

pub fn in_days(days: i64, today: NaiveDate) -> NaiveDate {
    today + Duration::days(days)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn parses_formats_like_python() {
        assert_eq!(parse_date("2027-03-05"), Some(d(2027, 3, 5)));
        assert_eq!(parse_date(" 5.3.2027 "), Some(d(2027, 3, 5)));
        assert_eq!(parse_date("05-03-2027"), Some(d(2027, 3, 5)));
        assert_eq!(parse_date("05/03/2027"), Some(d(2027, 3, 5)));
        assert_eq!(parse_date("2027-02-30"), None);
        assert_eq!(parse_date("2027.03.05"), None);
        assert_eq!(parse_date("jutro"), None);
    }

    #[test]
    fn status_and_attention() {
        let today = d(2027, 1, 1);
        let mut a = VaultEntry::new("A");
        set_expiry_field(&mut a.custom_fields, Some(d(2026, 12, 30)));
        let mut b = VaultEntry::new("B");
        b.custom_fields.insert("Password expires".into(), "10.01.2027".into());
        let mut c = VaultEntry::new("C");
        set_expiry_field(&mut c.custom_fields, Some(in_days(30, today)));
        assert_eq!(status(&a, today), Some((Status::Expired, -2)));
        assert_eq!(status(&b, today), Some((Status::Soon, 9)));
        assert_eq!(status(&c, today).unwrap().0, Status::Ok);
        let att = attention([&b, &a, &c].into_iter(), today);
        assert_eq!(att.iter().map(|x| x.0.title.as_str()).collect::<Vec<_>>(), vec!["A", "B"]);
        set_expiry_field(&mut b.custom_fields, None);
        assert!(b.custom_fields.is_empty());
    }
}
