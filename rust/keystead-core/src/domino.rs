//! Mapa domina kont (Centrum ratunkowe) – port `core/domino.py`: które skrzynki e-mail „otwierają” które konta.
//!
//! Większość serwisów pozwala zresetować hasło przez e-mail – kto przejmie skrzynkę, przejmie też wszystkie konta
//! założone na ten adres. Analiza działa tylko na danych z sejfu (bez internetu):
//!
//! ```text
//! adres e-mail konta  = login wpisu (jeśli wygląda jak e-mail) albo pole „E-mail” / „E-mail odzyskiwania”
//! wpis skrzynki       = wpis z tym samym adresem na stronie dostawcy poczty (gmail.com → google.com itd.)
//! ```
//!
//! Dla każdej skrzynki: ile kont od niej zależy (w tym ważnych – bank, zakupy, administracja), jak dobrze jest
//! zabezpieczona (2FA, siła i powtórzenia hasła, wycieki) i co poprawić najpierw.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

use fancy_regex::Regex;
use indexmap::IndexMap;

use crate::generator::evaluate_password_strength;
use crate::vault::VaultEntry;

pub const EMAIL_FIELDS: [&str; 5] = ["E-mail", "Email", "E-mail odzyskiwania", "Recovery e-mail", "Adres e-mail"];

/// Dostawcy poczty: domena adresu → domeny stron logowania do skrzynki.
const PROVIDERS: &[(&str, &[&str])] = &[
    ("gmail.com", &["google.com", "gmail.com"]), ("googlemail.com", &["google.com", "gmail.com"]),
    ("outlook.com", &["live.com", "microsoft.com", "outlook.com", "office.com"]),
    ("hotmail.com", &["live.com", "microsoft.com", "outlook.com"]), ("live.com", &["live.com", "microsoft.com"]),
    ("msn.com", &["live.com", "microsoft.com"]), ("icloud.com", &["apple.com", "icloud.com"]),
    ("me.com", &["apple.com", "icloud.com"]), ("yahoo.com", &["yahoo.com"]), ("proton.me", &["proton.me"]),
    ("protonmail.com", &["proton.me", "protonmail.com"]), ("wp.pl", &["wp.pl"]), ("o2.pl", &["o2.pl"]),
    ("tlen.pl", &["o2.pl"]), ("onet.pl", &["onet.pl"]), ("op.pl", &["onet.pl"]), ("vp.pl", &["onet.pl"]),
    ("interia.pl", &["interia.pl"]), ("interia.eu", &["interia.pl"]), ("poczta.fm", &["interia.pl"]),
    ("gazeta.pl", &["gazeta.pl"]), ("gmx.com", &["gmx.com"]), ("gmx.net", &["gmx.net"]), ("aol.com", &["aol.com"]),
    ("zoho.com", &["zoho.com"]),
];

/// Konta, których przejęcie najbardziej boli (dopasowanie po domenie strony albo nazwie / kategorii wpisu).
pub const IMPORTANT: &[(&str, &str, &[&str])] = &[
    ("bank", "bank", &["pkobp", "ipko", "mbank", "ing.pl", "santander", "pekao", "millennium", "aliorbank",
                       "bnpparibas", "creditagricole", "citi", "velobank", "revolut", "nest", "bank", "paypal",
                       "wise.com", "zen.com", "blik"]),
    ("gov", "urząd", &["gov.pl", "epuap", "pz.gov", "mobywatel", "podatki", "zus", "e-urzad"]),
    ("shop", "zakupy", &["allegro", "amazon", "olx", "aliexpress", "temu", "zalando", "empik", "ebay", "vinted"]),
    ("social", "społecznościowe", &["facebook", "instagram", "twitter", "x.com", "tiktok", "linkedin"]),
    ("crypto", "kryptowaluty", &["binance", "coinbase", "kraken", "zondacrypto", "bitpanda"]),
];

/// Gdzie wylogować wszystkie urządzenia i włączyć 2FA (strony ustawień dużych dostawców).
const SECURITY_PAGES: &[(&str, &str, &str)] = &[
    ("google.com", "https://myaccount.google.com/device-activity", "https://myaccount.google.com/signinoptions/twosv"),
    ("live.com", "https://account.microsoft.com/devices", "https://account.microsoft.com/security"),
    ("microsoft.com", "https://account.microsoft.com/devices", "https://account.microsoft.com/security"),
    ("apple.com", "https://account.apple.com/account/manage", "https://account.apple.com/account/manage"),
    ("facebook.com", "https://www.facebook.com/settings?tab=security", "https://www.facebook.com/security/2fac/settings"),
    ("instagram.com", "https://www.instagram.com/accounts/login_activity/", "https://www.instagram.com/accounts/two_factor_authentication/"),
    ("allegro.pl", "https://allegro.pl/moje-allegro/moje-konto/bezpieczenstwo", "https://allegro.pl/moje-allegro/moje-konto/bezpieczenstwo"),
    ("wp.pl", "https://profil.wp.pl/", "https://profil.wp.pl/"),
    ("onet.pl", "https://konto.onet.pl/", "https://konto.onet.pl/"),
    ("interia.pl", "https://poczta.interia.pl/ustawienia", "https://poczta.interia.pl/ustawienia"),
];

pub const PROBLEM_NO_ENTRY: &str = "Brak wpisu z hasłem do tej skrzynki – dodaj go, żeby KeyStead mógł ją sprawdzić.";
pub const PROBLEM_NO_2FA: &str = "Brak weryfikacji dwuetapowej (2FA) – włącz ją w pierwszej kolejności.";
pub const PROBLEM_WEAK: &str = "Słabe hasło do skrzynki.";
pub const PROBLEM_REUSED: &str = "To samo hasło jest użyte także w innym koncie.";
pub const PROBLEM_BREACHED: &str = "Hasło do skrzynki było w wycieku danych – zmień je natychmiast.";

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+'-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$").unwrap())
}

fn is_email(s: &str) -> bool {
    email_re().is_match(s).unwrap_or(false)
}

/// Nazwa hosta z adresu (jak `urlparse(...).hostname`: bez użytkownika i portu, małymi literami).
pub fn host(url: &str) -> String {
    let url = url.trim();
    if url.is_empty() {
        return String::new();
    }
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let netloc = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = netloc.rsplit_once('@').map(|(_, h)| h).unwrap_or(netloc);
    let h = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    h.to_lowercase()
}

pub fn matches_domain(h: &str, domain: &str) -> bool {
    h == domain || h.ends_with(&format!(".{domain}"))
}

pub fn entry_emails(e: &VaultEntry) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let user = e.username.trim();
    if is_email(user) {
        out.insert(user.to_lowercase());
    }
    for name in EMAIL_FIELDS {
        let v = e.custom_fields.get(name).map(|s| s.trim()).unwrap_or("");
        if is_email(v) {
            out.insert(v.to_lowercase());
        }
    }
    out
}

/// Rodzaj ważnego konta („bank”, „gov”, „shop”, „social”, „crypto”) albo `None`.
pub fn importance(e: &VaultEntry) -> Option<&'static str> {
    let h = host(&e.url);
    let text = format!("{h} {} {}", e.title, e.category).to_lowercase();
    for (kind, _label, words) in IMPORTANT {
        for w in *words {
            // „x.com” to domena – nie może pasować do „netflix.com”; słowa bez kropki szukamy w tekście
            if (w.contains('.') && !h.is_empty() && matches_domain(&h, w)) || (!w.contains('.') && text.contains(w)) {
                return Some(kind);
            }
        }
    }
    None
}

pub fn importance_label(kind: &str) -> &'static str {
    IMPORTANT.iter().find(|(k, _, _)| *k == kind).map(|(_, l, _)| *l).unwrap_or("")
}

fn provider_sites(domain: &str) -> Vec<&str> {
    PROVIDERS.iter().find(|(d, _)| *d == domain).map(|(_, s)| s.to_vec()).unwrap_or_else(|| vec![domain])
}

/// Czy wpis to logowanie do skrzynki `email` (adres + strona dostawcy poczty albo poczta firmowa).
pub fn is_mailbox_for(e: &VaultEntry, email: &str) -> bool {
    if !entry_emails(e).contains(email) {
        return false;
    }
    let domain = email.split_once('@').map(|(_, d)| d).unwrap_or("");
    let h = host(&e.url);
    if provider_sites(domain).iter().any(|s| matches_domain(&h, s)) {
        return true;
    }
    let words = format!("{} {}", e.title, e.category).to_lowercase();
    ["poczta", "mail", "skrzynka", "e-mail", "outlook", "gmail"].iter().any(|w| words.contains(w))
}

/// Skrzynka e-mail, która może zresetować hasła innych kont (wpisy przez identyfikatory).
#[derive(Debug, Clone)]
pub struct Key {
    pub email: String,
    pub mailbox: Option<String>,
    pub dependents: Vec<String>,
    pub important: IndexMap<&'static str, usize>,
    pub problems: Vec<&'static str>,
    /// 0 = dobrze … 3 = pilne
    pub risk: u8,
    provider_host: String,
}

impl Key {
    pub fn provider_host(&self) -> &str {
        &self.provider_host
    }
}

/// Skrzynki od najbardziej ryzykownej: najpierw stan zabezpieczeń, potem liczba zależnych kont.
pub fn analyze<'a>(entries: impl IntoIterator<Item = &'a VaultEntry>, breached_ids: &HashSet<String>) -> Vec<Key> {
    let entries: Vec<&VaultEntry> = entries.into_iter().collect();
    let mut emails: IndexMap<String, ()> = IndexMap::new();
    for e in &entries {
        for m in entry_emails(e) {
            emails.entry(m).or_insert(());
        }
    }
    let mut password_count: HashMap<&str, usize> = HashMap::new();
    for e in &entries {
        if !e.password.is_empty() {
            *password_count.entry(e.password.as_str()).or_default() += 1;
        }
    }
    let mut keys = Vec::new();
    for email in emails.into_keys() {
        let mailbox = entries.iter().find(|e| is_mailbox_for(e, &email)).copied();
        let mut key = Key { email: email.clone(), mailbox: mailbox.map(|e| e.id.clone()), dependents: vec![], important: IndexMap::new(),
                            problems: vec![], risk: 0, provider_host: String::new() };
        for e in &entries {
            if Some(e.id.as_str()) != key.mailbox.as_deref() && entry_emails(e).contains(&email) {
                key.dependents.push(e.id.clone());
                if let Some(kind) = importance(e) {
                    *key.important.entry(kind).or_default() += 1;
                }
            }
        }
        match mailbox {
            None => {
                key.problems.push(PROBLEM_NO_ENTRY);
                key.risk = 1;
            }
            Some(b) => {
                if breached_ids.contains(&b.id) {
                    key.problems.push(PROBLEM_BREACHED);
                }
                if b.totp_secret.is_empty() {
                    key.problems.push(PROBLEM_NO_2FA);
                }
                if !b.password.is_empty() && password_count.get(b.password.as_str()).copied().unwrap_or(0) > 1 {
                    key.problems.push(PROBLEM_REUSED);
                }
                if !b.password.is_empty() && evaluate_password_strength(&b.password).score < 3 {
                    key.problems.push(PROBLEM_WEAK);
                }
                let extra = usize::from(key.problems.contains(&PROBLEM_BREACHED));
                key.risk = (key.problems.len() + extra).min(3) as u8;
            }
        }
        if key.dependents.is_empty() {
            key.risk = key.risk.min(1);
        }
        key.provider_host = match mailbox.map(|b| host(&b.url)).filter(|h| !h.is_empty()) {
            Some(h) => h,
            None => provider_sites(email.split_once('@').map(|(_, d)| d).unwrap_or(""))[0].to_string(),
        };
        keys.push(key);
    }
    keys.retain(|k| !k.dependents.is_empty() || k.mailbox.is_some());
    keys.sort_by(|a, b| {
        (b.risk, b.important.values().sum::<usize>(), b.dependents.len(), &a.email)
            .cmp(&(a.risk, a.important.values().sum::<usize>(), a.dependents.len(), &b.email))
    });
    keys
}

/// Skrzynki, przez które da się przejąć ten wpis (dla kreatora „Ktoś przejął moje konto”).
pub fn keys_for_entry<'k>(e: &VaultEntry, keys: &'k [Key]) -> Vec<&'k Key> {
    let emails = entry_emails(e);
    keys.iter().filter(|k| emails.contains(&k.email) && k.mailbox.as_deref() != Some(e.id.as_str())).collect()
}

/// Jeśli wpis to skrzynka e-mail – jej „domino” (konta, które od niej zależą).
pub fn mailbox_key<'k>(e: &VaultEntry, keys: &'k [Key]) -> Option<&'k Key> {
    keys.iter().find(|k| k.mailbox.as_deref() == Some(e.id.as_str()))
}

/// Standardowy adres zmiany hasła (/.well-known/change-password – obsługuje go większość dużych serwisów).
pub fn change_password_url(e: &VaultEntry) -> String {
    let h = host(&e.url);
    if h.is_empty() { String::new() } else { format!("https://{h}/.well-known/change-password") }
}

/// (urządzenia i sesje, ustawienia 2FA) dla hosta – puste, gdy nie znamy strony.
pub fn security_pages(h: &str) -> (&'static str, &'static str) {
    SECURITY_PAGES.iter().find(|(d, _, _)| matches_domain(h, d)).map(|(_, s, t)| (*s, *t)).unwrap_or(("", ""))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn e(title: &str, username: &str, password: &str, url: &str) -> VaultEntry {
        let mut x = VaultEntry::new(title);
        x.username = username.into();
        x.password = password.into();
        x.url = url.into();
        x
    }

    pub fn home_vault() -> Vec<VaultEntry> {
        let mut wp = e("Poczta WP", "jan.k@wp.pl", "Bardzo-Dlugie-Haslo-2026!", "https://poczta.wp.pl");
        wp.totp_secret = "JBSWY3DPEHPK3PXP".into();
        let mut sklep = e("Sklep", "sklepowy-login", "s", "sklep.pl");
        sklep.custom_fields.insert("E-mail".into(), "jan.k@wp.pl".into());
        vec![
            e("Gmail", "jan@gmail.com", "Kot123", "https://accounts.google.com"),
            e("mBank", "jan@gmail.com", "x9!Lkq2#pP0zA", "https://online.mbank.pl"),
            e("Allegro", "jan@gmail.com", "Kot123", "https://allegro.pl"),
            e("Netflix", "jan@gmail.com", "Nf-2026!xyz", "netflix.com"),
            e("ePUAP", "Jan@Gmail.com", "g0v!Haslo#1", "https://epuap.gov.pl"),
            wp,
            e("Instagram", "jan.k@wp.pl", "Ig-Haslo-2026!", "instagram.com"),
            e("Forum", "janek", "q", ""),
            sklep,
        ]
    }

    pub fn titles(entries: &[VaultEntry], ids: &[String]) -> Vec<String> {
        ids.iter().map(|id| entries.iter().find(|e| &e.id == id).unwrap().title.clone()).collect()
    }

    #[test]
    fn mailboxes_and_dependents() {
        let v = home_vault();
        let keys = analyze(&v, &HashSet::new());
        let gmail = keys.iter().find(|k| k.email == "jan@gmail.com").unwrap();
        assert_eq!(titles(&v, &[gmail.mailbox.clone().unwrap()]), ["Gmail"]);
        let mut deps = titles(&v, &gmail.dependents);
        deps.sort();
        assert_eq!(deps, ["Allegro", "Netflix", "ePUAP", "mBank"]);
        let imp: HashMap<_, _> = gmail.important.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(imp, HashMap::from([("bank", 1), ("shop", 1), ("gov", 1)]));
        let wp = keys.iter().find(|k| k.email == "jan.k@wp.pl").unwrap();
        assert_eq!(titles(&v, &[wp.mailbox.clone().unwrap()]), ["Poczta WP"]);
        let mut deps = titles(&v, &wp.dependents);
        deps.sort();
        assert_eq!(deps, ["Instagram", "Sklep"]); // także pole „E-mail”
    }

    #[test]
    fn risk_order_and_problems() {
        let v = home_vault();
        let keys = analyze(&v, &HashSet::new());
        assert_eq!(keys[0].email, "jan@gmail.com");
        let gmail = &keys[0];
        for p in [PROBLEM_NO_2FA, PROBLEM_REUSED, PROBLEM_WEAK] {
            assert!(gmail.problems.contains(&p), "{p}");
        }
        assert_eq!(gmail.risk, 3);
        assert!(keys.iter().find(|k| k.email == "jan.k@wp.pl").unwrap().problems.is_empty());
        let wp_id = v.iter().find(|e| e.title == "Poczta WP").unwrap().id.clone();
        let breached = analyze(&v, &HashSet::from([wp_id]));
        assert!(breached.iter().find(|k| k.email == "jan.k@wp.pl").unwrap().problems.contains(&PROBLEM_BREACHED));
    }

    #[test]
    fn missing_mailbox_entry() {
        let v = vec![e("Sklep", "a@outlook.com", "x", "sklep.pl")];
        let keys = analyze(&v, &HashSet::new());
        assert!(keys[0].mailbox.is_none());
        assert_eq!(keys[0].problems, [PROBLEM_NO_ENTRY]);
        assert_eq!(keys[0].provider_host(), "live.com");
    }

    #[test]
    fn importance_matches_domains_not_fragments() {
        assert_eq!(importance(&e("Netflix", "", "", "netflix.com")), None); // „x.com” w „netflix.com”
        assert_eq!(importance(&e("X", "", "", "https://x.com")), Some("social"));
        assert_eq!(importance(&e("Mój bank", "", "", "")), Some("bank"));
        assert_eq!(importance(&e("Profil", "", "", "https://pz.gov.pl")), Some("gov"));
    }

    #[test]
    fn urls() {
        assert_eq!(change_password_url(&e("A", "", "", "allegro.pl/login")), "https://allegro.pl/.well-known/change-password");
        assert_eq!(change_password_url(&e("A", "", "", "")), "");
        assert!(security_pages(&host("https://accounts.google.com")).0.starts_with("https://myaccount"));
        assert_eq!(host("https://Jan:pw@Poczta.WP.pl:8443/x?y#z"), "poczta.wp.pl");
        assert_eq!(host("http://[::1]:80/"), "::1");
    }
}
