//! Kreator „Ktoś przejął moje konto!” (Centrum ratunkowe) – port `core/rescue.py`: kroki dopasowane do wpisu.
//!
//! Kolejność jak w zaleceniach CERT Polska: najpierw odzyskaj kontrolę (hasło, sesje, 2FA, dane odzyskiwania),
//! potem odetnij skutki (konta zależne od skrzynki, to samo hasło gdzie indziej, bank), na końcu zgłoś incydent.
//! Stan odhaczonych kroków jest w ustawieniach sejfu (`settings["rescue"]`, zaszyfrowany razem z nim).

use serde_json::{json, Map, Value};

use crate::domino::{self, Key};
use crate::vault::VaultEntry;

pub const SETTINGS_KEY: &str = "rescue";
pub const CERT_URL: &str = "https://incydent.cert.pl/";
/// Zastrzeganie kart (system Zastrzegam.pl, czynny całą dobę).
pub const CARD_BLOCK_PHONE: &str = "828 828 828";
pub const PESEL_URL: &str = "https://www.gov.pl/web/gov/zastrzez-swoj-numer-pesel";

#[derive(Debug, Clone)]
pub struct Step {
    pub id: String,
    pub title: String,
    pub text: String,
    /// (podpis, adres)
    pub links: Vec<(String, String)>,
    /// check | password | entries
    pub kind: &'static str,
    /// identyfikatory wpisów dla `kind == "entries"`
    pub entries: Vec<String>,
}

impl Step {
    fn new(id: &str, title: impl Into<String>, text: impl Into<String>) -> Self {
        Step { id: id.into(), title: title.into(), text: text.into(), links: vec![], kind: "check", entries: vec![] }
    }
    fn link(mut self, label: &str, url: &str) -> Self {
        if !url.is_empty() {
            self.links.push((label.into(), url.into()));
        }
        self
    }
}

/// Polska forma liczebnika: „1 konto”, „2 konta”, „5 kont”.
pub fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let form = if n == 1 {
        one
    } else if (2..=4).contains(&(n % 10)) && !(12..=14).contains(&(n % 100)) {
        few
    } else {
        many
    };
    format!("{n} {form}")
}

pub fn accounts(n: usize) -> String {
    plural(n, "konto", "konta", "kont")
}

pub fn build_steps(entry: &VaultEntry, all: &[&VaultEntry], keys: &[Key]) -> Vec<Step> {
    let by_id = |id: &str| all.iter().find(|e| e.id == id).copied();
    let mut steps = Vec::new();
    let change_url = domino::change_password_url(entry);
    let (sessions_url, twofa_url) = domino::security_pages(&domino::host(&entry.url));
    let box_key = domino::mailbox_key(entry, keys);
    let kind = domino::importance(entry);

    let mut password = Step::new("password", "Zmień hasło",
        "Wygeneruj nowe, silne hasło, ustaw je na stronie i zapisz w KeyStead. Jeśli nie możesz się zalogować, użyj na \
         stronie „Nie pamiętam hasła” albo formularza odzyskiwania konta.")
        .link("Strona zmiany hasła", &change_url);
    password.kind = "password";
    steps.push(password);
    steps.push(Step::new("sessions", "Wyloguj wszystkie inne urządzenia",
        "W ustawieniach bezpieczeństwa konta wybierz „Wyloguj ze wszystkich urządzeń” – napastnik może być nadal \
         zalogowany mimo zmiany hasła.")
        .link("Urządzenia i sesje", sessions_url));
    steps.push(if entry.totp_secret.is_empty() {
        Step::new("2fa", "Włącz weryfikację dwuetapową (2FA)",
            "Kod z telefonu przy logowaniu zatrzyma napastnika, nawet jeśli pozna nowe hasło. Klucz 2FA możesz zapisać \
             w tym wpisie KeyStead.")
    } else {
        Step::new("2fa", "Sprawdź weryfikację dwuetapową",
            "Masz 2FA w tym wpisie. Upewnij się w ustawieniach konta, że napastnik nie dodał własnego telefonu ani \
             aplikacji do kodów.")
    }
    .link("Ustawienia 2FA", twofa_url));
    steps.push(Step::new("recovery", "Sprawdź dane odzyskiwania",
        "Napastnicy podmieniają e-mail i numer telefonu do odzyskiwania konta. Sprawdź je w ustawieniach i usuń nieznane."));
    if let Some(k) = box_key {
        steps.push(Step::new("mail_rules", "Sprawdź przekierowania i filtry poczty",
            "W ustawieniach skrzynki usuń nieznane przekierowania, filtry i aplikacje z dostępem – przez nie napastnik \
             może dalej czytać Twoją pocztę."));
        if !k.dependents.is_empty() {
            let mut deps: Vec<&VaultEntry> = k.dependents.iter().filter_map(|id| by_id(id)).collect();
            deps.sort_by_key(|e| (domino::importance(e).is_none(), e.title.to_lowercase()));
            let mut s = Step::new("dependents", format!("Zmień hasła w kontach zależnych od tej skrzynki ({})", deps.len()),
                "Przez tę skrzynkę da się zresetować hasła poniższych kont – zacznij od banków i zakupów.");
            s.kind = "entries";
            s.entries = deps.iter().map(|e| e.id.clone()).collect();
            steps.push(s);
        }
    } else {
        for k in domino::keys_for_entry(entry, keys) {
            steps.push(Step::new(&format!("mailbox:{}", k.email), format!("Sprawdź skrzynkę {}", k.email),
                "Reset hasła tego konta idzie na ten adres. Jeśli ktoś mógł mieć dostęp do skrzynki, zabezpiecz ją \
                 najpierw (Centrum ratunkowe → wybierz wpis skrzynki)."));
        }
    }
    let same: Vec<String> = all.iter().filter(|e| e.id != entry.id && !e.password.is_empty() && e.password == entry.password)
        .map(|e| e.id.clone()).collect();
    if !same.is_empty() {
        let mut s = Step::new("reused", format!("Zmień to samo hasło w innych kontach ({})", same.len()),
            "To hasło było użyte także tutaj – napastnik spróbuje go w innych serwisach.");
        s.kind = "entries";
        s.entries = same;
        steps.push(s);
    }
    if kind == Some("bank") {
        steps.push(Step::new("bank", "Zadzwoń do banku",
            format!("Poproś o zablokowanie dostępu i sprawdzenie przelewów. Kartę zastrzeżesz całodobowo pod numerem {CARD_BLOCK_PHONE}.")));
    }
    if matches!(kind, Some("bank") | Some("gov")) {
        steps.push(Step::new("pesel", "Zastrzeż numer PESEL",
            "Utrudnia wzięcie kredytu na Twoje dane. Zrobisz to w aplikacji mObywatel lub na gov.pl.")
            .link("Zastrzeżenie PESEL", PESEL_URL));
    }
    steps.push(Step::new("report", "Zgłoś incydent",
        "Zgłoś przejęcie konta do CERT Polska. Jeśli straciłeś pieniądze – także na policję.")
        .link("Zgłoś do CERT Polska", CERT_URL));
    steps
}

// --------------------------------------------------------------------- postęp (w ustawieniach sejfu)
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Progress {
    pub done: Vec<String>,
    pub entries_done: Vec<String>,
    pub started: Option<Value>,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}

pub fn progress(settings: &Map<String, Value>, entry_id: &str) -> Progress {
    match settings.get(SETTINGS_KEY).and_then(Value::as_object).and_then(|d| d.get(entry_id)).and_then(Value::as_object) {
        Some(raw) => Progress { done: strings(raw.get("done")), entries_done: strings(raw.get("entries_done")),
                                started: raw.get("started").cloned().filter(|v| !v.is_null()) },
        None => Progress::default(),
    }
}

/// Odhacza krok (`sub` = "done") albo wpis z listy (`sub` = "entries_done").
pub fn set_done(settings: &mut Map<String, Value>, entry_id: &str, item: &str, done: bool, sub: &str) {
    let mut state = progress(settings, entry_id);
    let started = state.started.take().unwrap_or_else(|| json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)));
    let list = if sub == "entries_done" { &mut state.entries_done } else { &mut state.done };
    list.retain(|x| x != item);
    if done {
        list.push(item.to_string());
    }
    list.sort();
    let mut data = settings.get(SETTINGS_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    data.insert(entry_id.into(), json!({"done": state.done, "entries_done": state.entries_done, "started": started}));
    settings.insert(SETTINGS_KEY.into(), Value::Object(data));
}

pub fn clear(settings: &mut Map<String, Value>, entry_id: &str) {
    if let Some(Value::Object(d)) = settings.get_mut(SETTINGS_KEY) {
        d.remove(entry_id);
    }
}

pub fn open_cases(settings: &Map<String, Value>) -> Vec<String> {
    settings.get(SETTINGS_KEY).and_then(Value::as_object).map(|d| d.keys().cloned().collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domino::tests::{home_vault, titles};
    use std::collections::HashSet;

    fn steps(v: &[VaultEntry], title: &str) -> Vec<Step> {
        let all: Vec<&VaultEntry> = v.iter().collect();
        let keys = domino::analyze(v, &HashSet::new());
        build_steps(v.iter().find(|e| e.title == title).unwrap(), &all, &keys)
    }

    #[test]
    fn mailbox_takeover() {
        let v = home_vault();
        let s = steps(&v, "Gmail");
        let ids: Vec<&str> = s.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(&ids[..4], ["password", "sessions", "2fa", "recovery"]);
        assert!(ids.contains(&"mail_rules"));
        let deps = titles(&v, &s.iter().find(|x| x.id == "dependents").unwrap().entries);
        assert!(["mBank", "Allegro", "ePUAP"].contains(&deps[0].as_str())); // ważne konta najpierw
        assert_eq!(deps.last().unwrap(), "Netflix");
        assert_eq!(titles(&v, &s.iter().find(|x| x.id == "reused").unwrap().entries), ["Allegro"]);
        assert_eq!(*ids.last().unwrap(), "report");
    }

    #[test]
    fn bank_account() {
        let v = home_vault();
        let s = steps(&v, "mBank");
        let ids: Vec<&str> = s.iter().map(|x| x.id.as_str()).collect();
        for id in ["mailbox:jan@gmail.com", "bank", "pesel"] {
            assert!(ids.contains(&id), "{id}");
        }
        assert!(s.iter().find(|x| x.id == "bank").unwrap().text.contains(CARD_BLOCK_PHONE));
    }

    #[test]
    fn existing_2fa_changes_wording() {
        let v = home_vault();
        assert!(steps(&v, "Poczta WP").iter().find(|x| x.id == "2fa").unwrap().title.contains("Sprawdź"));
    }

    #[test]
    fn progress_persists_and_reads_python_layout() {
        let mut settings = Map::new();
        set_done(&mut settings, "g", "password", true, "done");
        set_done(&mut settings, "g", "m1", true, "entries_done");
        set_done(&mut settings, "g", "sessions", true, "done");
        set_done(&mut settings, "g", "sessions", false, "done");
        let again: Map<String, Value> = serde_json::from_str(&serde_json::to_string(&settings).unwrap()).unwrap();
        let p = progress(&again, "g");
        assert_eq!(p.done, ["password"]);
        assert_eq!(p.entries_done, ["m1"]);
        assert!(p.started.is_some());
        assert_eq!(open_cases(&again), ["g"]);
        let mut again = again;
        clear(&mut again, "g");
        assert!(open_cases(&again).is_empty());
        let broken: Map<String, Value> = serde_json::from_value(json!({"rescue": "zepsute"})).unwrap();
        assert!(progress(&broken, "x").done.is_empty());
        // zapis z Pythona (isoformat z +00:00)
        let py: Map<String, Value> = serde_json::from_value(json!({"rescue": {"a": {"done": ["2fa", 7], "entries_done": [],
            "started": "2026-12-31T10:00:00+00:00"}}})).unwrap();
        assert_eq!(progress(&py, "a").done, ["2fa"]);
    }

    #[test]
    fn polish_plurals() {
        assert_eq!(accounts(1), "1 konto");
        assert_eq!(accounts(3), "3 konta");
        assert_eq!(accounts(5), "5 kont");
        assert_eq!(accounts(12), "12 kont");
        assert_eq!(accounts(22), "22 konta");
    }
}
