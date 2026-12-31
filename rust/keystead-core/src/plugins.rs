//! Wbudowane wtyczki – dodatkowe funkcje włączane w Ustawienia → Wtyczki (port core/plugins.py).
//!
//! Obcego kodu nie ładujemy (wtyczka widziałaby otwarty sejf): każda „wtyczka” to funkcja aplikacji, domyślnie
//! wyłączona. Wybór jest w (zaszyfrowanych) ustawieniach sejfu, więc działa na każdym jego urządzeniu. Firma może
//! zablokować wtyczki polityką z serwera (`blocked_plugins`).

use serde_json::{json, Map, Value};

pub const SETTINGS_KEY: &str = "plugins";
pub const OPTIONS_KEY: &str = "plugin_options";
pub const POLICY_KEY: &str = "blocked_plugins";

pub struct Plugin {
    pub id: &'static str,
    pub icon: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// false = w przygotowaniu (widoczna na liście, nie da się włączyć)
    pub ready: bool,
}

pub const PLUGINS: &[Plugin] = &[
    Plugin { id: "connect", icon: "🖥️", name: "Przycisk „Połącz”", ready: true,
        description: "Przy wpisach z adresem rdp://, ssh://, winbox://, anydesk:// lub teamviewer:// pojawia się przycisk „Połącz”. Jedno kliknięcie otwiera Pulpit zdalny, SSH, WinBox, AnyDesk lub TeamViewer i od razu loguje." },
    Plugin { id: "expiry", icon: "⏰", name: "Data ważności hasła", ready: true,
        description: "Wpis może mieć datę „Hasło ważne do”. Program przypomina o hasłach, które wkrótce wygasną lub już wygasły, i oznacza je na liście." },
    Plugin { id: "qr_import", icon: "📷", name: "Kod QR 2FA z obrazka", ready: true,
        description: "Przy dodawaniu kodu 2FA zamiast przepisywać klucz wklejasz zrzut ekranu z kodem QR (Win+Shift+S) albo wybierasz plik z obrazkiem." },
    Plugin { id: "qr_show", icon: "🔳", name: "Hasło jako kod QR", ready: true,
        description: "Pokazuje hasło jako kod QR, żeby szybko przenieść je na telefon. Dla sieci Wi-Fi telefon połączy się od razu po zeskanowaniu. Okno zamyka się samo po minucie." },
    Plugin { id: "templates", icon: "🧩", name: "Szablony wpisów", ready: true,
        description: "Gotowe rodzaje wpisów z polami do uzupełnienia: serwer, router, Wi-Fi, licencja, poczta, baza danych, VPN. Możesz też zapisać własny szablon." },
    Plugin { id: "colored_password", icon: "🎨", name: "Kolorowe hasło", ready: true,
        description: "Odkryte hasło pokazuje cyfry i znaki specjalne w innych kolorach, żeby nie pomylić np. O z 0 albo l z 1 przy przepisywaniu." },
    Plugin { id: "floating_panel", icon: "📌", name: "Pływający panel", ready: true,
        description: "Małe okno zawsze na wierzchu z ulubionymi wpisami i wyszukiwarką – kopiujesz login, hasło lub kod 2FA bez przełączania się do KeyStead." },
    Plugin { id: "pick_chars", icon: "🔢", name: "Wybrane znaki hasła", ready: true,
        description: "Gdy strona prosi np. o 3., 5. i 8. znak hasła (jak w bankach), wybierasz numery, a program pokazuje i kopiuje tylko te znaki." },
    Plugin { id: "ssh_agent", icon: "🗝️", name: "Klucze SSH w sejfie", ready: true,
        description: "KeyStead działa jak Pageant i ssh-agent: PuTTY, WinSCP, ssh, scp i git biorą klucz SSH z otwartego sejfu. Klucz dodajesz przy wpisie (plik OpenSSH, PEM lub PuTTY .ppk albo nowy klucz). Po zablokowaniu sejfu klucze przestają działać." },
    Plugin { id: "secure_send", icon: "✉️", name: "Bezpieczny link do hasła", ready: true,
        description: "Przycisk „Link” przy haśle tworzy jednorazowy link dla kogoś spoza KeyStead. Treść jest szyfrowana w aplikacji – serwer firmy jej nie zna – i znika po pierwszym otwarciu. Wymaga sejfu na serwerze KeyStead (w sejfie lokalnym przycisk wyjaśni, dlaczego link nie działa)." },
    Plugin { id: "family_share", icon: "👪", name: "Udostępnianie domownikom", ready: true,
        description: "Wysyłasz wpis (np. hasło do Netflixa albo Wi-Fi) żonie, mężowi czy dzieciom – bez serwera i bez chmury. Każdy daje Ci raz swoją wizytówkę, a paczkę z hasłem otworzy tylko KeyStead tej osoby. Ponowne wysłanie aktualizuje hasło u odbiorcy." },
    Plugin { id: "phone_handoff", icon: "📱", name: "Hasło na telefon", ready: true,
        description: "Przycisk „📱 Telefon” przy haśle pokazuje kod QR. Skanujesz go telefonem i hasło na chwilę pojawia się w przeglądarce telefonu – przez domowe Wi-Fi, zaszyfrowane, bez instalowania aplikacji i bez chmury." },
    Plugin { id: "yubikey", icon: "🔑", name: "Klucz YubiKey", ready: true,
        description: "Sejf otwiera się dopiero po podaniu hasła głównego i dotknięciu Twojego YubiKey (tryb challenge-response). Samo hasło – nawet wykradzione – nie wystarczy. Gdy zgubisz klucz, sejf otworzysz kodem odzyskiwania." },
    Plugin { id: "passkeys", icon: "👆", name: "Passkeys", ready: false,
        description: "Logowanie na strony bez hasła (passkeys). Wymaga Windows 11." },
];

pub fn by_id(id: &str) -> Option<&'static Plugin> {
    PLUGINS.iter().find(|p| p.id == id)
}

pub fn blocked_by_policy(policy: &Map<String, Value>, id: &str) -> bool {
    policy.get(POLICY_KEY).and_then(Value::as_array).is_some_and(|a| a.iter().any(|v| v.as_str() == Some(id)))
}

/// Wybór użytkownika (tylko znane wtyczki; włączona = dokładnie `true`).
pub fn user_choices(settings: &Map<String, Value>) -> Map<String, Value> {
    let Some(Value::Object(raw)) = settings.get(SETTINGS_KEY) else { return Map::new() };
    raw.iter().filter(|(k, _)| by_id(k).is_some()).map(|(k, v)| (k.clone(), Value::Bool(v == &Value::Bool(true)))).collect()
}

/// Wtyczka działa, gdy jest gotowa, użytkownik ją włączył i firma jej nie zablokowała.
pub fn is_enabled(settings: &Map<String, Value>, policy: &Map<String, Value>, id: &str) -> bool {
    match by_id(id) {
        Some(p) if p.ready && !blocked_by_policy(policy, id) => user_choices(settings).get(id) == Some(&Value::Bool(true)),
        _ => false,
    }
}

pub fn enabled_set(settings: &Map<String, Value>, policy: &Map<String, Value>) -> Vec<&'static str> {
    PLUGINS.iter().filter(|p| is_enabled(settings, policy, p.id)).map(|p| p.id).collect()
}

pub fn options(settings: &Map<String, Value>, id: &str) -> Map<String, Value> {
    settings.get(OPTIONS_KEY).and_then(|o| o.get(id)).and_then(Value::as_object).cloned().unwrap_or_default()
}

pub fn set_options(settings: &mut Map<String, Value>, id: &str, values: &Map<String, Value>) {
    let mut merged = options(settings, id);
    merged.extend(values.clone());
    let mut raw = settings.get(OPTIONS_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    raw.insert(id.into(), Value::Object(merged));
    settings.insert(OPTIONS_KEY.into(), Value::Object(raw));
}

/// Zapisuje wybór (tylko znane, gotowe wtyczki; zablokowane przez firmę zachowują poprzedni wybór w sejfie).
pub fn set_choices(settings: &mut Map<String, Value>, choices: &Map<String, Value>) {
    let mut current = user_choices(settings);
    for (k, v) in choices {
        if by_id(k).is_some_and(|p| p.ready) {
            current.insert(k.clone(), Value::Bool(v.as_bool().unwrap_or(false)));
        }
    }
    settings.insert(SETTINGS_KEY.into(), Value::Object(current));
}

/// Lista do ustawień: opis, stan i ewentualna blokada przez firmę.
pub fn catalog(settings: &Map<String, Value>, policy: &Map<String, Value>) -> Vec<Value> {
    let choices = user_choices(settings);
    PLUGINS
        .iter()
        .map(|p| json!({
            "id": p.id, "icon": p.icon, "name": p.name, "description": p.description, "ready": p.ready,
            "chosen": choices.get(p.id) == Some(&Value::Bool(true)), "blocked": blocked_by_policy(policy, p.id),
            "enabled": is_enabled(settings, policy, p.id),
        }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn enabled_needs_choice_ready_and_no_block() {
        let s = m(json!({"plugins": {"connect": true, "expiry": 1, "passkeys": true, "nieznana": true}}));
        let policy = m(json!({"blocked_plugins": ["templates"]}));
        assert!(is_enabled(&s, &Map::new(), "connect"));
        assert!(!is_enabled(&s, &Map::new(), "expiry"), "tylko dokładnie true");
        assert!(!is_enabled(&s, &Map::new(), "passkeys"), "w przygotowaniu");
        assert!(!user_choices(&s).contains_key("nieznana"));
        let mut s2 = s.clone();
        set_choices(&mut s2, &m(json!({"templates": true, "passkeys": true})));
        assert!(!is_enabled(&s2, &policy, "templates"), "zablokowana przez firmę");
        assert!(is_enabled(&s2, &Map::new(), "templates"));
        assert_eq!(user_choices(&s2).get("passkeys"), Some(&Value::Bool(true)), "wybór niegotowej zostaje bez zmian");
    }

    #[test]
    fn options_merge() {
        let mut s = Map::new();
        set_options(&mut s, "ssh_agent", &m(json!({"confirm": true})));
        set_options(&mut s, "ssh_agent", &m(json!({"x": 1})));
        assert_eq!(Value::Object(options(&s, "ssh_agent")), json!({"confirm": true, "x": 1}));
    }
}
