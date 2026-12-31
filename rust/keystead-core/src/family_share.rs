//! Udostępnianie domownikom bez serwera (wtyczka „Udostępnianie domownikom”) – port `core/family_share.py`.
//!
//! Każdy sejf ma parę kluczy X25519 („tożsamość”, w zaszyfrowanych ustawieniach sejfu). Klucz publiczny to
//! „wizytówka” (tekst `ksfam1:…`), którą domownicy wymieniają się raz. Wpis wysyłany jest jako paczka
//! (`ksshare1:…`), którą otworzy tylko sejf adresata:
//!
//! ```text
//! klucz = HKDF-SHA256(X25519(efemeryczny, adresat) || X25519(nadawca, adresat),
//!                     sól = pub_efemeryczny || pub_nadawcy || pub_adresata, info = "keystead-family-share-v1")
//! treść = AES-256-GCM(klucz, JSON wpisu), AAD = nagłówek paczki
//! ```
//!
//! Drugi składnik (statyczny klucz nadawcy) uwierzytelnia nadawcę. Ponowne wysłanie tego samego wpisu
//! (to samo share_id) aktualizuje wpis u odbiorcy.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::vault::{as_fields, as_tags, as_text, EntryUpdate, Vault, VaultEntry, MAX_FIELD_CHARS};

pub const CONTACT_PREFIX: &str = "ksfam1:";
pub const PACKAGE_PREFIX: &str = "ksshare1:";
pub const IDENTITY_KEY: &str = "family_identity";
pub const CONTACTS_KEY: &str = "family_contacts";
pub const RECEIVED_KEY: &str = "family_received";
pub const SENT_KEY: &str = "family_sent";
pub const MAX_PACKAGE_CHARS: usize = 200_000;
const INFO: &[u8] = b"keystead-family-share-v1";

fn b64(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

fn unb64(text: &str) -> Option<Vec<u8>> {
    let t: String = text.split_whitespace().collect();
    URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')).ok()
}

fn key32(text: &str) -> Option<[u8; 32]> {
    unb64(text)?.try_into().ok()
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
}

/// Odcisk do porównania na głos lub przez telefon (np. „7F3A-91C2-0B4D”).
pub fn fingerprint(public_raw: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"keystead-family-key");
    h.update(public_raw);
    let hex: String = h.finalize().iter().take(6).map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

// ------------------------------------------------------------------ tożsamość i wizytówki
/// Para kluczy tego sejfu – tworzona przy pierwszym użyciu. Zwraca (klucz publiczny, imię).
pub fn identity(settings: &mut Map<String, Value>, default_name: &str) -> (String, String) {
    let ok = settings.get(IDENTITY_KEY).and_then(|i| i.get("private")).and_then(Value::as_str).and_then(key32).is_some();
    if !ok {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *raw);
        let secret = StaticSecret::from(*raw);
        let name: String = default_name.chars().take(80).collect();
        settings.insert(
            IDENTITY_KEY.into(),
            json!({"private": b64(&*raw), "public": b64(PublicKey::from(&secret).as_bytes()), "name": name}),
        );
    }
    let i = &settings[IDENTITY_KEY];
    (as_text(i.get("public"), 100), as_text(i.get("name"), 80))
}

fn private(settings: &mut Map<String, Value>) -> StaticSecret {
    identity(settings, "");
    let raw = Zeroizing::new(key32(settings[IDENTITY_KEY]["private"].as_str().unwrap_or("")).unwrap_or([0; 32]));
    StaticSecret::from(*raw)
}

pub fn set_name(settings: &mut Map<String, Value>, name: &str) {
    identity(settings, name);
    if let Some(Value::Object(i)) = settings.get_mut(IDENTITY_KEY) {
        i.insert("name".into(), json!(name.trim().chars().take(80).collect::<String>()));
    }
}

pub fn my_card(settings: &mut Map<String, Value>, default_name: &str) -> String {
    let (public, name) = identity(settings, default_name);
    let name = if name.is_empty() { default_name.chars().take(80).collect() } else { name };
    format!("{CONTACT_PREFIX}{}", b64(json!({"n": name, "k": public}).to_string().as_bytes()))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Contact {
    pub name: String,
    /// base64url klucza X25519.
    pub public: String,
}

impl Contact {
    pub fn fingerprint(&self) -> String {
        fingerprint(&unb64(&self.public).unwrap_or_default())
    }

    pub fn to_value(&self) -> Value {
        json!({"name": self.name, "public": self.public, "fingerprint": self.fingerprint()})
    }
}

pub fn parse_card(text: &str) -> Result<Contact, String> {
    let t = text.trim();
    let rest = t
        .strip_prefix(CONTACT_PREFIX)
        .ok_or_else(|| format!("To nie jest wizytówka KeyStead (powinna zaczynać się od „{CONTACT_PREFIX}”)."))?;
    let bad = || "Uszkodzona wizytówka KeyStead.".to_string();
    let data: Value = serde_json::from_slice(&unb64(rest).ok_or_else(bad)?).map_err(|_| bad())?;
    let public = data.get("k").and_then(Value::as_str).ok_or_else(bad)?;
    key32(public).ok_or_else(bad)?;
    let name = as_text(data.get("n"), 80).trim().to_string();
    Ok(Contact { name: if name.is_empty() { "Bez nazwy".into() } else { name }, public: public.to_string() })
}

pub fn contacts(settings: &Map<String, Value>) -> Vec<Contact> {
    settings
        .get(CONTACTS_KEY)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|c| {
                    let public = c.get("public")?.as_str().filter(|s| !s.is_empty())?;
                    Some(Contact { name: as_text(c.get("name"), 80), public: public.to_string() })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Dodaje (albo zmienia nazwę). `false`, gdy to własna wizytówka.
pub fn add_contact(settings: &mut Map<String, Value>, contact: &Contact) -> bool {
    let (mine, _) = identity(settings, "");
    if contact.public == mine {
        return false;
    }
    let mut items: Vec<Value> = settings
        .get(CONTACTS_KEY)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|c| c.is_object() && c.get("public").and_then(Value::as_str) != Some(&contact.public)).cloned().collect())
        .unwrap_or_default();
    items.push(json!({"name": contact.name, "public": contact.public, "added": now()}));
    settings.insert(CONTACTS_KEY.into(), Value::Array(items));
    true
}

pub fn remove_contact(settings: &mut Map<String, Value>, public: &str) {
    let items: Vec<Value> = settings
        .get(CONTACTS_KEY)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|c| c.is_object() && c.get("public").and_then(Value::as_str) != Some(public)).cloned().collect())
        .unwrap_or_default();
    settings.insert(CONTACTS_KEY.into(), Value::Array(items));
}

// ------------------------------------------------------------------ paczki
fn derive_key(shared_eph: &[u8], shared_static: &[u8], eph: &[u8], sender: &[u8], recipient: &[u8]) -> Zeroizing<[u8; 32]> {
    let salt = [eph, sender, recipient].concat();
    let ikm = Zeroizing::new([shared_eph, shared_static].concat());
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(INFO, &mut *out).expect("32 B");
    out
}

pub fn entry_payload(e: &VaultEntry, include_notes: bool) -> Value {
    json!({"title": e.title, "category": e.category, "username": e.username, "password": e.password, "url": e.url,
           "totp_secret": e.totp_secret, "notes": if include_notes { e.notes.as_str() } else { "" }, "tags": e.tags,
           "custom_fields": e.custom_fields})
}

pub fn seal_package(settings: &mut Map<String, Value>, sender_name: &str, contact: &Contact, payload: &Value, share_id: &str) -> Result<String, String> {
    let sender = private(settings);
    let sender_pub = PublicKey::from(&sender);
    let recipient_raw = key32(&contact.public).ok_or("Uszkodzona wizytówka domownika.")?;
    let recipient = PublicKey::from(recipient_raw);
    let mut eph_raw = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *eph_raw);
    let eph = StaticSecret::from(*eph_raw);
    let eph_pub = PublicKey::from(&eph);
    let key = derive_key(
        eph.diffie_hellman(&recipient).as_bytes(),
        sender.diffie_hellman(&recipient).as_bytes(),
        eph_pub.as_bytes(),
        sender_pub.as_bytes(),
        &recipient_raw,
    );
    let header = json!({"v": 1, "e": b64(eph_pub.as_bytes()), "s": b64(sender_pub.as_bytes()), "r": b64(&recipient_raw),
                        "id": share_id, "from": sender_name.chars().take(80).collect::<String>(), "t": now()});
    let header_raw = header.to_string().into_bytes();
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let plain = Zeroizing::new(payload.to_string().into_bytes());
    let body = Aes256Gcm::new_from_slice(&*key)
        .expect("32 B")
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &header_raw })
        .map_err(|_| "Nie udało się zaszyfrować paczki.")?;
    Ok(format!("{PACKAGE_PREFIX}{}.{}", b64(&header_raw), b64(&[nonce.as_slice(), &body].concat())))
}

#[derive(Debug, Clone)]
pub struct Received {
    pub share_id: String,
    pub sender_name: String,
    pub sender_public: String,
    pub known_sender: Option<Contact>,
    pub payload: Map<String, Value>,
    pub sent_at: String,
}

pub fn open_package(settings: &mut Map<String, Value>, text: &str) -> Result<Received, String> {
    let t: String = text.split_whitespace().collect();
    let not_pkg = || format!("To nie jest paczka KeyStead (powinna zaczynać się od „{PACKAGE_PREFIX}”).");
    if !t.starts_with(PACKAGE_PREFIX) || t.len() > MAX_PACKAGE_CHARS || !t.contains('.') {
        return Err(not_pkg());
    }
    let (head, body) = t[PACKAGE_PREFIX.len()..].split_once('.').ok_or_else(not_pkg)?;
    let broken = || "Uszkodzona paczka KeyStead.".to_string();
    let header_raw = unb64(head).ok_or_else(broken)?;
    let header: Value = serde_json::from_slice(&header_raw).map_err(|_| broken())?;
    let field = |k: &str| header.get(k).and_then(Value::as_str).and_then(key32).ok_or_else(broken);
    let (eph, sender, recipient) = (field("e")?, field("s")?, field("r")?);
    let blob = unb64(body).ok_or_else(broken)?;
    if blob.len() < 12 + 16 {
        return Err(broken());
    }
    let me = private(settings);
    if PublicKey::from(&me).as_bytes() != &recipient {
        return Err("Ta paczka jest przeznaczona dla innej osoby (innego sejfu).".into());
    }
    let key = derive_key(
        me.diffie_hellman(&PublicKey::from(eph)).as_bytes(),
        me.diffie_hellman(&PublicKey::from(sender)).as_bytes(),
        &eph,
        &sender,
        &recipient,
    );
    let failed = || "Nie udało się otworzyć paczki – jest uszkodzona albo zmieniona.".to_string();
    let plain = Zeroizing::new(
        Aes256Gcm::new_from_slice(&*key)
            .expect("32 B")
            .decrypt(Nonce::from_slice(&blob[..12]), Payload { msg: &blob[12..], aad: &header_raw })
            .map_err(|_| failed())?,
    );
    let payload: Value = serde_json::from_slice(&plain).map_err(|_| failed())?;
    let sender_public = b64(&sender);
    let known_sender = contacts(settings).into_iter().find(|c| c.public == sender_public);
    Ok(Received {
        share_id: as_text(header.get("id"), 64),
        sender_name: as_text(header.get("from"), 80),
        sender_public,
        known_sender,
        payload: payload.as_object().cloned().unwrap_or_default(),
        sent_at: as_text(header.get("t"), 40),
    })
}

/// Id wpisu, który zaktualizuje ta paczka (gdy przyszła już wcześniej), albo `None` – nowy wpis.
pub fn existing_for(settings: &Map<String, Value>, vault: &Vault, r: &Received) -> Option<String> {
    if r.share_id.is_empty() {
        return None;
    }
    let id = settings.get(RECEIVED_KEY)?.get(&r.share_id)?.as_str()?;
    vault.entries.contains_key(id).then(|| id.to_string())
}

/// Nowy wpis albo aktualizacja wpisu z wcześniejszej paczki o tym samym share_id. Zwraca id wpisu.
pub fn apply_received(vault: &mut Vault, r: &Received) -> String {
    let p = &r.payload;
    let title = as_text(p.get("title"), 500);
    let title = if title.is_empty() { "Bez tytułu".to_string() } else { title };
    let category = as_text(p.get("category"), 200);
    let update = EntryUpdate {
        title: Some(title.clone()),
        category: Some(if category.is_empty() { "Loginy".into() } else { category.clone() }),
        username: Some(as_text(p.get("username"), 1000)),
        password: Some(as_text(p.get("password"), 10_000)),
        url: Some(as_text(p.get("url"), 4000)),
        totp_secret: Some(as_text(p.get("totp_secret"), 1000)),
        notes: Some(as_text(p.get("notes"), MAX_FIELD_CHARS)),
        tags: Some(as_tags(p.get("tags"))),
        custom_fields: Some(as_fields(p.get("custom_fields"))),
        favorite: None,
    };
    let id = match existing_for(&vault.settings, vault, r) {
        Some(id) => {
            if category.is_empty() {
                // jak w 2.x: pusta kategoria w paczce nie zmienia kategorii istniejącego wpisu
                let keep = vault.entries[&id].category.clone();
                vault.get_entry_mut(&id).unwrap().update(EntryUpdate { category: Some(keep), ..update });
            } else {
                vault.get_entry_mut(&id).unwrap().update(update);
            }
            id
        }
        None => {
            let mut e = VaultEntry::new(&title);
            e.update(update);
            let id = e.id.clone();
            vault.add_entry(e);
            id
        }
    };
    if !category.is_empty() {
        vault.add_category(&category);
    }
    let mut map = vault.settings.get(RECEIVED_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    map.insert(if r.share_id.is_empty() { id.clone() } else { r.share_id.clone() }, json!(id));
    vault.settings.insert(RECEIVED_KEY.into(), Value::Object(map));
    id
}

/// To samo share_id dla tego wpisu i tej osoby – kolejne wysłanie aktualizuje jej wpis.
pub fn share_id_for(settings: &Map<String, Value>, entry_id: &str, contact: &Contact) -> String {
    shared_with(settings, entry_id)
        .iter()
        .find(|i| i.get("public").and_then(Value::as_str) == Some(&contact.public))
        .and_then(|i| i.get("share_id").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string))
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string())
}

pub fn remember_sent(settings: &mut Map<String, Value>, entry_id: &str, contact: &Contact, share_id: &str) {
    let mut sent = settings.get(SENT_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    let mut items: Vec<Value> =
        shared_with(settings, entry_id).into_iter().filter(|i| i.get("public").and_then(Value::as_str) != Some(&contact.public)).collect();
    items.push(json!({"public": contact.public, "name": contact.name, "share_id": share_id, "sent": now()}));
    sent.insert(entry_id.into(), Value::Array(items));
    settings.insert(SENT_KEY.into(), Value::Object(sent));
}

pub fn shared_with(settings: &Map<String, Value>, entry_id: &str) -> Vec<Value> {
    settings
        .get(SENT_KEY)
        .and_then(|s| s.get(entry_id))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|i| i.is_object()).cloned().collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(seed: u8) -> Map<String, Value> {
        let secret = StaticSecret::from([seed; 32]);
        let mut m = Map::new();
        m.insert(IDENTITY_KEY.into(), json!({"private": b64(&[seed; 32]), "public": b64(PublicKey::from(&secret).as_bytes()), "name": ""}));
        m
    }

    const PY_PACKAGE: &str = "ksshare1:eyJ2IjoxLCJlIjoiakVVM2ZxZTBRX29CRXZsSFY3eGNaMEZsUjBQWV85QlBIT2RtalcybFp4cyIsInMiOiJwT0NTa3JaUnduaTVkeXhXbjEtcHV4UFpCclJxdG95ZC1kd3JSQW40b2drIiwiciI6InpvMDYwY3kyTS14N2NNRjRGS1hIYnMwQ2xvVUZEVFJIUmJvRmh3NVlmVmsiLCJpZCI6ImFiYzEyMyIsImZyb20iOiJBbm5hIiwidCI6IjIwMjYtMTItMzFUMDc6NDM6MTMuODk5NzcwKzAwOjAwIn0.W5T7GPF6zfr6SbvOBov3hm2LDBXVVt2qjGTnICjpNsk3ZQaycPLCXoY-BwBn6H-DJnOw4XSC6JToYnqM3mGA4wwIFPyPS5gHQKNVYoiO_GRrbkLHTATaVOmAmPOqp3UF7B8h-iu5xzhz6v5zUYa1fYSXkFlfdWCZfcy3w7g";

    #[test]
    fn keys_and_cards_match_python() {
        let mut anna = ident(1);
        assert_eq!(identity(&mut anna, "").0, "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk");
        assert_eq!(fingerprint(&unb64("pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk").unwrap()), "9EE1-0617-D7ED");
        let c = parse_card("ksfam1:eyJuIjogIkFubmEiLCAiayI6ICJwT0NTa3JaUnduaTVkeXhXbjEtcHV4UFpCclJxdG95ZC1kd3JSQW40b2drIn0").unwrap();
        assert_eq!((c.name.as_str(), c.public.as_str()), ("Anna", "pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk"));
        let mut jan = ident(2);
        assert!(!add_contact(&mut anna, &c), "własna wizytówka");
        assert!(parse_card(&my_card(&mut jan, "Jan")).is_ok());
        assert!(parse_card("ksfam1:xxx").is_err() && parse_card("cokolwiek").is_err());
    }

    #[test]
    fn opens_python_package_and_applies() {
        let mut jan = ident(2);
        let anna = parse_card("ksfam1:eyJuIjogIkFubmEiLCAiayI6ICJwT0NTa3JaUnduaTVkeXhXbjEtcHV4UFpCclJxdG95ZC1kd3JSQW40b2drIn0").unwrap();
        let r = open_package(&mut jan, PY_PACKAGE).unwrap();
        assert!(r.known_sender.is_none());
        assert_eq!((r.share_id.as_str(), r.sender_name.as_str()), ("abc123", "Anna"));
        assert_eq!(r.payload["password"], "zażółć");
        add_contact(&mut jan, &anna);
        let r = open_package(&mut jan, PY_PACKAGE).unwrap();
        assert_eq!(r.known_sender.as_ref().unwrap().name, "Anna");

        let mut v = Vault::new("t");
        v.settings = jan.clone();
        let id = apply_received(&mut v, &r);
        assert_eq!(v.entries[&id].custom_fields["PIN"], "1234");
        assert_eq!(v.entries[&id].category, "Loginy");
        assert_eq!(apply_received(&mut v, &r), id, "ta sama paczka aktualizuje wpis");
        assert_eq!(v.entries.len(), 1);

        // obca paczka i zmieniony nagłówek
        let mut other = ident(3);
        assert!(open_package(&mut other, PY_PACKAGE).unwrap_err().contains("innej osoby"));
        let tampered = PY_PACKAGE.replacen("eyJ2Ijox", "eyJ2Ijoy", 1);
        assert!(open_package(&mut jan, &tampered).is_err());
    }

    #[test]
    fn rust_roundtrip_with_stable_share_id() {
        let mut anna = ident(1);
        let mut jan = ident(2);
        let jan_card = parse_card(&my_card(&mut jan, "Jan")).unwrap();
        let mut e = VaultEntry::new("Wi-Fi");
        e.password = "p@ss".into();
        e.notes = "tajne".into();
        let sid = share_id_for(&anna, &e.id, &jan_card);
        let pkg = seal_package(&mut anna, "Anna", &jan_card, &entry_payload(&e, false), &sid).unwrap();
        let r = open_package(&mut jan, &pkg).unwrap();
        assert_eq!((r.payload["password"].as_str(), r.payload["notes"].as_str()), (Some("p@ss"), Some("")));
        remember_sent(&mut anna, &e.id, &jan_card, &sid);
        assert_eq!(share_id_for(&anna, &e.id, &jan_card), sid);
        assert_eq!(shared_with(&anna, &e.id).len(), 1);
    }
}
