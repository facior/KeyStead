//! Format v2: losowy klucz danych (DEK) zabezpieczony „kluczami dostępu” w nagłówku pliku.
//!
//! Układ: `SECVAULT` | wersja=2 | długość nagłówka (u32 BE) | nagłówek JSON `{"slots":[...]}` | nonce | szyfrogram.
//! AAD to wszystko przed szyfrogramem. Klucz dostępu: `{"type", "kdf"?, "nonce", "wrapped", ...}`, gdzie
//! `wrapped` = AES-GCM(KEK, DEK, AAD=`keystead-slot:<typ>`).

use crate::b64;
use crate::crypto::{self, KdfParams, Key, KEY_LEN, MAGIC, NONCE_LEN, SALT_LEN, TAG_LEN, VERSION_V2};
use crate::error::{self, Error, Result};
use crate::org::{self, OrgPrivateKey};
use crate::recovery;
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
const YUBIKEY_LABEL: &[u8] = b"\x00keystead-yubikey-v1\x00";

pub type Slot = Map<String, Value>;

/// Ustawienia YubiKey (challenge-response HMAC-SHA1) zapisane w kluczu dostępu „hasło”.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YubiKeyInfo {
    pub challenge: Vec<u8>,
    pub slot: u8,
}

/// Źródło odpowiedzi YubiKey. Aplikacja podłącza tu sprzętowy klucz (z pamięcią odpowiedzi na sesję).
pub trait YubiKey {
    fn respond(&mut self, challenge: &[u8], slot: u8) -> Result<Vec<u8>>;
    /// Odpowiedź otworzyła sejf – można ją zapamiętać do końca sesji.
    fn remember(&mut self, _challenge: &[u8], _slot: u8, _response: &[u8]) {}
}

/// Brak YubiKey: sejf, który go wymaga, zgłosi `Error::YubiKeyRequired`.
pub struct NoYubiKey;

impl YubiKey for NoYubiKey {
    fn respond(&mut self, _challenge: &[u8], _slot: u8) -> Result<Vec<u8>> {
        Err(Error::YubiKeyRequired("Ten sejf jest zabezpieczony YubiKey – podłącz klucz.".into()))
    }
}

// ------------------------------------------------------------------ klucze dostępu: KDF i opakowanie DEK
fn slot_aad(label: &str) -> Vec<u8> {
    format!("keystead-slot:{label}").into_bytes()
}

fn wrap(kek: &[u8], dek: &[u8], label: &str) -> Result<Slot> {
    let nonce: [u8; NONCE_LEN] = crypto::random_bytes();
    let wrapped = crypto::aes_encrypt(kek, &nonce, dek, &slot_aad(label))?;
    let mut s = Slot::new();
    s.insert("nonce".into(), json!(b64::e(&nonce)));
    s.insert("wrapped".into(), json!(b64::e(&wrapped)));
    Ok(s)
}

/// `Ok(None)` – tag się nie zgadza (zły klucz); `Err` – klucz dostępu uszkodzony.
fn unwrap(kek: &[u8], slot: &Slot, label: &str) -> Result<Option<Key>> {
    let field = |k: &str| slot.get(k).and_then(Value::as_str).and_then(b64::d);
    let (Some(nonce), Some(wrapped)) = (field("nonce"), field("wrapped")) else {
        return Err(error::header("Uszkodzony klucz dostępu w nagłówku sejfu."));
    };
    let Some(dek) = crypto::aes_decrypt(kek, &nonce, &wrapped, &slot_aad(label)) else {
        return Ok(None);
    };
    let dek = Zeroizing::new(dek);
    let arr: [u8; KEY_LEN] =
        dek.as_slice().try_into().map_err(|_| error::password("Nieprawidłowy klucz danych."))?;
    Ok(Some(Zeroizing::new(arr)))
}

/// Nowa sól i KEK: zwraca (`{"kdf": {...}}`, KEK).
pub(crate) fn kdf_slot(secret: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<(Slot, Key)> {
    let salt: [u8; SALT_LEN] = crypto::random_bytes();
    let kek = crypto::derive_key(secret, &salt, keyfile, params)?;
    let mut s = Slot::new();
    s.insert("kdf".into(), json!({"t": params.t, "m": params.m, "p": params.p, "salt": b64::e(&salt)}));
    Ok((s, kek))
}

fn as_u32(v: Option<&Value>) -> u32 {
    match v {
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

pub(crate) fn slot_params(slot: &Slot) -> KdfParams {
    let kdf = slot.get("kdf").and_then(Value::as_object);
    let g = |k: &str| as_u32(kdf.and_then(|o| o.get(k)));
    KdfParams { t: g("t"), m: g("m"), p: g("p") }
}

pub(crate) fn kdf_from_slot(slot: &Slot, secret: &str, keyfile: Option<&[u8]>) -> Result<Key> {
    let params = slot_params(slot);
    if !params.is_allowed() {
        return Err(error::header(
            "Nieprawidłowe parametry Argon2 w kluczu dostępu – plik uszkodzony lub zmodyfikowany.",
        ));
    }
    let salt = slot
        .get("kdf")
        .and_then(|k| k.get("salt"))
        .and_then(Value::as_str)
        .and_then(b64::d)
        .filter(|s| s.len() == SALT_LEN)
        .ok_or_else(|| error::header("Nieprawidłowa sól klucza dostępu."))?;
    crypto::derive_key(secret, &salt, keyfile, params)
}

fn with_yubikey(keyfile: Option<&[u8]>, response: &[u8]) -> Vec<u8> {
    [keyfile.unwrap_or_default(), YUBIKEY_LABEL, response].concat()
}

fn slot_yubikey(slot: &Slot) -> Result<Option<YubiKeyInfo>> {
    let Some(info) = slot.get("yubikey") else { return Ok(None) };
    if info.is_null() {
        return Ok(None);
    }
    let bad = || error::header("Uszkodzone ustawienia YubiKey w nagłówku sejfu.");
    let challenge = info.get("challenge").and_then(Value::as_str).and_then(b64::d).ok_or_else(bad)?;
    let number = match info.get("slot") {
        None => 2,
        Some(v) => as_u32(Some(v)),
    };
    if !(16..=63).contains(&challenge.len()) || !(number == 1 || number == 2) {
        return Err(bad());
    }
    Ok(Some(YubiKeyInfo { challenge, slot: number as u8 }))
}

fn slot_type(slot: &Slot) -> Option<&str> {
    slot.get("type").and_then(Value::as_str)
}

// ------------------------------------------------------------------ pęk kluczy
/// Klucz danych sejfu (tylko w pamięci) i klucze dostępu z nagłówka pliku.
pub struct Keyring {
    dek: Key,
    pub slots: Vec<Slot>,
    marker: Option<[u8; 32]>,
    yk_response: Option<Zeroizing<Vec<u8>>>,
    /// Sejf otwarty kodem odzyskiwania lub kluczem firmy: YubiKey mógł zginąć, nowe hasło będzie bez niego.
    pub drop_yubikey_on_password_change: bool,
}

impl Keyring {
    fn from_parts(dek: Key, slots: Vec<Slot>) -> Self {
        Keyring { dek, slots, marker: None, yk_response: None, drop_yubikey_on_password_change: false }
    }

    pub fn new(password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<Self> {
        let mut ring = Self::from_parts(Zeroizing::new(crypto::random_bytes()), Vec::new());
        ring.set_password(password, keyfile, &mut NoYubiKey, params)?;
        Ok(ring)
    }

    fn password_marker(&self, password: &str, keyfile: Option<&[u8]>) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.dek.as_ref()).expect("HMAC");
        mac.update(b"pw-marker");
        mac.update(password.as_bytes());
        if let Some(kf) = keyfile.filter(|k| !k.is_empty()) {
            mac.update(&crypto::sha256(kf));
        }
        mac.finalize().into_bytes().into()
    }

    /// Czy podane hasło (i plik-klucz) to te, którymi sejf otwarto/zapisano – bez liczenia Argon2.
    pub fn matches_password(&self, password: &str, keyfile: Option<&[u8]>) -> bool {
        use subtle_eq::ct_eq;
        self.marker.is_some_and(|m| ct_eq(&m, &self.password_marker(password, keyfile)))
    }

    fn slot(&self, kind: &str) -> Option<&Slot> {
        self.slots.iter().find(|s| slot_type(s) == Some(kind))
    }

    /// Klucz „hasło” ma słabsze parametry Argon2id niż `params` (np. sejf z wersji z 64 MB).
    pub fn password_kdf_outdated(&self, params: KdfParams) -> bool {
        self.slot("password").map(slot_params).is_some_and(|p| p.m < params.m || p.t < params.t)
    }

    fn replace(&mut self, kind: &str, slot: Option<Slot>) {
        self.slots.retain(|s| slot_type(s) != Some(kind));
        if let Some(s) = slot {
            self.slots.push(s);
        }
    }

    pub fn yubikey(&self) -> Result<Option<YubiKeyInfo>> {
        match self.slot("password") {
            Some(s) => slot_yubikey(s),
            None => Ok(None),
        }
    }

    pub fn set_password(
        &mut self,
        password: &str,
        keyfile: Option<&[u8]>,
        yk: &mut dyn YubiKey,
        params: KdfParams,
    ) -> Result<()> {
        let info = if self.drop_yubikey_on_password_change { None } else { self.yubikey()? };
        let response = match &info {
            None => None,
            Some(i) => Some(match &self.yk_response {
                Some(r) => r.clone(),
                None => Zeroizing::new(yk.respond(&i.challenge, i.slot)?),
            }),
        };
        self.write_password_slot(password, keyfile, info, response, params)?;
        self.drop_yubikey_on_password_change = false;
        Ok(())
    }

    /// Wiąże klucz „hasło” z YubiKey (odpowiedź na `challenge` policzona przez wywołującego).
    pub fn enable_yubikey(
        &mut self,
        password: &str,
        keyfile: Option<&[u8]>,
        challenge: &[u8],
        response: &[u8],
        slot: u8,
        params: KdfParams,
    ) -> Result<()> {
        if !(16..=63).contains(&challenge.len()) || response.len() != 20 || !(slot == 1 || slot == 2) {
            return Err(error::crypto("Nieprawidłowa odpowiedź YubiKey."));
        }
        let info = YubiKeyInfo { challenge: challenge.to_vec(), slot };
        self.write_password_slot(password, keyfile, Some(info), Some(Zeroizing::new(response.to_vec())), params)
    }

    pub fn disable_yubikey(&mut self, password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<()> {
        self.write_password_slot(password, keyfile, None, None, params)
    }

    fn write_password_slot(
        &mut self,
        password: &str,
        keyfile: Option<&[u8]>,
        info: Option<YubiKeyInfo>,
        response: Option<Zeroizing<Vec<u8>>>,
        params: KdfParams,
    ) -> Result<()> {
        if keyfile.is_some_and(|k| k.is_empty()) {
            return Err(error::crypto("Wybrany plik-klucz jest pusty – wybierz inny plik."));
        }
        let effective = match (&info, &response) {
            (Some(_), Some(r)) => Some(Zeroizing::new(with_yubikey(keyfile, r))),
            _ => None,
        };
        let kf = match &effective {
            Some(e) => Some(e.as_slice()),
            None => keyfile,
        };
        let (meta, kek) = kdf_slot(password, kf, params)?;
        let mut slot = Slot::new();
        slot.insert("type".into(), json!("password"));
        slot.extend(meta);
        slot.extend(wrap(kek.as_ref(), self.dek.as_ref(), "password")?);
        if let Some(i) = &info {
            slot.insert("yubikey".into(), json!({"challenge": b64::e(&i.challenge), "slot": i.slot}));
        }
        self.replace("password", Some(slot));
        self.yk_response = if info.is_some() { response } else { None };
        // Znacznik z hasła i pliku-klucza BEZ odpowiedzi YubiKey (tę pamięta pęk kluczy)
        self.marker = Some(self.password_marker(password, keyfile));
        Ok(())
    }

    /// Dodaje (lub wymienia) kod odzyskiwania i zwraca go – do pokazania użytkownikowi raz.
    pub fn add_recovery_code(&mut self, params: KdfParams) -> Result<String> {
        let code = recovery::generate_recovery_code();
        let (meta, kek) = kdf_slot(&recovery::normalize_recovery_code(&code), None, params)?;
        let mut slot = Slot::new();
        slot.insert("type".into(), json!("recovery"));
        slot.extend(meta);
        slot.extend(wrap(kek.as_ref(), self.dek.as_ref(), "recovery")?);
        self.replace("recovery", Some(slot));
        Ok(code)
    }

    pub fn remove_recovery_code(&mut self) {
        self.replace("recovery", None);
    }

    pub fn has_recovery_code(&self) -> bool {
        self.slot("recovery").is_some()
    }

    /// Dodaje (lub wymienia) klucz odzyskiwania firmy. Zwraca jego odcisk.
    pub fn set_org_key(&mut self, public_text: &str) -> Result<String> {
        let recipient = org::parse_org_public_key(public_text)?;
        let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let eph_pub = *PublicKey::from(&eph).as_bytes();
        let shared = eph.diffie_hellman(&PublicKey::from(recipient));
        let kek = org::org_kek(shared.as_bytes(), &eph_pub, &recipient)?;
        let key_id = org::org_key_id(&recipient);
        let mut slot = Slot::new();
        slot.insert("type".into(), json!("org"));
        slot.insert("key_id".into(), json!(key_id));
        slot.insert("eph".into(), json!(b64::e(&eph_pub)));
        slot.extend(wrap(kek.as_ref(), self.dek.as_ref(), "org")?);
        self.replace("org", Some(slot));
        Ok(key_id)
    }

    pub fn remove_org_key(&mut self) {
        self.replace("org", None);
    }

    pub fn org_key_id(&self) -> Option<String> {
        self.slot("org").and_then(|s| s.get("key_id")).and_then(Value::as_str).map(str::to_string)
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.slot("password").is_none() {
            return Err(error::crypto("Brak klucza dostępu „hasło” – nie można zapisać sejfu."));
        }
        let header = serde_json::to_vec(&json!({ "slots": self.slots }))?;
        let nonce: [u8; NONCE_LEN] = crypto::random_bytes();
        let mut out = Vec::with_capacity(header.len() + plaintext.len() + 64);
        out.extend_from_slice(MAGIC);
        out.push(VERSION_V2);
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce);
        let ct = crypto::aes_encrypt(self.dek.as_ref(), &nonce, plaintext, &out)?;
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

mod subtle_eq {
    /// Porównanie w stałym czasie.
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

// ------------------------------------------------------------------ odczyt v2
struct ParsedV2<'a> {
    slots: Vec<Slot>,
    aad: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse_v2(blob: &[u8]) -> Result<ParsedV2<'_>> {
    let mut o = MAGIC.len();
    if blob.len() < o + 5 {
        return Err(error::header("Plik jest za mały lub uszkodzony."));
    }
    let version = blob[o];
    let header_len = u32::from_be_bytes(blob[o + 1..o + 5].try_into().unwrap()) as usize;
    o += 5;
    if version != VERSION_V2 || header_len > MAX_HEADER_BYTES || blob.len() < o + header_len + NONCE_LEN + TAG_LEN {
        return Err(error::header("Nieprawidłowy nagłówek sejfu (v2)."));
    }
    let bad = || error::header("Uszkodzony nagłówek sejfu (v2).");
    let header: Value = serde_json::from_slice(&blob[o..o + header_len]).map_err(|_| bad())?;
    let slots = header
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|s| s.as_object().cloned().ok_or_else(bad))
        .collect::<Result<Vec<_>>>()?;
    o += header_len;
    Ok(ParsedV2 { slots, aad: &blob[..o + NONCE_LEN], nonce: &blob[o..o + NONCE_LEN], ciphertext: &blob[o + NONCE_LEN..] })
}

fn open_v2(blob: &[u8], dek_from_slots: impl FnOnce(&[Slot]) -> Result<Key>) -> Result<(Vec<u8>, Keyring)> {
    let p = parse_v2(blob)?;
    let dek = dek_from_slots(&p.slots)?;
    let plain = crypto::aes_decrypt(dek.as_ref(), p.nonce, p.ciphertext, p.aad)
        .ok_or_else(|| error::password("Plik sejfu jest uszkodzony lub został zmodyfikowany."))?;
    Ok((plain, Keyring::from_parts(dek, p.slots)))
}

fn find_slot<'a>(slots: &'a [Slot], kind: &str) -> Result<&'a Slot> {
    slots.iter().find(|s| slot_type(s) == Some(kind)).ok_or_else(|| {
        error::password(match kind {
            "password" => "Plik sejfu nie zawiera klucza dostępu hasłem.",
            "recovery" => "Ten sejf nie ma ustawionego kodu odzyskiwania.",
            "org" => "Ten sejf nie ma włączonego odzyskiwania przez firmę.",
            _ => "Brak klucza dostępu.",
        })
    })
}

/// Ustawienia YubiKey sejfu z nagłówka (bez odszyfrowania) – np. by przed otwarciem poprosić o klucz.
pub fn password_yubikey(blob: &[u8]) -> Result<Option<YubiKeyInfo>> {
    if crypto::blob_version(blob) != VERSION_V2 {
        return Ok(None);
    }
    let p = parse_v2(blob)?;
    match p.slots.iter().find(|s| slot_type(s) == Some("password")) {
        Some(s) => slot_yubikey(s),
        None => Ok(None),
    }
}

/// Odszyfrowanie hasłem. Zwraca (dane, pęk kluczy); dla formatu v1 pęk kluczy to `None`.
pub fn unseal(
    blob: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
    yk: &mut dyn YubiKey,
) -> Result<(Vec<u8>, Option<Keyring>)> {
    if crypto::blob_version(blob) != VERSION_V2 {
        return Ok((crypto::decrypt_v1(blob, password, keyfile)?, None));
    }
    let mut used: Option<Zeroizing<Vec<u8>>> = None;
    let (plain, mut ring) = open_v2(blob, |slots| {
        let slot = find_slot(slots, "password")?;
        let info = slot_yubikey(slot)?;
        let effective = match &info {
            Some(i) => {
                let r = Zeroizing::new(yk.respond(&i.challenge, i.slot)?);
                let eff = Zeroizing::new(with_yubikey(keyfile, &r));
                used = Some(r);
                Some(eff)
            }
            None => None,
        };
        let kf = effective.as_ref().map(|e| e.as_slice()).or(keyfile);
        let kek = kdf_from_slot(slot, password, kf)?;
        match unwrap(kek.as_ref(), slot, "password")? {
            Some(dek) => {
                if let (Some(i), Some(r)) = (&info, &used) {
                    yk.remember(&i.challenge, i.slot, r);
                }
                Ok(dek)
            }
            None if info.is_some() => Err(error::password(
                "Nieprawidłowe hasło główne albo inny YubiKey niż ten, którym zabezpieczono sejf.",
            )),
            None => Err(error::password("Nieprawidłowe hasło główne (bądź klucz) lub plik został uszkodzony.")),
        }
    })?;
    ring.marker = Some(ring.password_marker(password, keyfile));
    ring.yk_response = used;
    Ok((plain, Some(ring)))
}

pub fn unseal_with_recovery_code(blob: &[u8], code: &str) -> Result<(Vec<u8>, Keyring)> {
    if crypto::blob_version(blob) != VERSION_V2 {
        return Err(error::password("Ten sejf nie ma ustawionego kodu odzyskiwania."));
    }
    let (plain, mut ring) = open_v2(blob, |slots| {
        let slot = find_slot(slots, "recovery")?;
        let kek = kdf_from_slot(slot, &recovery::normalize_recovery_code(code), None)?;
        unwrap(kek.as_ref(), slot, "recovery")?.ok_or_else(|| error::password("Nieprawidłowy kod odzyskiwania."))
    })?;
    ring.drop_yubikey_on_password_change = true;
    Ok((plain, ring))
}

pub fn unseal_with_org_key(blob: &[u8], private: &OrgPrivateKey) -> Result<(Vec<u8>, Keyring)> {
    if crypto::blob_version(blob) != VERSION_V2 {
        return Err(error::password("Ten sejf nie ma włączonego odzyskiwania przez firmę."));
    }
    let public = *PublicKey::from(private).as_bytes();
    let loaded = org::org_key_id(&public);
    let (plain, mut ring) = open_v2(blob, |slots| {
        let slot = find_slot(slots, "org")?;
        let vault_key = slot.get("key_id").and_then(Value::as_str).unwrap_or_default();
        if vault_key != loaded {
            return Err(Error::InvalidPassword(format!(
                "Sejf jest zabezpieczony innym kluczem firmy ({vault_key}) niż wczytany ({loaded})."
            )));
        }
        let eph: [u8; 32] = slot
            .get("eph")
            .and_then(Value::as_str)
            .and_then(b64::d)
            .and_then(|e| e.try_into().ok())
            .ok_or_else(|| error::header("Uszkodzony klucz dostępu firmy."))?;
        let shared = private.diffie_hellman(&PublicKey::from(eph));
        let kek = org::org_kek(shared.as_bytes(), &eph, &public)?;
        unwrap(kek.as_ref(), slot, "org")?
            .ok_or_else(|| error::password("Nie udało się odszyfrować klucza danych kluczem firmy."))
    })?;
    ring.drop_yubikey_on_password_change = true;
    Ok((plain, ring))
}

/// Zaszyfrowanie sejfu. Bez pęku kluczy – format v1. Z pękiem – v2; klucz „hasło” jest odnawiany, gdy hasło
/// się zmieniło albo jego parametry Argon2id są słabsze niż `params`.
pub fn seal(
    plaintext: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
    keyring: Option<&mut Keyring>,
    yk: &mut dyn YubiKey,
    params: KdfParams,
) -> Result<Vec<u8>> {
    match keyring {
        None => crypto::encrypt_v1(plaintext, password, keyfile, params),
        Some(ring) => {
            if !ring.matches_password(password, keyfile) || ring.password_kdf_outdated(params) {
                ring.set_password(password, keyfile, yk, params)?;
            }
            ring.encrypt(plaintext)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams { t: 2, m: 19456, p: 1 };

    #[test]
    fn recovery_opened_vault_drops_yubikey_on_next_password_change() {
        let mut ring = Keyring::new("pw", None, FAST).unwrap();
        ring.enable_yubikey("pw", None, &[7u8; 20], &[9u8; 20], 2, FAST).unwrap();
        let code = ring.add_recovery_code(FAST).unwrap();
        let blob = ring.encrypt(b"x").unwrap();
        let (_, mut opened) = unseal_with_recovery_code(&blob, &code).unwrap();
        // bez YubiKey zmiana hasła musi się udać
        let blob2 = seal(b"y", "nowe", None, Some(&mut opened), &mut NoYubiKey, FAST).unwrap();
        assert_eq!(password_yubikey(&blob2).unwrap(), None);
        assert_eq!(unseal(&blob2, "nowe", None, &mut NoYubiKey).unwrap().0, b"y");
    }

    #[test]
    fn empty_keyfile_is_refused_when_writing_password_slot() {
        assert!(Keyring::new("pw", Some(&[]), FAST).is_err());
    }

    #[test]
    fn header_larger_than_limit_is_rejected() {
        let mut blob = MAGIC.to_vec();
        blob.push(2);
        blob.extend_from_slice(&(70_000u32).to_be_bytes());
        blob.resize(80_000, 0);
        assert!(matches!(unseal(&blob, "x", None, &mut NoYubiKey), Err(Error::InvalidHeader(_))));
    }
}
