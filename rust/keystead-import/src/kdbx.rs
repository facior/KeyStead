//! Odczyt baz KeePass (.kdbx 3.1 i 4.x) – własna implementacja formatu, tylko do importu.
//!
//! Szyfrowanie bazy: AES-256-CBC, ChaCha20 (Twofish – czytelny komunikat). Klucz z hasła: AES-KDF, Argon2d,
//! Argon2id. Klucz złożony: hasło i/lub plik-klucz (XML 1.0 i 2.0, 32 bajty, 64 znaki hex, dowolny plik).
//! Pola chronione: Salsa20 (KDBX 3) i ChaCha20 (KDBX 4). Kompresja gzip z limitem rozmiaru.
//! Parametry KDF są sprawdzane PRZED liczeniem klucza (`keepass::check_kdbx_header`).

use std::collections::HashMap;
use std::io::Read;

use aes::cipher::{generic_array::GenericArray, BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use base64::Engine;
use hmac::{Hmac, Mac};
use indexmap::IndexMap;
use sha2::{Digest, Sha256, Sha512};

pub const SIGNATURE: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
const CIPHER_AES256: [u8; 16] = hex16("31c1f2e6bf714350be5805216afc5aff");
const CIPHER_CHACHA20: [u8; 16] = hex16("d6038a2b8b6f4cb5a524339a31dbb59a");
const CIPHER_TWOFISH: [u8; 16] = hex16("ad68f29f576f4bb9a36ad47af965346c");
const KDF_AES: [u8; 16] = hex16("c9d9f39a628a4460bf740d08c18a4fea");
const KDF_AES_KDBX4: [u8; 16] = hex16("7c02bb8279a74ac0927d114a00648238");
const KDF_ARGON2D: [u8; 16] = hex16("ef636ddf8c29444b91f7a9a403e30a0c");
const KDF_ARGON2ID: [u8; 16] = hex16("9e298b1956db4773b23dfc3ec6f0a1e6");
const STREAM_SALSA20: u32 = 2;
const STREAM_CHACHA20: u32 = 3;
const SALSA20_NONCE: [u8; 8] = [0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a];
const MAX_XML_BYTES: u64 = 256 * 1024 * 1024;

const fn hex16(s: &str) -> [u8; 16] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            _ => c - b'a' + 10,
        }
    }
    let b = s.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

#[derive(Debug)]
pub enum KdbxError {
    /// Błędne hasło lub plik-klucz.
    Password,
    Other(String),
}

type R<T> = Result<T, KdbxError>;

fn other<T>(message: impl Into<String>) -> R<T> {
    Err(KdbxError::Other(message.into()))
}

fn corrupt_header<T>() -> R<T> {
    other("Uszkodzony nagłówek bazy KeePass.")
}

#[derive(Debug, Clone)]
pub struct KdbxEntry {
    pub fields: IndexMap<String, String>,
    pub tags: Vec<String>,
    /// Nazwa grupy, w której jest wpis ("" = grupa główna).
    pub group: String,
    pub uuid: String,
}

#[derive(Debug, Clone)]
pub struct KdbxDatabase {
    pub version: (u16, u16),
    pub name: String,
    pub entries: Vec<KdbxEntry>,
}

// --------------------------------------------------------------------- klucz złożony
fn xml_doc(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    Some(text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
}

fn b64(text: &str) -> R<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .or_else(|_| other("Plik-klucz KeePass jest uszkodzony."))
}

/// 32-bajtowy składnik klucza z pliku-klucza (te same reguły co KeePass).
pub fn keyfile_key(data: &[u8]) -> R<Vec<u8>> {
    let trimmed = data.trim_ascii();
    if trimmed.starts_with(b"<?xml") || trimmed.starts_with(b"<KeyFile") {
        if let Some(text) = xml_doc(data) {
            if let Ok(doc) = roxmltree::Document::parse(&text) {
                let root = doc.root_element();
                let path = |a: &str, b: &str| child(root, a).and_then(|n| child(n, b));
                let version = path("Meta", "Version").and_then(|n| n.text()).unwrap_or("").trim().to_string();
                if let Some(key) = path("Key", "Data").filter(|n| n.text().is_some_and(|t| !t.is_empty())) {
                    let text = key.text().unwrap_or("");
                    if version.starts_with('2') {
                        let hex: String = text.split_whitespace().collect();
                        let raw = hex_decode(&hex).ok_or_else(|| KdbxError::Other("Plik-klucz KeePass jest uszkodzony.".into()))?;
                        let expected = key.attribute("Hash").unwrap_or("").trim().to_lowercase();
                        if !expected.is_empty() && hex_encode(&Sha256::digest(&raw))[..8] != expected {
                            return other("Plik-klucz KeePass jest uszkodzony (niezgodna suma kontrolna).");
                        }
                        return Ok(raw);
                    }
                    return b64(text.trim());
                }
            }
        }
    }
    if data.len() == 32 {
        return Ok(data.to_vec());
    }
    if data.len() == 64 {
        if let Some(raw) = std::str::from_utf8(data).ok().and_then(hex_decode) {
            return Ok(raw);
        }
    }
    Ok(Sha256::digest(data).to_vec())
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn composite_key(password: Option<&str>, keyfile: Option<&[u8]>) -> R<[u8; 32]> {
    let mut parts = Vec::new();
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        parts.extend_from_slice(&Sha256::digest(p.as_bytes()));
    }
    if let Some(k) = keyfile {
        parts.extend(keyfile_key(k)?);
    }
    if parts.is_empty() {
        return other("Do otwarcia bazy KeePass (.kdbx) wymagane jest hasło lub plik klucza.");
    }
    Ok(Sha256::digest(&parts).into())
}

/// AES-KDF: `rounds` razy AES-ECB (klucz = ziarno) na każdej połowie klucza.
pub fn aes_kdf(key: &[u8; 32], seed: &[u8], rounds: u64) -> R<[u8; 32]> {
    if seed.len() != 32 {
        return corrupt_header();
    }
    let cipher = aes::Aes256::new(GenericArray::from_slice(seed));
    let mut blocks = [GenericArray::clone_from_slice(&key[..16]), GenericArray::clone_from_slice(&key[16..])];
    for _ in 0..rounds {
        cipher.encrypt_blocks(&mut blocks);
    }
    let mut out = Sha256::new();
    out.update(blocks[0]);
    out.update(blocks[1]);
    Ok(out.finalize().into())
}

// --------------------------------------------------------------------- nagłówek
#[derive(Debug, Clone)]
pub enum Variant {
    Int(u64),
    Bytes(Vec<u8>),
}

impl Variant {
    pub fn int(&self) -> Option<u64> {
        match self {
            Variant::Int(v) => Some(*v),
            Variant::Bytes(_) => None,
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Variant::Bytes(b) => Some(b),
            Variant::Int(_) => None,
        }
    }
}

fn u32_at(data: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(pos..pos.checked_add(4)?)?.try_into().ok()?))
}

/// VariantDictionary z nagłówka KDBX4 (parametry KDF): klucz → liczba (UInt32/UInt64) albo bajty.
pub fn variant_dict(data: &[u8]) -> Option<HashMap<String, Variant>> {
    let mut out = HashMap::new();
    let mut pos = 2;
    while pos < data.len() {
        let kind = data[pos];
        pos += 1;
        if kind == 0 {
            break;
        }
        let klen = u32_at(data, pos)? as usize;
        let key = String::from_utf8_lossy(data.get(pos + 4..(pos + 4).checked_add(klen)?)?).into_owned();
        pos += 4 + klen;
        let vlen = u32_at(data, pos)? as usize;
        let raw = data.get(pos + 4..(pos + 4).checked_add(vlen)?)?;
        pos += 4 + vlen;
        let value = if matches!(kind, 0x04 | 0x05) && matches!(vlen, 4 | 8) {
            let mut b = [0u8; 8];
            b[..vlen].copy_from_slice(raw);
            Variant::Int(u64::from_le_bytes(b))
        } else {
            Variant::Bytes(raw.to_vec())
        };
        out.insert(key, value);
    }
    Some(out)
}

struct Header {
    version: (u16, u16),
    fields: HashMap<u8, Vec<u8>>,
    end: usize,
}

fn read_header(data: &[u8]) -> R<Header> {
    if data.len() < 12 || data[..8] != SIGNATURE {
        return other("To nie jest baza KeePass (.kdbx).");
    }
    let minor = u16::from_le_bytes([data[8], data[9]]);
    let major = u16::from_le_bytes([data[10], data[11]]);
    if !(3..=4).contains(&major) {
        return other(format!("Nieobsługiwana wersja bazy KeePass ({major}.{minor})."));
    }
    let mut fields = HashMap::new();
    let mut pos = 12;
    loop {
        let Some(&fid) = data.get(pos) else { return corrupt_header() };
        let (size, skip) = if major >= 4 {
            (u32_at(data, pos + 1).ok_or(()).or_else(|_| corrupt_header())? as usize, 5)
        } else {
            match data.get(pos + 1..pos + 3) {
                Some(b) => (u16::from_le_bytes([b[0], b[1]]) as usize, 3),
                None => return corrupt_header(),
            }
        };
        pos += skip;
        let Some(value) = data.get(pos..pos.saturating_add(size)) else { return corrupt_header() };
        fields.insert(fid, value.to_vec());
        pos += size;
        if fid == 0 {
            break;
        }
    }
    Ok(Header { version: (major, minor), fields, end: pos })
}

// --------------------------------------------------------------------- strumienie
enum ProtectedStream {
    Salsa(salsa20::Salsa20),
    ChaCha(chacha20::ChaCha20),
}

impl ProtectedStream {
    fn new(stream_id: u32, key: &[u8]) -> R<Self> {
        match stream_id {
            STREAM_CHACHA20 => {
                let digest = Sha512::digest(key);
                Ok(Self::ChaCha(chacha20::ChaCha20::new(
                    GenericArray::from_slice(&digest[..32]),
                    GenericArray::from_slice(&digest[32..44]),
                )))
            }
            STREAM_SALSA20 => {
                let k = Sha256::digest(key);
                Ok(Self::Salsa(salsa20::Salsa20::new(GenericArray::from_slice(&k), GenericArray::from_slice(&SALSA20_NONCE))))
            }
            _ => other("Nieobsługiwane szyfrowanie pól chronionych w bazie KeePass."),
        }
    }

    fn xor(&mut self, data: &mut [u8]) {
        match self {
            Self::Salsa(c) => c.apply_keystream(data),
            Self::ChaCha(c) => c.apply_keystream(data),
        }
    }
}

fn decrypt_payload(cipher_id: &[u8], key: &[u8; 32], iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    if cipher_id == CIPHER_AES256 {
        if data.len() % 16 != 0 || iv.len() != 16 {
            return Err(KdbxError::Password);
        }
        let mut buf = data.to_vec();
        let dec = cbc::Decryptor::<aes::Aes256>::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
        let len = dec
            .decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf)
            .map_err(|_| KdbxError::Password)?
            .len();
        buf.truncate(len);
        return Ok(buf);
    }
    if cipher_id == CIPHER_CHACHA20 {
        if iv.len() != 12 {
            return corrupt_header();
        }
        let mut buf = data.to_vec();
        chacha20::ChaCha20::new(GenericArray::from_slice(key), GenericArray::from_slice(iv)).apply_keystream(&mut buf);
        return Ok(buf);
    }
    if cipher_id == CIPHER_TWOFISH {
        return other(
            "Baza KeePass jest zaszyfrowana algorytmem Twofish, którego KeyStead nie obsługuje. \
             Zmień w KeePass szyfrowanie na AES lub ChaCha20 (Plik → Ustawienia bazy → Zabezpieczenia) \
             albo wyeksportuj bazę do XML.",
        );
    }
    other("Nieznany algorytm szyfrowania bazy KeePass.")
}

fn gunzip(data: &[u8]) -> R<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(MAX_XML_BYTES + 1)
        .read_to_end(&mut out)
        .or_else(|_| other("Baza KeePass jest uszkodzona (błąd rozpakowania)."))?;
    if out.len() as u64 > MAX_XML_BYTES {
        return other("Baza KeePass po rozpakowaniu jest zbyt duża – plik odrzucony.");
    }
    Ok(out)
}

// --------------------------------------------------------------------- odczyt
fn transformed_key(header: &Header, key: &[u8; 32]) -> R<[u8; 32]> {
    if header.version.0 >= 4 {
        let params = variant_dict(header.fields.get(&11).map_or(&[][..], Vec::as_slice)).ok_or(()).or_else(|_| corrupt_header())?;
        let bytes = |k: &str| params.get(k).and_then(Variant::bytes);
        let int = |k: &str| params.get(k).and_then(Variant::int);
        let kdf = bytes("$UUID").unwrap_or_default();
        if kdf == KDF_AES || kdf == KDF_AES_KDBX4 {
            let (Some(seed), Some(rounds)) = (bytes("S"), int("R")) else { return corrupt_header() };
            return aes_kdf(key, seed, rounds);
        }
        if kdf == KDF_ARGON2D || kdf == KDF_ARGON2ID {
            let (Some(salt), Some(iterations), Some(memory), Some(lanes)) = (bytes("S"), int("I"), int("M"), int("P")) else {
                return corrupt_header();
            };
            let version = argon2::Version::try_from(int("V").unwrap_or(0x13) as u32).or_else(|_| corrupt_header())?;
            let algorithm = if kdf == KDF_ARGON2D { argon2::Algorithm::Argon2d } else { argon2::Algorithm::Argon2id };
            let params = argon2::Params::new((memory / 1024) as u32, iterations as u32, lanes as u32, Some(32))
                .or_else(|e| other(format!("Nieprawidłowe parametry Argon2 w bazie KeePass: {e}")))?;
            let mut out = [0u8; 32];
            argon2::Argon2::new(algorithm, version, params)
                .hash_password_into(key, salt, &mut out)
                .or_else(|e| other(format!("Nieprawidłowe parametry Argon2 w bazie KeePass: {e}")))?;
            return Ok(out);
        }
        return other("Nieznana metoda zabezpieczenia hasła w bazie KeePass.");
    }
    let (Some(seed), Some(rounds)) = (header.fields.get(&5), header.fields.get(&6).filter(|r| r.len() == 8)) else {
        return corrupt_header();
    };
    aes_kdf(key, seed, u64::from_le_bytes(rounds[..].try_into().unwrap()))
}

type HmacSha256 = Hmac<Sha256>;

pub fn open(data: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> R<KdbxDatabase> {
    let header = read_header(data)?;
    let field = |id: u8| header.fields.get(&id).map(Vec::as_slice);
    let (Some(cipher_id), Some(master_seed), Some(iv)) = (field(2), field(4), field(7)) else { return corrupt_header() };
    let compressed = field(3).map_or(false, |c| c.len() == 4 && u32::from_le_bytes(c.try_into().unwrap()) == 1);
    let transformed = transformed_key(&header, &composite_key(password, keyfile)?)?;
    let master_key: [u8; 32] = Sha256::new().chain_update(master_seed).chain_update(transformed).finalize().into();

    let (xml, stream) = if header.version.0 >= 4 {
        let head = &data[..header.end];
        let mut pos = header.end;
        if data.get(pos..pos + 32) != Some(&Sha256::digest(head)[..]) {
            return corrupt_header();
        }
        let hmac_base = Sha512::new().chain_update(master_seed).chain_update(transformed).chain_update([1u8]).finalize();
        let block_key = |index: u64| Sha512::new().chain_update(index.to_le_bytes()).chain_update(hmac_base).finalize();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_key(u64::MAX)).unwrap();
        mac.update(head);
        let Some(expected) = data.get(pos + 32..pos + 64) else { return corrupt_header() };
        mac.verify_slice(expected).map_err(|_| KdbxError::Password)?;
        pos += 64;
        let mut payload = Vec::new();
        let damaged = || other("Baza KeePass jest uszkodzona (niezgodna suma kontrolna bloku).");
        for index in 0u64.. {
            let (Some(tag), Some(size)) = (data.get(pos..pos + 32), u32_at(data, pos + 32)) else { return damaged() };
            let Some(block) = data.get(pos + 36..(pos + 36).saturating_add(size as usize)) else { return damaged() };
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&block_key(index)).unwrap();
            mac.update(&index.to_le_bytes());
            mac.update(&size.to_le_bytes());
            mac.update(block);
            if mac.verify_slice(tag).is_err() {
                return damaged();
            }
            pos += 36 + size as usize;
            if size == 0 {
                break;
            }
            payload.extend_from_slice(block);
        }
        let mut plain = decrypt_payload(cipher_id, &master_key, iv, &payload)?;
        if compressed {
            plain = gunzip(&plain)?;
        }
        // Nagłówek wewnętrzny: strumień pól chronionych (i załączniki – pomijane)
        let (mut pos, mut stream_id, mut stream_key) = (0usize, 0u32, None);
        loop {
            let (Some(&fid), Some(size)) = (plain.get(pos), u32_at(&plain, pos + 1)) else {
                return other("Baza KeePass jest uszkodzona.");
            };
            let Some(value) = plain.get(pos + 5..(pos + 5).saturating_add(size as usize)) else {
                return other("Baza KeePass jest uszkodzona.");
            };
            pos += 5 + size as usize;
            match fid {
                0 => break,
                1 if value.len() >= 4 => stream_id = u32_at(value, 0).unwrap(),
                2 => stream_key = Some(value.to_vec()),
                _ => {}
            }
        }
        (plain[pos..].to_vec(), stream_key.map(|k| (stream_id, k)))
    } else {
        let plain = decrypt_payload(cipher_id, &master_key, iv, &data[header.end..])?;
        if plain.get(..32) != field(9) {
            return Err(KdbxError::Password);
        }
        let mut pos = 32;
        let mut chunks = Vec::new();
        let damaged = || other("Baza KeePass jest uszkodzona (niezgodna suma kontrolna bloku).");
        loop {
            let (Some(digest), Some(size)) = (plain.get(pos + 4..pos + 36), u32_at(&plain, pos + 36)) else { return damaged() };
            let Some(block) = plain.get(pos + 40..(pos + 40).saturating_add(size as usize)) else { return damaged() };
            pos += 40 + size as usize;
            if size == 0 {
                break;
            }
            if Sha256::digest(block)[..] != *digest {
                return damaged();
            }
            chunks.extend_from_slice(block);
        }
        if compressed {
            chunks = gunzip(&chunks)?;
        }
        let stream_id = field(10).filter(|v| v.len() >= 4).and_then(|v| u32_at(v, 0)).unwrap_or(0);
        (chunks, field(8).map(|k| (stream_id, k.to_vec())))
    };
    let stream = match stream {
        Some((id, key)) if !key.is_empty() => Some(ProtectedStream::new(id, &key)?),
        _ => None,
    };
    parse_xml(header.version, &xml, stream)
}

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, tag: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children().find(|c| c.has_tag_name(tag))
}

fn parse_xml(version: (u16, u16), xml: &[u8], mut stream: Option<ProtectedStream>) -> R<KdbxDatabase> {
    let head = &xml[..xml.len().min(4096)];
    if head.windows(9).any(|w| w == b"<!DOCTYPE") || head.windows(8).any(|w| w == b"<!ENTITY") {
        return other("Baza KeePass zawiera niedozwolone deklaracje XML – plik odrzucony.");
    }
    let text = String::from_utf8_lossy(xml);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let doc = roxmltree::Document::parse(text).or_else(|e| other(format!("Uszkodzona zawartość bazy KeePass: {e}")))?;
    let root = doc.root_element();

    // Pola chronione odszyfrowujemy w kolejności dokumentu (także w historii) – strumień musi się zgadzać
    let mut protected: HashMap<roxmltree::NodeId, String> = HashMap::new();
    for value in root.descendants().filter(|n| n.has_tag_name("Value")) {
        if value.attribute("Protected").is_some_and(|p| p.eq_ignore_ascii_case("true")) {
            let clean: String = value.text().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
            let mut raw = base64::engine::general_purpose::STANDARD
                .decode(clean)
                .or_else(|e| other(format!("Uszkodzona zawartość bazy KeePass: {e}")))?;
            let plain = match stream.as_mut() {
                Some(s) => {
                    s.xor(&mut raw);
                    String::from_utf8_lossy(&raw).into_owned()
                }
                None => String::new(),
            };
            protected.insert(value.id(), plain);
        }
    }
    let text_of = |n: roxmltree::Node| protected.get(&n.id()).cloned().unwrap_or_else(|| n.text().unwrap_or("").to_string());
    let find_text = |n: roxmltree::Node, tag: &str| child(n, tag).map(text_of);

    let meta = child(root, "Meta");
    let mut recycle_uuid = String::new();
    if let Some(meta) = meta {
        let enabled = find_text(meta, "RecycleBinEnabled").unwrap_or_else(|| "True".into());
        if enabled.trim().eq_ignore_ascii_case("true") {
            recycle_uuid = find_text(meta, "RecycleBinUUID").unwrap_or_default().trim().to_string();
        }
    }
    let mut db = KdbxDatabase {
        version,
        name: meta.and_then(|m| find_text(m, "DatabaseName")).unwrap_or_default(),
        entries: Vec::new(),
    };
    let Some(top) = child(root, "Root").and_then(|r| child(r, "Group")) else { return Ok(db) };

    let mut stack = vec![(top, String::new(), 0usize)];
    // Kolejność jak w rekurencji 2.x: wpisy grupy, potem podgrupy w kolejności dokumentu
    while let Some((group, name, depth)) = stack.pop() {
        if depth > 64 {
            continue;
        }
        for entry in group.children().filter(|c| c.has_tag_name("Entry")) {
            let mut fields = IndexMap::new();
            for s in entry.children().filter(|c| c.has_tag_name("String")) {
                let key = find_text(s, "Key").unwrap_or_default();
                if !key.is_empty() {
                    fields.insert(key, find_text(s, "Value").unwrap_or_default());
                }
            }
            let tags = find_text(entry, "Tags")
                .unwrap_or_default()
                .replace(',', ";")
                .split(';')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(String::from)
                .collect();
            let uuid = find_text(entry, "UUID").unwrap_or_default().trim().to_string();
            db.entries.push(KdbxEntry { fields, tags, group: name.clone(), uuid });
        }
        let children: Vec<_> = group
            .children()
            .filter(|c| c.has_tag_name("Group"))
            .filter(|c| recycle_uuid.is_empty() || find_text(*c, "UUID").unwrap_or_default().trim() != recycle_uuid)
            .map(|c| (c, find_text(c, "Name").unwrap_or_default(), depth + 1))
            .collect();
        stack.extend(children.into_iter().rev());
    }
    Ok(db)
}
