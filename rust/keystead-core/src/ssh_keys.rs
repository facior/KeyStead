//! Klucze SSH w sejfie (wtyczka „Klucze SSH w sejfie”) – port `core/ssh_keys.py`: odczyt, podpisywanie, generowanie.
//!
//! Klucz prywatny jest w polu wpisu „Klucz SSH” (tekst pliku klucza) – zaszyfrowany razem z sejfem. Jeśli plik
//! klucza ma własne hasło, jest nim hasło wpisu (jak w KeeAgent). Formaty: OpenSSH (także z hasłem), PEM / PKCS#8
//! (także z hasłem) i PuTTY .ppk (wersje 2 i 3). Rodzaje: Ed25519, RSA (rsa-sha2-256/512 i ssh-rsa), ECDSA
//! P-256/384/521.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rsa::traits::PublicKeyParts;
use rsa::BigUint;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault::VaultEntry;

pub const KEY_FIELD: &str = "Klucz SSH";
pub const KEY_ALIASES: [&str; 1] = ["SSH key"];
pub const MAX_KEY_CHARS: usize = 20_000;
pub const SSH_AGENT_RSA_SHA2_256: u32 = 2;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 4;
const MAX_BCRYPT_ROUNDS: u32 = 2_000;

const E_BROKEN: &str = "Uszkodzony klucz SSH.";
const E_PPK: &str = "Uszkodzony plik klucza PuTTY.";
const E_WRONG_PW: &str = "Złe hasło klucza SSH (hasło klucza to pole „Hasło” wpisu).";
const E_NEEDS_PW: &str = "Klucz jest zabezpieczony hasłem – wpisz je w polu „Hasło” tego wpisu.";
const E_KIND: &str = "Nieobsługiwany rodzaj klucza SSH (obsługiwane: Ed25519, RSA, ECDSA).";
const E_CURVE: &str = "Nieobsługiwana krzywa klucza ECDSA.";

pub type R<T> = Result<T, String>;

// ------------------------------------------------------------------ format przewodowy SSH
pub fn ssh_string(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

/// mpint z liczby bez znaku (big-endian): bez zbędnych zer, z bajtem zerowym, gdy najwyższy bit ustawiony.
pub fn ssh_mpint(be: &[u8]) -> Vec<u8> {
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let v = &be[start..];
    if v.is_empty() {
        return ssh_string(&[]);
    }
    if v[0] & 0x80 != 0 {
        ssh_string(&[&[0u8][..], v].concat())
    } else {
        ssh_string(v)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return Err(E_BROKEN.into());
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    pub fn u32(&mut self) -> R<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn byte(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn string(&mut self) -> R<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// mpint jako bajty liczby bez znaku (bez wiodących zer).
    pub fn mpint(&mut self) -> R<&'a [u8]> {
        let s = self.string()?;
        Ok(&s[s.iter().position(|&b| b != 0).unwrap_or(s.len())..])
    }
    pub fn done(&self) -> bool {
        self.pos >= self.data.len()
    }
}

// ------------------------------------------------------------------ klucz gotowy do podpisywania
pub enum Private {
    Ed25519(ed25519_dalek::SigningKey),
    Rsa(Box<rsa::RsaPrivateKey>),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    P521(p521::SecretKey),
}

pub struct AgentKey {
    pub private: Private,
    pub comment: String,
    pub entry_id: String,
    pub entry_title: String,
}

fn curve(p: &Private) -> &'static str {
    match p {
        Private::P256(_) => "nistp256",
        Private::P384(_) => "nistp384",
        Private::P521(_) => "nistp521",
        _ => "",
    }
}

impl AgentKey {
    fn new(private: Private, comment: &str) -> Self {
        AgentKey { private, comment: comment.chars().take(200).collect(), entry_id: String::new(), entry_title: String::new() }
    }

    pub fn algorithm(&self) -> String {
        match &self.private {
            Private::Ed25519(_) => "ssh-ed25519".into(),
            Private::Rsa(_) => "ssh-rsa".into(),
            p => format!("ecdsa-sha2-{}", curve(p)),
        }
    }

    pub fn public_blob(&self) -> Vec<u8> {
        let alg = self.algorithm();
        let mut out = ssh_string(alg.as_bytes());
        match &self.private {
            Private::Ed25519(k) => out.extend(ssh_string(k.verifying_key().as_bytes())),
            Private::Rsa(k) => {
                out.extend(ssh_mpint(&k.e().to_bytes_be()));
                out.extend(ssh_mpint(&k.n().to_bytes_be()));
            }
            p => {
                use p256::elliptic_curve::sec1::ToEncodedPoint;
                let point = match p {
                    Private::P256(k) => k.public_key().to_encoded_point(false).as_bytes().to_vec(),
                    Private::P384(k) => k.public_key().to_encoded_point(false).as_bytes().to_vec(),
                    Private::P521(k) => k.public_key().to_encoded_point(false).as_bytes().to_vec(),
                    _ => unreachable!(),
                };
                out.extend(ssh_string(curve(p).as_bytes()));
                out.extend(ssh_string(&point));
            }
        }
        out
    }

    pub fn public_line(&self) -> String {
        let line = format!("{} {}", self.algorithm(), STANDARD.encode(self.public_blob()));
        if self.comment.is_empty() { line } else { format!("{line} {}", self.comment) }
    }

    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", STANDARD.encode(Sha256::digest(self.public_blob())).trim_end_matches('='))
    }

    pub fn description(&self) -> String {
        match &self.private {
            Private::Ed25519(_) => "ED25519 256".into(),
            Private::Rsa(k) => format!("RSA {}", k.size() * 8),
            Private::P256(_) => "ECDSA 256".into(),
            Private::P384(_) => "ECDSA 384".into(),
            Private::P521(_) => "ECDSA 521".into(),
        }
    }

    /// Podpis w formacie agenta SSH: string(nazwa algorytmu) + string(podpis).
    pub fn sign(&self, data: &[u8], flags: u32) -> Vec<u8> {
        use rsa::signature::{SignatureEncoding, Signer};
        match &self.private {
            Private::Ed25519(k) => [ssh_string(b"ssh-ed25519"), ssh_string(&k.sign(data).to_bytes())].concat(),
            Private::Rsa(k) => {
                let k = (**k).clone();
                let (name, sig) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                    ("rsa-sha2-512", rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(k).sign(data).to_vec())
                } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                    ("rsa-sha2-256", rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(k).sign(data).to_vec())
                } else {
                    ("ssh-rsa", rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(k).sign(data).to_vec())
                };
                [ssh_string(name.as_bytes()), ssh_string(&sig)].concat()
            }
            p => {
                let (r, s) = match p {
                    Private::P256(k) => {
                        let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(k).sign(data);
                        (sig.r().to_bytes().to_vec(), sig.s().to_bytes().to_vec())
                    }
                    Private::P384(k) => {
                        let sig: p384::ecdsa::Signature = p384::ecdsa::SigningKey::from(k).sign(data);
                        (sig.r().to_bytes().to_vec(), sig.s().to_bytes().to_vec())
                    }
                    Private::P521(k) => {
                        let sk = p521::ecdsa::SigningKey::from_bytes(&k.to_bytes()).expect("klucz P-521");
                        let sig: p521::ecdsa::Signature = sk.sign(data);
                        (sig.r().to_bytes().to_vec(), sig.s().to_bytes().to_vec())
                    }
                    _ => unreachable!(),
                };
                let alg = format!("ecdsa-sha2-{}", curve(p));
                [ssh_string(alg.as_bytes()), ssh_string(&[ssh_mpint(&r), ssh_mpint(&s)].concat())].concat()
            }
        }
    }
}

fn check_supported(p: &Private) -> R<()> {
    if let Private::Rsa(k) = p {
        if k.size() * 8 < 2048 {
            return Err("Klucz RSA krótszy niż 2048 bitów jest niebezpieczny – wygeneruj nowy klucz.".into());
        }
    }
    Ok(())
}

fn ec_from_scalar(curve_name: &str, d: &[u8]) -> R<Private> {
    let pad = |len: usize| -> R<Vec<u8>> {
        if d.len() > len {
            return Err(E_BROKEN.into());
        }
        Ok([vec![0u8; len - d.len()], d.to_vec()].concat())
    };
    let bad = |_| E_BROKEN.to_string();
    Ok(match curve_name {
        "nistp256" => Private::P256(p256::SecretKey::from_slice(&pad(32)?).map_err(bad)?),
        "nistp384" => Private::P384(p384::SecretKey::from_slice(&pad(48)?).map_err(bad)?),
        "nistp521" => Private::P521(p521::SecretKey::from_slice(&pad(66)?).map_err(bad)?),
        _ => return Err(E_CURVE.into()),
    })
}

fn rsa_from(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> R<Private> {
    let b = BigUint::from_bytes_be;
    let k = rsa::RsaPrivateKey::from_components(b(n), b(e), b(d), vec![b(p), b(q)]).map_err(|_| E_BROKEN.to_string())?;
    Ok(Private::Rsa(Box::new(k)))
}

// ------------------------------------------------------------------ odczyt plików kluczy
pub fn key_format(text: &str) -> &'static str {
    let t = text.trim_start();
    if t.starts_with("PuTTY-User-Key-File-") {
        "ppk"
    } else if t.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        "openssh"
    } else if ["-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----", "-----BEGIN ENCRYPTED PRIVATE KEY-----"]
        .iter()
        .any(|h| t.contains(h))
    {
        "pem"
    } else if t.starts_with("ssh-") || t.starts_with("ecdsa-") {
        "public"
    } else {
        ""
    }
}

/// Klucz prywatny z tekstu pliku – z czytelnym komunikatem przy złym haśle lub formacie.
pub fn load_key(text: &str, passphrase: &str, comment: &str) -> R<AgentKey> {
    let text = text.trim();
    if text.chars().count() > MAX_KEY_CHARS {
        return Err("To nie wygląda na plik klucza SSH (za długi).".into());
    }
    let (private, file_comment) = match key_format(text) {
        "public" => return Err("To jest klucz PUBLICZNY. Wczytaj plik klucza prywatnego (np. id_ed25519, bez .pub).".into()),
        "ppk" => load_ppk(text, passphrase)?,
        "openssh" => load_openssh(text, passphrase)?,
        "pem" => (load_pem(text, passphrase)?, String::new()),
        _ => return Err("Nieznany format klucza. Obsługiwane: OpenSSH, PEM i PuTTY (.ppk).".into()),
    };
    check_supported(&private)?;
    Ok(AgentKey::new(private, if comment.is_empty() { &file_comment } else { comment }))
}

fn pem_body(text: &str) -> (Vec<(String, String)>, Vec<u8>) {
    let mut headers = Vec::new();
    let mut b64 = String::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")) {
        match line.split_once(':') {
            Some((k, v)) if b64.is_empty() && !k.contains(' ') || k == "Proc-Type" || k == "DEK-Info" => {
                headers.push((k.trim().to_string(), v.trim().to_string()))
            }
            _ => b64.push_str(line),
        }
    }
    (headers, STANDARD.decode(b64).unwrap_or_default())
}

// --- OpenSSH (openssh-key-v1)
fn load_openssh(text: &str, passphrase: &str) -> R<(Private, String)> {
    let (_, blob) = pem_body(text);
    let mut r = Reader::new(&blob);
    if r.take(15)? != b"openssh-key-v1\0" {
        return Err(E_BROKEN.into());
    }
    let cipher = String::from_utf8_lossy(r.string()?).to_string();
    let kdf = r.string()?.to_vec();
    let kdf_opts = r.string()?.to_vec();
    if r.u32()? != 1 {
        return Err("Plik zawiera kilka kluczy – zapisz każdy klucz osobno.".into());
    }
    r.string()?; // klucz publiczny
    let mut private = Zeroizing::new(r.string()?.to_vec());
    let encrypted = cipher != "none";
    if encrypted {
        if passphrase.is_empty() {
            return Err(E_NEEDS_PW.into());
        }
        if kdf != b"bcrypt" {
            return Err("Nieobsługiwane szyfrowanie klucza OpenSSH.".into());
        }
        let mut o = Reader::new(&kdf_opts);
        let salt = o.string()?;
        let rounds = o.u32()?;
        if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
            return Err(E_BROKEN.into());
        }
        let key_len = match cipher.as_str() {
            "aes128-ctr" | "aes128-cbc" => 16,
            "aes192-ctr" | "aes192-cbc" => 24,
            "aes256-ctr" | "aes256-cbc" => 32,
            _ => return Err(format!("Nieobsługiwane szyfrowanie klucza OpenSSH ({cipher}). Zapisz klucz ponownie: ssh-keygen -p -Z aes256-ctr.")),
        };
        let mut kiv = Zeroizing::new(vec![0u8; key_len + 16]);
        bcrypt_pbkdf::bcrypt_pbkdf(passphrase.as_bytes(), salt, rounds, &mut kiv).map_err(|_| E_BROKEN.to_string())?;
        let (key, iv) = kiv.split_at(key_len);
        if private.len() % 16 != 0 {
            return Err(E_BROKEN.into());
        }
        aes_decrypt(&cipher, key, iv, &mut private)?;
    }
    let mut p = Reader::new(&private);
    if p.u32()? != p.u32()? {
        return Err(if encrypted { E_WRONG_PW } else { E_BROKEN }.into());
    }
    let kind = String::from_utf8_lossy(p.string()?).to_string();
    let key = match kind.as_str() {
        "ssh-ed25519" => {
            p.string()?;
            let sk = p.string()?;
            if sk.len() != 64 {
                return Err(E_BROKEN.into());
            }
            Private::Ed25519(ed25519_dalek::SigningKey::from_bytes(sk[..32].try_into().unwrap()))
        }
        "ssh-rsa" => {
            let (n, e, d, _iqmp, pp, q) = (p.mpint()?, p.mpint()?, p.mpint()?, p.mpint()?, p.mpint()?, p.mpint()?);
            rsa_from(n, e, d, pp, q)?
        }
        k if k.starts_with("ecdsa-sha2-") => {
            let c = String::from_utf8_lossy(p.string()?).to_string();
            p.string()?;
            ec_from_scalar(&c, p.mpint()?)?
        }
        _ => return Err(E_KIND.into()),
    };
    let comment = String::from_utf8_lossy(p.string().unwrap_or(b"")).chars().take(200).collect();
    Ok((key, comment))
}

fn aes_decrypt(cipher: &str, key: &[u8], iv: &[u8], data: &mut [u8]) -> R<()> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit, StreamCipher};
    let bad = |_| E_BROKEN.to_string();
    macro_rules! ctr {
        ($aes:ty) => {
            ctr::Ctr128BE::<$aes>::new_from_slices(key, iv).map_err(bad)?.apply_keystream(data)
        };
    }
    macro_rules! cbc {
        ($aes:ty) => {
            cbc::Decryptor::<$aes>::new_from_slices(key, iv)
                .map_err(bad)?
                .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(data)
                .map(|_| ())
                .map_err(|_| E_BROKEN.to_string())?
        };
    }
    match cipher {
        "aes128-ctr" => ctr!(aes::Aes128),
        "aes192-ctr" => ctr!(aes::Aes192),
        "aes256-ctr" => ctr!(aes::Aes256),
        "aes128-cbc" => cbc!(aes::Aes128),
        "aes192-cbc" => cbc!(aes::Aes192),
        "aes256-cbc" => cbc!(aes::Aes256),
        _ => return Err(E_BROKEN.into()),
    }
    Ok(())
}

// --- PEM: PKCS#1 (RSA), SEC1 (EC), PKCS#8 (także zaszyfrowany) i stary format OpenSSL z DEK-Info
fn load_pem(text: &str, passphrase: &str) -> R<Private> {
    let (headers, der) = pem_body(text);
    let der = Zeroizing::new(der);
    let label = text.lines().find(|l| l.starts_with("-----BEGIN ")).unwrap_or("").to_string();
    if label.contains("ENCRYPTED PRIVATE KEY") {
        if passphrase.is_empty() {
            return Err(E_NEEDS_PW.into());
        }
        let info = pkcs8::EncryptedPrivateKeyInfo::try_from(der.as_slice()).map_err(|_| E_BROKEN.to_string())?;
        let doc = info.decrypt(passphrase.as_bytes()).map_err(|_| E_WRONG_PW.to_string())?;
        return pkcs8_key(doc.as_bytes());
    }
    let mut der = der;
    if let Some((_, dek)) = headers.iter().find(|(k, _)| k == "DEK-Info") {
        if passphrase.is_empty() {
            return Err(E_NEEDS_PW.into());
        }
        der = Zeroizing::new(legacy_decrypt(dek, passphrase, &der)?);
    }
    let wrong = |encrypted: bool| if encrypted { E_WRONG_PW.to_string() } else { E_BROKEN.to_string() };
    let encrypted = headers.iter().any(|(k, _)| k == "DEK-Info");
    if label.contains("RSA PRIVATE KEY") {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        return rsa::RsaPrivateKey::from_pkcs1_der(&der).map(|k| Private::Rsa(Box::new(k))).map_err(|_| wrong(encrypted));
    }
    if label.contains("EC PRIVATE KEY") {
        return p256::SecretKey::from_sec1_der(&der)
            .map(Private::P256)
            .or_else(|_| p384::SecretKey::from_sec1_der(&der).map(Private::P384))
            .or_else(|_| p521::SecretKey::from_sec1_der(&der).map(Private::P521))
            .map_err(|_| if encrypted { E_WRONG_PW.to_string() } else { E_CURVE.to_string() });
    }
    pkcs8_key(&der)
}

fn pkcs8_key(der: &[u8]) -> R<Private> {
    use pkcs8::DecodePrivateKey;
    if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
        return Ok(Private::Rsa(Box::new(k)));
    }
    if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
        return Ok(Private::Ed25519(k));
    }
    if let Ok(k) = p256::SecretKey::from_pkcs8_der(der) {
        return Ok(Private::P256(k));
    }
    if let Ok(k) = p384::SecretKey::from_pkcs8_der(der) {
        return Ok(Private::P384(k));
    }
    if let Ok(k) = p521::SecretKey::from_pkcs8_der(der) {
        return Ok(Private::P521(k));
    }
    Err(E_KIND.into())
}

/// Stary format OpenSSL („Proc-Type: 4,ENCRYPTED”): klucz = EVP_BytesToKey(MD5, hasło, sól = 8 bajtów IV).
fn legacy_decrypt(dek: &str, passphrase: &str, data: &[u8]) -> R<Vec<u8>> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    let (alg, iv_hex) = dek.split_once(',').ok_or(E_BROKEN)?;
    let key_len = match alg.trim() {
        "AES-128-CBC" => 16,
        "AES-192-CBC" => 24,
        "AES-256-CBC" => 32,
        _ => return Err("Nieobsługiwane szyfrowanie klucza PEM – zapisz klucz ponownie (ssh-keygen -p).".into()),
    };
    let iv: Vec<u8> = (0..iv_hex.trim().len() / 2).filter_map(|i| u8::from_str_radix(&iv_hex.trim()[i * 2..i * 2 + 2], 16).ok()).collect();
    if iv.len() != 16 {
        return Err(E_BROKEN.into());
    }
    let mut key = Zeroizing::new(Vec::new());
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut h = md5::Md5::new();
        h.update(&prev);
        h.update(passphrase.as_bytes());
        h.update(&iv[..8]);
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    let mut buf = data.to_vec();
    let bad = |_| E_WRONG_PW.to_string();
    let n = match key_len {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv).map_err(|_| E_BROKEN.to_string())?.decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf).map_err(bad)?.len(),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(&key, &iv).map_err(|_| E_BROKEN.to_string())?.decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf).map_err(bad)?.len(),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv).map_err(|_| E_BROKEN.to_string())?.decrypt_padded_mut::<aes::cipher::block_padding::Pkcs7>(&mut buf).map_err(bad)?.len(),
    };
    buf.truncate(n);
    Ok(buf)
}

// --- PuTTY .ppk (wersje 2 i 3)
struct Ppk {
    version: u32,
    algorithm: String,
    fields: std::collections::HashMap<String, String>,
    public: Vec<u8>,
    private: Vec<u8>,
}

fn ppk_fields(text: &str) -> R<Ppk> {
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut out = Ppk { version: 0, algorithm: String::new(), fields: Default::default(), public: vec![], private: vec![] };
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        if line.trim().is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(E_PPK)?;
        let value = value.trim();
        if let Some(v) = name.strip_prefix("PuTTY-User-Key-File-") {
            out.version = v.parse().map_err(|_| E_PPK)?;
            out.algorithm = value.to_string();
        } else if name == "Public-Lines" || name == "Private-Lines" {
            let count: usize = value.parse().map_err(|_| E_PPK)?;
            if count > 400 || i + count > lines.len() {
                return Err(E_PPK.into());
            }
            let data = STANDARD.decode(lines[i..i + count].concat()).map_err(|_| E_PPK)?;
            i += count;
            if name == "Public-Lines" { out.public = data } else { out.private = data }
        } else {
            out.fields.insert(name.to_string(), value.to_string());
        }
    }
    if out.version != 2 && out.version != 3 {
        return Err("Nieobsługiwana wersja pliku klucza PuTTY.".into());
    }
    Ok(out)
}

fn load_ppk(text: &str, passphrase: &str) -> R<(Private, String)> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    let f = ppk_fields(text)?;
    let get = |k: &str| f.fields.get(k).map(String::as_str).unwrap_or("");
    let (encryption, comment) = (get("Encryption").to_string(), get("Comment").to_string());
    if encryption != "none" && encryption != "aes256-cbc" {
        return Err("Nieobsługiwane szyfrowanie pliku klucza PuTTY.".into());
    }
    let encrypted = encryption == "aes256-cbc";
    if encrypted && passphrase.is_empty() {
        return Err(E_NEEDS_PW.into());
    }
    let pw = if encrypted { passphrase.as_bytes() } else { b"" };
    let mut private = Zeroizing::new(f.private.clone());
    let (cipher_key, iv, mac_key): (Zeroizing<Vec<u8>>, Vec<u8>, Zeroizing<Vec<u8>>);
    if f.version == 3 {
        if encrypted {
            let alg = match get("Key-Derivation") {
                "Argon2id" => argon2::Algorithm::Argon2id,
                "Argon2i" => argon2::Algorithm::Argon2i,
                "Argon2d" => argon2::Algorithm::Argon2d,
                _ => return Err("Nieobsługiwane szyfrowanie pliku klucza PuTTY.".into()),
            };
            let num = |k: &str| get(k).parse::<u32>().map_err(|_| E_PPK.to_string());
            let (memory, passes, par) = (num("Argon2-Memory")?, num("Argon2-Passes")?, num("Argon2-Parallelism")?);
            if memory > 1024 * 1024 || passes > 1000 || par > 64 || par == 0 {
                return Err(E_PPK.into());
            }
            let salt_hex = get("Argon2-Salt");
            let salt: Vec<u8> = (0..salt_hex.len() / 2).filter_map(|i| u8::from_str_radix(&salt_hex[i * 2..i * 2 + 2], 16).ok()).collect();
            let params = argon2::Params::new(memory, passes, par, Some(80)).map_err(|_| E_PPK.to_string())?;
            let mut material = Zeroizing::new(vec![0u8; 80]);
            argon2::Argon2::new(alg, argon2::Version::V0x13, params).hash_password_into(pw, &salt, &mut material).map_err(|_| E_PPK.to_string())?;
            cipher_key = Zeroizing::new(material[..32].to_vec());
            iv = material[32..48].to_vec();
            mac_key = Zeroizing::new(material[48..].to_vec());
        } else {
            (cipher_key, iv, mac_key) = (Zeroizing::new(vec![]), vec![], Zeroizing::new(vec![]));
        }
    } else {
        let sha = |prefix: &[u8]| {
            let mut h = sha1::Sha1::new();
            h.update(prefix);
            h.update(pw);
            h.finalize().to_vec()
        };
        cipher_key = Zeroizing::new([sha(&[0, 0, 0, 0]), sha(&[0, 0, 0, 1])].concat()[..32].to_vec());
        iv = vec![0u8; 16];
        mac_key = Zeroizing::new(sha(b"putty-private-key-file-mac-key"));
    }
    if encrypted {
        if private.len() % 16 != 0 {
            return Err(E_PPK.into());
        }
        cbc::Decryptor::<aes::Aes256>::new_from_slices(&cipher_key, &iv)
            .map_err(|_| E_PPK.to_string())?
            .decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut private)
            .map_err(|_| E_PPK.to_string())?;
    }
    let mac_data: Vec<u8> = [f.algorithm.as_bytes(), encryption.as_bytes(), comment.as_bytes(), &f.public, &private].iter().flat_map(|x| ssh_string(x)).collect();
    let expected = if f.version == 3 {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).unwrap();
        m.update(&mac_data);
        m.finalize().into_bytes().to_vec()
    } else {
        let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&mac_key).unwrap();
        m.update(&mac_data);
        m.finalize().into_bytes().to_vec()
    };
    let given = get("Private-MAC").to_lowercase();
    let hex: String = expected.iter().map(|b| format!("{b:02x}")).collect();
    if !bool::from(subtle_eq(hex.as_bytes(), given.as_bytes())) {
        return Err(if encrypted { E_WRONG_PW } else { E_PPK }.into());
    }
    let mut pubr = Reader::new(&f.public);
    let mut privr = Reader::new(&private);
    if pubr.string().map_err(|_| E_PPK)? != f.algorithm.as_bytes() {
        return Err(E_PPK.into());
    }
    let key = match f.algorithm.as_str() {
        "ssh-ed25519" => {
            let seed = privr.string()?;
            Private::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed.try_into().map_err(|_| E_PPK)?))
        }
        "ssh-rsa" => {
            let (e, n) = (pubr.mpint()?, pubr.mpint()?);
            let (d, p, q) = (privr.mpint()?, privr.mpint()?, privr.mpint()?);
            rsa_from(n, e, d, p, q)?
        }
        a if a.starts_with("ecdsa-sha2-") => ec_from_scalar(&a["ecdsa-sha2-".len()..], privr.mpint()?)?,
        _ => return Err(E_KIND.into()),
    };
    Ok((key, comment))
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------------ wpisy sejfu
pub fn field_name(e: &VaultEntry) -> Option<&'static str> {
    std::iter::once(KEY_FIELD).chain(KEY_ALIASES).find(|n| e.custom_fields.get(*n).is_some_and(|v| !v.trim().is_empty()))
}

pub fn entry_key_text(e: &VaultEntry) -> &str {
    field_name(e).and_then(|n| e.custom_fields.get(n)).map(String::as_str).unwrap_or("")
}

pub fn key_from_entry(e: &VaultEntry) -> R<AgentKey> {
    let mut key = load_key(entry_key_text(e), &e.password, "")?;
    if key.comment.is_empty() {
        key.comment = e.title.chars().take(200).collect();
    }
    key.entry_id = e.id.clone();
    key.entry_title = e.title.clone();
    Ok(key)
}

/// Nowy klucz Ed25519 w formacie OpenSSH (bez własnego hasła – chroni go szyfrowanie sejfu).
pub fn generate_ed25519(comment: &str) -> String {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *seed);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = sk.verifying_key().to_bytes();
    let pub_blob = [ssh_string(b"ssh-ed25519"), ssh_string(&public)].concat();
    let check = rand::thread_rng().next_u32().to_be_bytes();
    let comment: String = comment.chars().take(200).collect();
    let mut body = Zeroizing::new(
        [&check[..], &check[..], &ssh_string(b"ssh-ed25519"), &ssh_string(&public), &ssh_string(&[&seed[..], &public[..]].concat()), &ssh_string(comment.as_bytes())].concat(),
    );
    let pad = (8 - body.len() % 8) % 8;
    body.extend((1..=pad as u8).collect::<Vec<_>>());
    let blob = Zeroizing::new(
        [&b"openssh-key-v1\0"[..], &ssh_string(b"none"), &ssh_string(b"none"), &ssh_string(b""), &1u32.to_be_bytes(), &ssh_string(&pub_blob), &ssh_string(&body)].concat(),
    );
    let b64 = Zeroizing::new(STANDARD.encode(&*blob));
    let lines: Vec<&str> = b64.as_bytes().chunks(70).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/ppk/");
    const GOLDEN_ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIDAdJiRkkBM8yC8seTEoAn2PfwbLKrkcahZ0xxPoWICJ";
    const GOLDEN_RSA: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQCBjWQHMpKAQnU3vZZF/iHn4RA867Ox+U03/GOHivW0SgGIQbhKcSSWvTzYOE+GQdtX9T2KJxr76z/lB4nghkcWkpLoQW91gNBfPUagMvaBxKXC8cNqaMm99uw5KpRg8SpTJWxwYPlQtzmyxav0PRFeOMSsiRsnjNuXpolMDSu6vmkkuKrPzvinPZbsXoZeMybcm1gn2Zq+7ik4us0icaGxRJRuF+nVqYagEmO9jmQoytyqoNWzvPYEh/dh85hESwtIKXiaMOjQg52dW5BuELPGV7ZxaKRK7ZnwRGW6CtoGYulo0mJz5IZslDrRK/EK2bSGDbrlAcYaajROB6aBDyaJ";
    const PUTTY_ENCRYPTED: &str = "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: aes256-cbc\nComment: ed25519-key-20200105\nPublic-Lines: 2\nAAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6F\nJH1W\nPrivate-Lines: 1\n4/jKlTgC652oa9HLVGrMjHZw7tj0sKRuZaJPOuLhGTvb25Jzpcqpbi+Uf+y+uo+Z\nPrivate-MAC: 5b1f6f4cc43eb0060d2c3e181bc0129343adba2b\n";

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{FIX}{name}.ppk")).unwrap()
    }

    fn pub_b64(k: &AgentKey) -> String {
        k.public_line().split(' ').nth(1).unwrap().to_string()
    }

    #[test]
    fn ppk_fixtures_match_independent_public_keys() {
        for (name, pw, golden) in [
            ("v2-ed25519-none", "", GOLDEN_ED),
            ("v2-ed25519-aes256-cbc", "123456", GOLDEN_ED),
            ("v3-ed25519-none", "", GOLDEN_ED),
            ("v3-rsa-argon2id-aes256-cbc", "changeit", GOLDEN_RSA),
            ("v3-rsa-argon2i-aes256-cbc", "changeit", GOLDEN_RSA),
            ("v3-rsa-argon2d-aes256-cbc", "changeit", GOLDEN_RSA),
        ] {
            let k = load_key(&fixture(name), pw, "").unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(pub_b64(&k), golden, "{name}");
        }
        assert!(load_key(&fixture("v3-ecdsa-none"), "", "").unwrap().algorithm().starts_with("ecdsa-sha2-"));
    }

    #[test]
    fn ppk_wrong_missing_passphrase_and_tamper() {
        for name in ["v2-ed25519-aes256-cbc", "v3-rsa-argon2id-aes256-cbc"] {
            assert!(load_key(&fixture(name), "zle", "").err().unwrap().contains("Złe hasło"));
            assert!(load_key(&fixture(name), "", "").err().unwrap().contains("zabezpieczony hasłem"));
        }
        let t = fixture("v3-ed25519-none").replace("Comment: root@sshj", "Comment: ktos@inny");
        assert!(load_key(&t, "", "").err().unwrap().contains("Uszkodzony"));
    }

    #[test]
    fn putty_official_vector() {
        let k = load_key(PUTTY_ENCRYPTED, "test-passphrase", "").unwrap();
        assert_eq!(k.comment, "ed25519-key-20200105");
        let hex: String = k.public_blob().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0000000b7373682d65643235353139000000207242b33387688f57ff218bb639f6d9fd213ba54f3100d5b5cb64ca6e85247d56");
    }

    #[test]
    fn short_rsa_public_and_garbage_rejected() {
        assert!(load_key(&fixture("v2-rsa-none"), "", "").err().unwrap().contains("2048"));
        assert!(load_key(&format!("ssh-ed25519 {GOLDEN_ED} x"), "", "").err().unwrap().contains("PUBLICZNY"));
        assert!(load_key("cokolwiek", "", "").is_err());
    }

    #[test]
    fn generated_key_round_trip_with_comment() {
        let text = generate_ed25519("jan@firma");
        let k = load_key(&text, "haslo-do-serwera", "").unwrap();
        assert_eq!(k.comment, "jan@firma");
        assert!(k.public_line().starts_with("ssh-ed25519 ") && k.public_line().ends_with(" jan@firma"));
        assert!(k.fingerprint().starts_with("SHA256:"));
        let sig = k.sign(b"dane", 0);
        let mut r = Reader::new(&sig);
        assert_eq!(r.string().unwrap(), b"ssh-ed25519");
        let s: [u8; 64] = r.string().unwrap().try_into().unwrap();
        let Private::Ed25519(sk) = &k.private else { panic!() };
        use ed25519_dalek::Verifier;
        sk.verifying_key().verify(b"dane", &ed25519_dalek::Signature::from_bytes(&s)).unwrap();
    }
}
