//! Argon2id + AES-256-GCM oraz format pliku v1.
//!
//! Układ v1: `SECVAULT` | wersja=1 (1 B) | t, m, p (3 × u32 BE) | sól (32 B) | nonce (12 B) | szyfrogram+tag.
//! Wszystko przed szyfrogramem to AAD, więc podmiana parametrów Argon2 psuje tag.

use crate::error::{self, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"SECVAULT";
pub const VERSION_V1: u8 = 1;
pub const VERSION_V2: u8 = 2;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

pub const MIN_TIME_COST: u32 = 2;
pub const MAX_TIME_COST: u32 = 64;
pub const MIN_MEMORY_COST: u32 = 19456;
pub const MAX_MEMORY_COST: u32 = 4 * 1024 * 1024;
pub const MAX_PARALLELISM: u32 = 64;

/// Parametry Argon2id: iteracje, pamięć w KiB, wątki.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub t: u32,
    pub m: u32,
    pub p: u32,
}

impl KdfParams {
    /// Domyślne od wersji 2.3: 3 iteracje, 256 MB, 4 wątki.
    pub const DEFAULT: KdfParams = KdfParams { t: 3, m: 262_144, p: 4 };

    /// Zakres dopuszczalny przy odczycie z pliku (ochrona przed DoS i osłabionym KDF).
    pub fn is_allowed(&self) -> bool {
        (MIN_TIME_COST..=MAX_TIME_COST).contains(&self.t)
            && (MIN_MEMORY_COST..=MAX_MEMORY_COST).contains(&self.m)
            && (1..=MAX_PARALLELISM).contains(&self.p)
    }
}

pub type Key = Zeroizing<[u8; KEY_LEN]>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Klucz 256-bit z hasła (UTF-8), opcjonalnie połączonego z SHA-256 pliku-klucza.
/// Pusty plik-klucz jest pomijany (jak `if keyfile_bytes:` w wersji 2.x).
pub fn derive_key(password: &str, salt: &[u8], keyfile: Option<&[u8]>, params: KdfParams) -> Result<Key> {
    let mut secret = Zeroizing::new(password.as_bytes().to_vec());
    if let Some(kf) = keyfile.filter(|k| !k.is_empty()) {
        secret.extend_from_slice(&sha256(kf));
    }
    argon2_raw(&secret, salt, params)
}

pub(crate) fn argon2_raw(secret: &[u8], salt: &[u8], params: KdfParams) -> Result<Key> {
    let p = Params::new(params.m, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| error::header("Nieprawidłowe parametry Argon2."))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(secret, salt, out.as_mut())
        .map_err(|_| error::crypto("Błąd Argon2id."))?;
    Ok(out)
}

pub fn aes_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| error::crypto("Nieprawidłowy klucz."))?
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| error::crypto("Błąd szyfrowania."))
}

/// `None`, gdy tag się nie zgadza (złe hasło albo zmodyfikowane dane).
pub fn aes_decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if nonce.len() != NONCE_LEN {
        return None;
    }
    Aes256Gcm::new_from_slice(key).ok()?.decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad }).ok()
}

/// Wersja formatu z nagłówka (1, 2) albo 0, gdy to nie jest plik sejfu.
pub fn blob_version(blob: &[u8]) -> u8 {
    if blob.len() > MAGIC.len() && &blob[..MAGIC.len()] == MAGIC {
        blob[MAGIC.len()]
    } else {
        0
    }
}

pub fn encrypt_v1(plaintext: &[u8], password: &str, keyfile: Option<&[u8]>, params: KdfParams) -> Result<Vec<u8>> {
    let salt: [u8; SALT_LEN] = random_bytes();
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let key = derive_key(password, &salt, keyfile, params)?;
    let mut out = Vec::with_capacity(plaintext.len() + 80);
    out.extend_from_slice(MAGIC);
    out.push(VERSION_V1);
    for v in [params.t, params.m, params.p] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let ct = aes_encrypt(key.as_ref(), &nonce, plaintext, &out)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_v1(blob: &[u8], password: &str, keyfile: Option<&[u8]>) -> Result<Vec<u8>> {
    let min = MAGIC.len() + 13 + SALT_LEN + NONCE_LEN;
    if blob.len() < min + TAG_LEN {
        return Err(error::header("Plik jest za mały lub uszkodzony."));
    }
    if &blob[..MAGIC.len()] != MAGIC {
        return Err(error::header("Nieprawidłowy nagłówek pliku sejfu (brak podpisu SECVAULT)."));
    }
    let o = MAGIC.len();
    let version = blob[o];
    if version != VERSION_V1 {
        return Err(error::Error::InvalidHeader(format!("Nieobsługiwana wersja sejfu: {version}")));
    }
    let u32_at = |i: usize| u32::from_be_bytes(blob[i..i + 4].try_into().unwrap());
    let params = KdfParams { t: u32_at(o + 1), m: u32_at(o + 5), p: u32_at(o + 9) };
    if !params.is_allowed() {
        return Err(error::Error::InvalidHeader(format!(
            "Nieprawidłowe parametry Argon2 w nagłówku (t={}, m={} KiB, p={}). Plik jest uszkodzony lub został zmodyfikowany.",
            params.t, params.m, params.p
        )));
    }
    let salt = &blob[o + 13..o + 13 + SALT_LEN];
    let nonce = &blob[o + 13 + SALT_LEN..min];
    let key = derive_key(password, salt, keyfile, params)?;
    aes_decrypt(key.as_ref(), nonce, &blob[min..], &blob[..min])
        .ok_or_else(|| error::password("Nieprawidłowe hasło główne (bądź klucz) lub plik został uszkodzony."))
}
