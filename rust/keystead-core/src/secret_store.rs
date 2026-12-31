//! Ochrona drobnych sekretów zapisywanych poza sejfem (np. tokenu urządzenia).
//! Windows: DPAPI z tym samym dodatkowym kluczem co wersja 2.x – token zapisany przez starą aplikację działa.
//! Inne systemy: prefiks `plain:` (pęk kluczy systemu – do dodania razem z wersją na macOS/Linux).

use crate::b64;
use std::io;

const DPAPI_PREFIX: &str = "dpapi:";
const PLAIN_PREFIX: &str = "plain:";
const KEYRING_PREFIX: &str = "keyring:";
const ENTROPY: &[u8] = b"KeyStead-device-token";

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let mut input = data.to_vec();
    let mut entropy_buf = ENTROPY.to_vec();
    let blob_in = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_mut_ptr() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_buf.len() as u32, pbData: entropy_buf.as_mut_ptr() };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let desc: Vec<u16> = "KeyStead\0".encode_utf16().collect();
    // SAFETY: wszystkie wskaźniki wskazują na bufory żyjące do końca wywołania; wynik zwalnia LocalFree.
    let ok = unsafe {
        if protect {
            CryptProtectData(&blob_in, desc.as_ptr(), &entropy, std::ptr::null(), std::ptr::null(),
                             CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&blob_in, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(),
                               CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DPAPI zwróciło bufor o długości cbData.
    let result = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as _) };
    Ok(result)
}

pub fn protect_secret(value: &str) -> io::Result<String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    #[cfg(windows)]
    {
        Ok(format!("{DPAPI_PREFIX}{}", b64::e(&dpapi(value.as_bytes(), true)?)))
    }
    #[cfg(not(windows))]
    {
        Ok(format!("{PLAIN_PREFIX}{value}"))
    }
}

pub fn unprotect_secret(stored: &str) -> io::Result<String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = stored.strip_prefix(DPAPI_PREFIX) {
        let raw = b64::d(rest).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "base64"))?;
        #[cfg(windows)]
        {
            let plain = dpapi(&raw, false)?;
            return String::from_utf8(plain).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf-8"));
        }
        #[cfg(not(windows))]
        {
            let _ = raw;
            return Err(io::Error::new(io::ErrorKind::Unsupported, "DPAPI tylko w Windows"));
        }
    }
    if stored.starts_with(KEYRING_PREFIX) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Brak sekretu w systemowym pęku kluczy"));
    }
    Ok(stored.strip_prefix(PLAIN_PREFIX).unwrap_or(stored).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_hides_value() {
        let stored = protect_secret("ks_tajny_token").unwrap();
        if cfg!(windows) {
            assert!(!stored.contains("ks_tajny_token"));
        }
        assert_eq!(unprotect_secret(&stored).unwrap(), "ks_tajny_token");
        assert_eq!(unprotect_secret("plain:abc").unwrap(), "abc");
    }
}
