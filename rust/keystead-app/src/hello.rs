//! Windows Hello (odcisk palca / twarz / PIN) jako dostawca podpisu dla szybkiego odblokowania.
//! Klucz „KeyStead Manager” żyje w TPM i jest wspólny z aplikacją 2.x – zapis działa w obu wersjach.

use keystead_core::quick_unlock::{HelloProvider, QuickUnlockError, KEY_NAME};

pub struct WindowsHello;

fn fail(msg: &str) -> QuickUnlockError {
    QuickUnlockError::Unavailable(msg.into())
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::core::{Array, HSTRING};
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;

    fn check(status: KeyCredentialStatus) -> Result<(), QuickUnlockError> {
        match status {
            KeyCredentialStatus::Success => Ok(()),
            KeyCredentialStatus::UserCanceled => Err(fail("Anulowano potwierdzenie Windows Hello.")),
            KeyCredentialStatus::UserPrefersPassword => Err(fail("Wybrano logowanie hasłem.")),
            KeyCredentialStatus::NotFound => Err(fail("Klucz Windows Hello nie istnieje – włącz szybkie odblokowanie ponownie.")),
            KeyCredentialStatus::SecurityDeviceLocked => {
                Err(fail("Windows Hello jest tymczasowo zablokowane (zbyt wiele prób). Użyj hasła."))
            }
            _ => Err(fail("Windows Hello jest niedostępne – użyj hasła głównego.")),
        }
    }

    fn winerr(e: windows::core::Error) -> QuickUnlockError {
        QuickUnlockError::Unavailable(format!("Windows Hello zgłosiło błąd: {}", e.message()))
    }

    pub fn is_available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }

    pub fn sign(challenge: &[u8], create: bool) -> Result<Vec<u8>, QuickUnlockError> {
        let name = HSTRING::from(KEY_NAME);
        let mut result = KeyCredentialManager::OpenAsync(&name).and_then(|op| op.join()).map_err(winerr)?;
        if result.Status().map_err(winerr)? == KeyCredentialStatus::NotFound && create {
            result = KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists)
                .and_then(|op| op.join())
                .map_err(winerr)?;
        }
        check(result.Status().map_err(winerr)?)?;
        let credential = result.Credential().map_err(winerr)?;
        let buffer = CryptographicBuffer::CreateFromByteArray(challenge).map_err(winerr)?;
        let op = credential.RequestSignAsync(&buffer).and_then(|op| op.join()).map_err(winerr)?;
        check(op.Status().map_err(winerr)?)?;
        let mut out = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&op.Result().map_err(winerr)?, &mut out).map_err(winerr)?;
        Ok(out.to_vec())
    }

    pub fn delete_key() {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(KEY_NAME)).and_then(|op| op.join());
    }
}

impl HelloProvider for WindowsHello {
    fn is_available(&self) -> bool {
        #[cfg(windows)]
        return imp::is_available();
        #[cfg(not(windows))]
        false
    }

    fn sign(&self, challenge: &[u8], create: bool) -> Result<Vec<u8>, QuickUnlockError> {
        #[cfg(windows)]
        return imp::sign(challenge, create);
        #[cfg(not(windows))]
        {
            let _ = (challenge, create);
            Err(fail("Windows Hello jest dostępne tylko w systemie Windows."))
        }
    }

    fn delete_key(&self) {
        #[cfg(windows)]
        imp::delete_key();
    }
}
