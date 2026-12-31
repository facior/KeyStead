//! Zapis i odczyt pliku sejfu: zapis atomowy (plik tymczasowy + fsync + podmiana).

use crate::crypto::{self, KdfParams};
use crate::error::{Error, Result};
use crate::keyring::{self, YubiKey};
use crate::vault::Vault;
use std::fs;
use std::io::Write;
use std::path::Path;

pub const VAULT_FILE_EXTENSION: &str = ".vault";

/// Szyfruje sejf (v2, gdy ma pęk kluczy; inaczej v1) i zapisuje atomowo. Zwraca (rozmiar, sha256 hex).
pub fn save_vault(
    vault: &mut Vault,
    path: &Path,
    password: &str,
    keyfile: Option<&[u8]>,
    yk: &mut dyn YubiKey,
    params: KdfParams,
) -> Result<(usize, String)> {
    let json = vault.to_json();
    let blob = keyring::seal(json.as_bytes(), password, keyfile, vault.keyring.as_mut(), yk, params)?;
    write_encrypted_file(path, &blob)?;
    Ok((blob.len(), crypto::sha256_hex(&blob)))
}

pub fn write_encrypted_file(path: &Path, blob: &[u8]) -> Result<()> {
    let abs = std::path::absolute(path)?;
    if let Some(dir) = abs.parent() {
        fs::create_dir_all(dir)?;
    }
    let suffix: [u8; 4] = crypto::random_bytes();
    let tmp = abs.with_file_name(format!(
        "{}.tmp_{}_{}",
        abs.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        std::process::id(),
        suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &abs)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

/// Odszyfrowuje sejf z bajtów (np. pobranych z serwera synchronizacji).
pub fn vault_from_blob(blob: &[u8], password: &str, keyfile: Option<&[u8]>, yk: &mut dyn YubiKey) -> Result<Vault> {
    let (plain, ring) = keyring::unseal(blob, password, keyfile, yk)?;
    let text = String::from_utf8(plain).map_err(|_| Error::InvalidPassword("Uszkodzona treść sejfu.".into()))?;
    let mut vault = Vault::from_json(&text)?;
    vault.keyring = ring;
    Ok(vault)
}

pub fn load_vault(path: &Path, password: &str, keyfile: Option<&[u8]>, yk: &mut dyn YubiKey) -> Result<Vault> {
    if !path.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Plik sejfu nie istnieje: {}", path.display()),
        )));
    }
    vault_from_blob(&fs::read(path)?, password, keyfile, yk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::{Keyring, NoYubiKey};
    use crate::vault::VaultEntry;

    const FAST: KdfParams = KdfParams { t: 2, m: 19456, p: 1 };

    #[test]
    fn save_then_load_v1_and_v2_and_leave_no_temp_files() {
        let dir = std::env::temp_dir().join(format!("ks-storage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("sejf.vault");
        let mut v = Vault::default();
        v.add_entry(VaultEntry::new("Bank"));
        save_vault(&mut v, &path, "pw", None, &mut NoYubiKey, FAST).unwrap();
        assert_eq!(crypto::blob_version(&fs::read(&path).unwrap()), 1);
        v.keyring = Some(Keyring::new("pw", None, FAST).unwrap());
        save_vault(&mut v, &path, "pw", None, &mut NoYubiKey, FAST).unwrap();
        assert_eq!(crypto::blob_version(&fs::read(&path).unwrap()), 2);
        let loaded = load_vault(&path, "pw", None, &mut NoYubiKey).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.keyring.is_some());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}
