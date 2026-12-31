//! Zgodność z aplikacją KeyStead 2.x (Python): pliki z `tests/vectors` wygenerował `rust/tools/make_vectors.py`.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use keystead_core::crypto::{self, KdfParams};
use keystead_core::error::Error;
use keystead_core::keyring::{self, NoYubiKey, YubiKey};
use keystead_core::org;
use keystead_core::recovery;
use keystead_core::vault::Vault;
use serde_json::Value;
use std::path::PathBuf;

const FAST: KdfParams = KdfParams { t: 2, m: 19456, p: 1 };

fn vec_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors").join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(vec_path(name)).unwrap()
}

fn meta() -> Value {
    serde_json::from_slice(&read("meta.json")).unwrap()
}

fn meta_str(key: &str) -> String {
    meta()[key].as_str().unwrap().to_string()
}

fn meta_b64(key: &str) -> Vec<u8> {
    B64.decode(meta_str(key)).unwrap()
}

struct FixedYubiKey {
    response: Vec<u8>,
    calls: usize,
}

impl YubiKey for FixedYubiKey {
    fn respond(&mut self, challenge: &[u8], slot: u8) -> Result<Vec<u8>, Error> {
        assert_eq!(challenge, meta_b64("yk_challenge_b64").as_slice());
        assert_eq!(slot, 2);
        self.calls += 1;
        Ok(self.response.clone())
    }
}

#[test]
fn derive_key_matches_python() {
    let key = crypto::derive_key(&meta_str("password"), &[0u8; 32], Some(&meta_b64("keyfile_b64")), FAST).unwrap();
    assert_eq!(hex(key.as_ref()), meta_str("derive_key_hex"));
}

#[test]
fn org_key_id_matches_python() {
    assert_eq!(org::org_key_id(&[0u8; 32]), meta_str("org_key_id_zero"));
}

#[test]
fn recovery_code_normalization_matches_python() {
    assert_eq!(recovery::normalize_recovery_code("abcd-01io-xyz9 8"), meta_str("normalized_recovery"));
}

#[test]
fn opens_python_v1_vault() {
    let plain = crypto::decrypt_v1(&read("v1.vault"), &meta_str("password"), None).unwrap();
    assert_eq!(plain, read("plaintext.json"));
}

#[test]
fn opens_python_v1_vault_with_keyfile_and_rejects_without() {
    let blob = read("v1_keyfile.vault");
    let kf = meta_b64("keyfile_b64");
    assert_eq!(crypto::decrypt_v1(&blob, &meta_str("password"), Some(&kf)).unwrap(), read("plaintext.json"));
    assert!(matches!(crypto::decrypt_v1(&blob, &meta_str("password"), None), Err(Error::InvalidPassword(_))));
}

#[test]
fn unseal_v1_returns_no_keyring() {
    let (plain, ring) = keyring::unseal(&read("v1.vault"), &meta_str("password"), None, &mut NoYubiKey).unwrap();
    assert_eq!(plain, read("plaintext.json"));
    assert!(ring.is_none());
}

#[test]
fn opens_python_v2_vault_with_password() {
    let (plain, ring) = keyring::unseal(&read("v2_full.vault"), &meta_str("password"), None, &mut NoYubiKey).unwrap();
    assert_eq!(plain, read("plaintext.json"));
    let ring = ring.unwrap();
    assert!(ring.has_recovery_code());
    assert_eq!(ring.org_key_id().as_deref(), Some(meta_str("org_key_id").as_str()));
}

#[test]
fn wrong_password_is_rejected() {
    let r = keyring::unseal(&read("v2_full.vault"), "zle haslo", None, &mut NoYubiKey);
    assert!(matches!(r, Err(Error::InvalidPassword(_))));
}

#[test]
fn opens_python_v2_vault_with_recovery_code_in_any_case() {
    let code = meta_str("recovery_code").to_lowercase().replace('-', " ");
    let (plain, ring) = keyring::unseal_with_recovery_code(&read("v2_full.vault"), &code).unwrap();
    assert_eq!(plain, read("plaintext.json"));
    assert!(ring.drop_yubikey_on_password_change);
}

#[test]
fn opens_python_v2_vault_with_org_key_file() {
    let key_file: Value = serde_json::from_slice(&read("org_key.json")).unwrap();
    let private = org::load_org_private_key(&key_file, &meta_str("org_passphrase")).unwrap();
    let (plain, _) = keyring::unseal_with_org_key(&read("v2_full.vault"), &private).unwrap();
    assert_eq!(plain, read("plaintext.json"));
    assert!(matches!(org::load_org_private_key(&key_file, "zle-haslo-firmy!"), Err(Error::InvalidPassword(_))));
}

#[test]
fn opens_python_v2_vault_with_keyfile() {
    let kf = meta_b64("keyfile_b64");
    let (plain, _) = keyring::unseal(&read("v2_keyfile.vault"), &meta_str("password"), Some(&kf), &mut NoYubiKey).unwrap();
    assert_eq!(plain, read("plaintext.json"));
}

#[test]
fn opens_python_v2_vault_with_yubikey() {
    let kf = meta_b64("keyfile_b64");
    let mut yk = FixedYubiKey { response: meta_b64("yk_response_b64"), calls: 0 };
    let blob = read("v2_yubikey.vault");
    assert_eq!(keyring::password_yubikey(&blob).unwrap().unwrap().slot, 2);
    let (plain, _) = keyring::unseal(&blob, &meta_str("password"), Some(&kf), &mut yk).unwrap();
    assert_eq!(plain, read("plaintext.json"));
    assert_eq!(yk.calls, 1);
    assert!(matches!(keyring::unseal(&blob, &meta_str("password"), Some(&kf), &mut NoYubiKey),
                     Err(Error::YubiKeyRequired(_))));
}

#[test]
fn reseal_after_open_keeps_all_slots_and_reopens() {
    let pw = meta_str("password");
    let (plain, ring) = keyring::unseal(&read("v2_full.vault"), &pw, None, &mut NoYubiKey).unwrap();
    let mut ring = ring.unwrap();
    let blob = keyring::seal(&plain, &pw, None, Some(&mut ring), &mut NoYubiKey, FAST).unwrap();
    let code = meta_str("recovery_code");
    assert_eq!(keyring::unseal_with_recovery_code(&blob, &code).unwrap().0, plain);
    assert_eq!(keyring::unseal(&blob, &pw, None, &mut NoYubiKey).unwrap().0, plain);
}

#[test]
fn changing_password_through_seal_replaces_the_password_slot() {
    let pw = meta_str("password");
    let (plain, ring) = keyring::unseal(&read("v2_full.vault"), &pw, None, &mut NoYubiKey).unwrap();
    let mut ring = ring.unwrap();
    let blob = keyring::seal(&plain, "nowe haslo", None, Some(&mut ring), &mut NoYubiKey, FAST).unwrap();
    assert!(keyring::unseal(&blob, &pw, None, &mut NoYubiKey).is_err());
    assert_eq!(keyring::unseal(&blob, "nowe haslo", None, &mut NoYubiKey).unwrap().0, plain);
}

#[test]
fn vault_model_roundtrips_python_json_exactly() {
    let text = String::from_utf8(read("plaintext.json")).unwrap();
    let vault = Vault::from_json(&text).unwrap();
    assert_eq!(vault.revision, 7);
    assert_eq!(vault.entries.len(), 1);
    assert_eq!(vault.trash.len(), 1);
    assert_eq!(vault.to_json(), text);
}

#[test]
fn org_public_key_text_is_validated() {
    assert!(org::parse_org_public_key(&meta_str("org_public")).is_ok());
    assert!(org::parse_org_public_key("ksrec1:AAAA").is_err());
    assert!(org::parse_org_public_key("abc").is_err());
}

#[test]
fn crafted_header_with_huge_argon2_memory_is_rejected_before_kdf() {
    let mut blob = read("v1.vault");
    blob[13..17].copy_from_slice(&(8u32 * 1024 * 1024).to_be_bytes()); // m = 8 GiB
    assert!(matches!(crypto::decrypt_v1(&blob, "x", None), Err(Error::InvalidHeader(_))));
}

/// Pliki zapisane przez Rusta otwiera aplikacja w Pythonie. Uruchamiane, gdy ustawiono KEYSTEAD_PY
/// (ścieżka do Pythona z zależnościami aplikacji), np. przez `rust/tools/check_python_reads_rust.ps1`.
#[test]
fn python_opens_vaults_written_by_rust() {
    let Ok(python) = std::env::var("KEYSTEAD_PY") else {
        eprintln!("pominięto: brak KEYSTEAD_PY");
        return;
    };
    let dir = std::env::temp_dir().join(format!("keystead-compat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let plain = read("plaintext.json");
    let pw = meta_str("password");
    let kf = meta_b64("keyfile_b64");
    std::fs::write(dir.join("v1.vault"), crypto::encrypt_v1(&plain, &pw, Some(&kf), FAST).unwrap()).unwrap();
    let mut ring = keyring::Keyring::new(&pw, None, FAST).unwrap();
    let code = ring.add_recovery_code(FAST).unwrap();
    ring.set_org_key(&meta_str("org_public")).unwrap();
    std::fs::write(dir.join("v2.vault"), ring.encrypt(&plain).unwrap()).unwrap();
    std::fs::write(dir.join("code.txt"), &code).unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("tools").join("python_reads_rust.py");
    let out = std::process::Command::new(python).arg(script).arg(&dir).arg(vec_path("")).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn opens_python_attachment() {
    let key = String::from_utf8(read("attachment.key")).unwrap();
    let meta = serde_json::json!({"id": "0123456789abcdef0123456789abcdef", "key": key});
    let plain = keystead_core::attachments::decrypt_attachment(meta.as_object().unwrap(), &read("attachment.bin")).unwrap();
    assert_eq!(plain, b"zgodnosc");
}

#[test]
fn totp_matches_pyotp() {
    assert_eq!(keystead_core::totp::totp_at("JBSWY3DPEHPK3PXP", 1_700_000_000).unwrap(), "324550");
}

/// Token zapisany DPAPI przez aplikację w Pythonie (to samo konto Windows) – ustaw KEYSTEAD_DPAPI_SAMPLE.
#[test]
fn reads_dpapi_secret_written_by_python() {
    let Ok(sample) = std::env::var("KEYSTEAD_DPAPI_SAMPLE") else { return };
    assert_eq!(keystead_core::secret_store::unprotect_secret(&sample).unwrap(), "ks_token_z_pythona");
}
