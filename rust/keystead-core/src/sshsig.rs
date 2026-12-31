//! Weryfikacja podpisów SSH (format SSHSIG, `ssh-keygen -Y sign`) – zgodna z `core/sshsig.py` z 2.x.
//!
//! Aplikacja sprawdza nim aktualizacje: plik SHA256SUMS musi być podpisany kluczem Ed25519 wydawcy.
//! Format opisany w OpenSSH PROTOCOL.sshsig.

use crate::i18n;
use base64::Engine;
use sha2::{Digest, Sha256, Sha512};

const MAGIC: &[u8] = b"SSHSIG";
const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const ARMOR_END: &str = "-----END SSH SIGNATURE-----";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SignatureError(pub String);

fn fail<T>(msg: &str) -> Result<T, SignatureError> {
    Err(SignatureError(i18n::t(msg)))
}

fn read_string(buf: &[u8], pos: usize) -> Result<(&[u8], usize), SignatureError> {
    if pos + 4 > buf.len() {
        return fail("Uszkodzony podpis.");
    }
    let len = u32::from_be_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
    let start = pos + 4;
    if len > buf.len() - start {
        return fail("Uszkodzony podpis.");
    }
    Ok((&buf[start..start + len], start + len))
}

fn string(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn b64(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// `ssh-ed25519 AAAA... komentarz` (opcjonalnie poprzedzone nazwą podpisującego) → blob klucza.
pub fn parse_public_key(line: &str) -> Result<Vec<u8>, SignatureError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let Some(idx) = parts.iter().position(|p| *p == "ssh-ed25519") else {
        return fail("Obsługiwane są tylko klucze Ed25519.");
    };
    let Some(blob) = parts.get(idx + 1).and_then(|s| b64(s)) else {
        return fail("Nieprawidłowy klucz publiczny.");
    };
    let (key_type, pos) = read_string(&blob, 0)?;
    let (raw, _) = read_string(&blob, pos)?;
    if key_type != b"ssh-ed25519" || raw.len() != 32 {
        return fail("Nieprawidłowy klucz publiczny.");
    }
    Ok(blob)
}

/// Błąd, jeśli `armored` nie jest poprawnym podpisem `message` zaufanym kluczem w przestrzeni `namespace`.
pub fn verify(public_key_line: &str, message: &[u8], armored: &[u8], namespace: &str) -> Result<(), SignatureError> {
    let trusted = parse_public_key(public_key_line)?;
    let text = String::from_utf8_lossy(armored);
    let text = text.trim();
    if !(text.starts_with(ARMOR_BEGIN) && text.ends_with(ARMOR_END)) || text.len() < ARMOR_BEGIN.len() + ARMOR_END.len() {
        return fail("Nieprawidłowy format podpisu.");
    }
    let body: String = text[ARMOR_BEGIN.len()..text.len() - ARMOR_END.len()].split_whitespace().collect();
    let Some(sig) = b64(&body) else {
        return fail("Nieprawidłowy format podpisu.");
    };
    if sig.len() < 10 || &sig[..6] != MAGIC || u32::from_be_bytes(sig[6..10].try_into().unwrap()) != 1 {
        return fail("Nieobsługiwana wersja podpisu.");
    }
    let (key_blob, pos) = read_string(&sig, 10)?;
    let (sig_namespace, pos) = read_string(&sig, pos)?;
    let (reserved, pos) = read_string(&sig, pos)?;
    let (hash_alg, pos) = read_string(&sig, pos)?;
    let (signature, pos) = read_string(&sig, pos)?;
    if pos != sig.len() {
        return fail("Nadmiarowe dane w podpisie.");
    }
    if key_blob != trusted.as_slice() {
        return fail("Podpis złożony innym kluczem niż klucz wydawcy.");
    }
    if sig_namespace != namespace.as_bytes() {
        return fail("Podpis przeznaczony do innego celu.");
    }
    let digest: Vec<u8> = match hash_alg {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        _ => return fail("Nieobsługiwany algorytm skrótu."),
    };
    let (sig_type, p) = read_string(signature, 0)?;
    let (raw_sig, p) = read_string(signature, p)?;
    if sig_type != b"ssh-ed25519" || raw_sig.len() != 64 || p != signature.len() {
        return fail("Nieobsługiwany typ podpisu.");
    }
    let mut signed = MAGIC.to_vec();
    for part in [sig_namespace, reserved, hash_alg, &digest] {
        signed.extend(string(part));
    }
    let (_, p) = read_string(&trusted, 0)?;
    let (raw_key, _) = read_string(&trusted, p)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(raw_key.try_into().unwrap());
    let signature = ed25519_dalek::Signature::from_bytes(raw_sig.try_into().unwrap());
    match key {
        Ok(k) if k.verify_strict(&signed, &signature).is_ok() => Ok(()),
        _ => fail("Nieprawidłowy podpis."),
    }
}

/// Testowe narzędzia: klucze i podpisy z prawdziwego `ssh-keygen` (jednorazowe klucze, nigdy klucz wydawcy).
#[cfg(any(test, feature = "test-util"))]
pub mod testkit {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    pub fn ssh_keygen() -> Option<PathBuf> {
        let candidates = [PathBuf::from(r"C:\Program Files\Git\usr\bin\ssh-keygen.exe"), PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")];
        candidates.into_iter().find(|p| p.exists())
    }

    /// Tworzy klucz Ed25519 bez hasła w `dir`; zwraca (ścieżka klucza prywatnego, linia klucza publicznego).
    pub fn make_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let path = dir.join(name);
        let ok = Command::new(ssh_keygen().unwrap())
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
        let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        (path, public.trim().to_string())
    }

    pub fn sign(key: &Path, data: &[u8], namespace: &str) -> Vec<u8> {
        let mut child = Command::new(ssh_keygen().unwrap())
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(key)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    }

    pub fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ks-sshsig-{tag}-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use std::sync::OnceLock;

    const NS: &str = "keystead-release";

    struct Keys {
        key: std::path::PathBuf,
        public: String,
        other: std::path::PathBuf,
    }

    fn keys() -> Option<&'static Keys> {
        static KEYS: OnceLock<Option<Keys>> = OnceLock::new();
        KEYS.get_or_init(|| {
            ssh_keygen()?;
            let dir = temp_dir("keys");
            let (key, public) = make_key(&dir, "k");
            let (other, _) = make_key(&dir, "other");
            Some(Keys { key, public, other })
        })
        .as_ref()
    }

    #[test]
    fn valid_signature_and_allowed_signers_format() {
        let Some(k) = keys() else { return eprintln!("brak ssh-keygen") };
        verify(&k.public, b"hello", &sign(&k.key, b"hello", NS), NS).unwrap();
        verify(&format!("keystead-release {}", k.public), b"", &sign(&k.key, b"", NS), NS).unwrap();
    }

    #[test]
    fn rejections() {
        let Some(k) = keys() else { return };
        let good = sign(&k.key, b"hello", NS);
        let cases: Vec<(&str, &[u8], Vec<u8>)> = vec![
            ("zmieniona treść", b"hellO", good.clone()),
            ("inny cel", b"hello", sign(&k.key, b"hello", "file")),
            ("inny klucz", b"hello", sign(&k.other, b"hello", NS)),
            ("śmieci", b"hello", b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----".to_vec()),
            ("brak opakowania", b"hello", b"xyz".to_vec()),
            ("same znaczniki", b"hello", b"-----BEGIN SSH SIGNATURE----------END SSH SIGNATURE-----".to_vec()),
        ];
        for (label, msg, sig) in cases {
            assert!(verify(&k.public, msg, &sig, NS).is_err(), "{label}");
        }
    }

    #[test]
    fn trailing_data_rejected() {
        let Some(k) = keys() else { return };
        let armored = String::from_utf8(sign(&k.key, b"hello", NS)).unwrap();
        let lines: Vec<&str> = armored.lines().collect();
        let mut blob = b64(&lines[1..lines.len() - 1].concat()).unwrap();
        blob.extend_from_slice(b"\x00\x00\x00\x01X");
        let bad = format!("{ARMOR_BEGIN}\n{}\n{ARMOR_END}\n", base64::engine::general_purpose::STANDARD.encode(blob));
        assert!(verify(&k.public, b"hello", bad.as_bytes(), NS).is_err());
    }

    #[test]
    fn bit_flip_in_signature_rejected() {
        let Some(k) = keys() else { return };
        let sig = sign(&k.key, b"hello", NS);
        let mut lines: Vec<Vec<u8>> = sig.split(|b| *b == b'\n').map(|l| l.to_vec()).collect();
        let c = &mut lines[3][10];
        *c = if *c != b'A' { b'A' } else { b'B' };
        assert!(verify(&k.public, b"hello", &lines.join(&b'\n'), NS).is_err());
    }

    #[test]
    fn public_key_parsing() {
        assert!(parse_public_key(crate::app_update::RELEASE_PUBLIC_KEY).is_ok());
        assert!(parse_public_key("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ").is_err());
        assert!(parse_public_key("ssh-ed25519 !!!").is_err());
        assert!(parse_public_key("ssh-ed25519").is_err());
    }
}
