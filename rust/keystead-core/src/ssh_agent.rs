//! Protokół agenta SSH (OpenSSH PROTOCOL.agent) – port `SshAgent` z `core/ssh_agent.py`, niezależny od kanału.
//!
//! Agent tylko podaje listę kluczy publicznych i podpisuje – nie da się przez niego dodać, usunąć ani odczytać
//! klucza. Każdy podpis przechodzi przez `on_use` (powiadomienie albo pytanie o zgodę); wyłączony agent
//! (zablokowany sejf) odmawia wszystkiego. Kanały Windows (potok OpenSSH i okno Pageanta) są w aplikacji.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::ssh_keys::{ssh_string, AgentKey, Reader};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const MAX_MESSAGE: usize = 256 * 1024;
pub const PAGEANT_MAX_MESSAGE: usize = 8192;
pub const PAGEANT_COPYDATA_ID: usize = 0x804E_50BA;
pub const OPENSSH_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
pub const PAGEANT_CLASS: &str = "Pageant";

pub const FAILURE: [u8; 1] = [SSH_AGENT_FAILURE];

pub type KeysFn = dyn Fn() -> Vec<Arc<AgentKey>> + Send + Sync;
pub type UseFn = dyn Fn(&AgentKey, &str) -> bool + Send + Sync;

pub struct SshAgent {
    keys: Box<KeysFn>,
    on_use: Box<UseFn>,
    pub enabled: AtomicBool,
}

impl SshAgent {
    /// `keys` – aktualne klucze (pusta lista = sejf zablokowany); `on_use(klucz, program)` – zgoda na podpis
    /// (może czekać na odpowiedź użytkownika).
    pub fn new(keys: Box<KeysFn>, on_use: Box<UseFn>) -> Self {
        SshAgent { keys, on_use, enabled: AtomicBool::new(true) }
    }

    pub fn handle(&self, message: &[u8], client: &str) -> Vec<u8> {
        if !self.enabled.load(Ordering::SeqCst) || message.is_empty() {
            return FAILURE.to_vec();
        }
        self.reply(message, client).unwrap_or_else(|| FAILURE.to_vec())
    }

    fn reply(&self, message: &[u8], client: &str) -> Option<Vec<u8>> {
        let mut r = Reader::new(&message[1..]);
        match message[0] {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let keys = (self.keys)();
                let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
                out.extend((keys.len() as u32).to_be_bytes());
                for k in &keys {
                    out.extend(ssh_string(&k.public_blob()));
                    out.extend(ssh_string(k.comment.as_bytes()));
                }
                Some(out)
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let blob = r.string().ok()?;
                let data = r.string().ok()?;
                let flags = r.u32().ok()?;
                let key = (self.keys)().into_iter().find(|k| k.public_blob() == blob)?;
                if !(self.on_use)(&key, client) || !self.enabled.load(Ordering::SeqCst) {
                    return None;
                }
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                out.extend(ssh_string(&key.sign(data, flags)));
                Some(out)
            }
            _ => None, // dodawanie/usuwanie kluczy, blokada agenta, rozszerzenia – nieobsługiwane celowo
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_keys::{generate_ed25519, load_key, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};
    use std::sync::Mutex;

    struct Fixture {
        agent: SshAgent,
        key: Arc<AgentKey>,
        used: Arc<Mutex<Vec<String>>>,
        allow: Arc<AtomicBool>,
    }

    fn fixture() -> Fixture {
        let key = Arc::new(load_key(&generate_ed25519("test"), "", "").unwrap());
        let used = Arc::new(Mutex::new(Vec::new()));
        let allow = Arc::new(AtomicBool::new(true));
        let (k, u, a) = (key.clone(), used.clone(), allow.clone());
        let agent = SshAgent::new(
            Box::new(move || vec![k.clone()]),
            Box::new(move |_key, client| {
                u.lock().unwrap().push(client.to_string());
                a.load(Ordering::SeqCst)
            }),
        );
        Fixture { agent, key, used, allow }
    }

    fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        [vec![SSH_AGENTC_SIGN_REQUEST], ssh_string(blob), ssh_string(data), flags.to_be_bytes().to_vec()].concat()
    }

    #[test]
    fn identities() {
        let f = fixture();
        let reply = f.agent.handle(&[SSH_AGENTC_REQUEST_IDENTITIES], "");
        assert_eq!(reply[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut r = Reader::new(&reply[1..]);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.string().unwrap(), f.key.public_blob());
        assert_eq!(r.string().unwrap(), b"test");
    }

    #[test]
    fn sign_verifies() {
        use ed25519_dalek::Verifier;
        let f = fixture();
        let reply = f.agent.handle(&sign_request(&f.key.public_blob(), b"dane", 0), "ssh.exe");
        assert_eq!(reply[0], SSH_AGENT_SIGN_RESPONSE);
        let mut outer = Reader::new(&reply[1..]);
        let mut sig = Reader::new(outer.string().unwrap());
        assert_eq!(sig.string().unwrap(), b"ssh-ed25519");
        let raw: [u8; 64] = sig.string().unwrap().try_into().unwrap();
        let blob = f.key.public_blob();
        let mut blob_r = Reader::new(&blob);
        assert_eq!(blob_r.string().unwrap(), b"ssh-ed25519");
        let public: [u8; 32] = blob_r.string().unwrap().try_into().unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap().verify(b"dane", &ed25519_dalek::Signature::from_bytes(&raw)).unwrap();
        assert_eq!(*f.used.lock().unwrap(), vec!["ssh.exe".to_string()]);
    }

    #[test]
    fn refusals() {
        let f = fixture();
        f.allow.store(false, Ordering::SeqCst);
        assert_eq!(f.agent.handle(&sign_request(&f.key.public_blob(), b"x", 0), ""), FAILURE); // użytkownik odmówił
        f.allow.store(true, Ordering::SeqCst);
        let other = load_key(&generate_ed25519("inny"), "", "").unwrap().public_blob();
        assert_eq!(f.agent.handle(&sign_request(&other, b"x", 0), ""), FAILURE); // nieznany klucz
        for msg in [vec![17u8], vec![18], vec![19], vec![22], vec![27], vec![SSH_AGENTC_SIGN_REQUEST, 0, 0], vec![]] {
            assert_eq!(f.agent.handle(&msg, ""), FAILURE, "{msg:?}"); // add/remove/lock/rozszerzenia/śmieci
        }
        f.agent.enabled.store(false, Ordering::SeqCst);
        assert_eq!(f.agent.handle(&[SSH_AGENTC_REQUEST_IDENTITIES], ""), FAILURE);
    }

    #[test]
    fn rsa_sha2_flags() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/ppk/v3-rsa-argon2id-aes256-cbc.ppk")).unwrap();
        let rsa = load_key(&text, "changeit", "").unwrap();
        for (flags, name) in [(0, &b"ssh-rsa"[..]), (SSH_AGENT_RSA_SHA2_256, b"rsa-sha2-256"), (SSH_AGENT_RSA_SHA2_512, b"rsa-sha2-512")] {
            assert_eq!(Reader::new(&rsa.sign(b"x", flags)).string().unwrap(), name);
        }
    }
}
