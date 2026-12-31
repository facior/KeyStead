//! Scenariusze sesji synchronizacji przeniesione z tests/test_sync.py i tests/test_sync_rollback.py,
//! na serwerze w pamięci (FakeServer) zamiast prawdziwego KeyStead Server.

use keystead_core::crypto::{encrypt_v1, KdfParams};
use keystead_core::vault::{Vault, VaultEntry};
use keystead_sync::client::{check_server_url, Remote, SyncError};
use keystead_sync::profile::ServerProfile;
use keystead_sync::session::{State, SyncSession};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const FAST: KdfParams = KdfParams { t: 2, m: 19456, p: 1 };
const PASSWORD: &str = "haslo-testowe-123";

#[derive(Default)]
struct ServerState {
    versions: BTreeMap<i64, (Vec<u8>, String)>,
    revoked: Vec<String>,
    offline: bool,
}

#[derive(Clone)]
struct FakeServer(Arc<Mutex<ServerState>>);

impl FakeServer {
    fn new() -> Self {
        FakeServer(Arc::new(Mutex::new(ServerState::default())))
    }
    fn device(&self, name: &str) -> Box<dyn Remote> {
        Box::new(FakeClient { server: self.clone(), device: name.into() })
    }
    fn current(&self) -> i64 {
        self.0.lock().unwrap().versions.keys().last().copied().unwrap_or(0)
    }
    fn publish(&self, blob: Vec<u8>, by: &str) -> i64 {
        let v = self.current() + 1;
        self.0.lock().unwrap().versions.insert(v, (blob, by.into()));
        v
    }
    fn blob(&self, v: i64) -> Vec<u8> {
        self.0.lock().unwrap().versions[&v].0.clone()
    }
}

struct FakeClient {
    server: FakeServer,
    device: String,
}

impl FakeClient {
    fn guard(&self) -> Result<(), SyncError> {
        let s = self.server.0.lock().unwrap();
        if s.offline {
            return Err(SyncError::Network("brak sieci".into()));
        }
        if s.revoked.contains(&self.device) {
            return Err(SyncError::Auth("Urządzenie odłączone".into()));
        }
        Ok(())
    }
    fn meta_of(&self, v: i64) -> Value {
        let s = self.server.0.lock().unwrap();
        json!({"version": v, "updated_by": s.versions[&v].1})
    }
}

impl Remote for FakeClient {
    fn meta(&self) -> Result<Value, SyncError> {
        self.guard()?;
        let cur = self.server.current();
        Ok(json!({"exists": cur > 0, "server_id": "srv1", "device": self.device,
                  "meta": if cur > 0 { self.meta_of(cur) } else { Value::Null },
                  "policy": {"max_offline_hours": 0}, "branding": {"name": "Firma"}}))
    }
    fn download(&self, version: Option<i64>) -> Result<(Vec<u8>, i64), SyncError> {
        self.guard()?;
        let v = version.unwrap_or_else(|| self.server.current());
        Ok((self.server.blob(v), v))
    }
    fn upload(&self, blob: &[u8], base: i64) -> Result<Value, SyncError> {
        self.guard()?;
        let cur = self.server.current();
        if base != cur {
            return Err(SyncError::Conflict(self.meta_of(cur)));
        }
        let v = self.server.publish(blob.to_vec(), &self.device);
        Ok(self.meta_of(v))
    }
    fn history(&self) -> Result<Vec<Value>, SyncError> {
        self.guard()?;
        let cur = self.server.current();
        Ok((1..=cur).rev().map(|v| self.meta_of(v)).collect())
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ks-sync-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn session(server: &FakeServer, dir: &PathBuf, device: &str) -> SyncSession {
    let profile = ServerProfile { url: "https://s".into(), token: "t".into(), cache_dir: Some(dir.join(device)), ..Default::default() };
    let mut s = SyncSession::new(profile, server.device(device));
    s.kdf = FAST;
    s
}

/// Nowa sesja z tym samym profilem (jak `SyncSession(self.home.profile)` w testach Pythona).
fn reopen(server: &FakeServer, profile: &ServerProfile, device: &str) -> SyncSession {
    let mut s = SyncSession::new(profile.clone(), server.device(device));
    s.kdf = FAST;
    s
}

fn blob(vault: &Vault) -> Vec<u8> {
    encrypt_v1(vault.to_json().as_bytes(), PASSWORD, None, FAST).unwrap()
}

fn vault_with(titles: &[&str], revision: i64) -> Vault {
    let mut v = Vault::new("Sejf");
    v.revision = revision;
    for t in titles {
        v.add_entry(VaultEntry::new(t));
    }
    v
}

fn titles(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v.entries.values().map(|e| e.title.clone()).collect();
    t.sort();
    t
}

/// Pierwszy sejf na pustym serwerze z urządzenia „home”; zwraca otwarty sejf.
fn bootstrap(server: &FakeServer, home: &mut SyncSession) -> Vault {
    assert!(matches!(home.open(PASSWORD, None), Err(SyncError::EmptyServer(_))));
    home.create_on_server(&blob(&vault_with(&["GitHub"], 1))).unwrap();
    assert_eq!(server.current(), 1);
    home.open(PASSWORD, None).unwrap()
}

#[test]
fn first_upload_and_open_on_second_device() {
    let (server, dir) = (FakeServer::new(), tmp("first"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    bootstrap(&server, &mut home);
    let v = work.open(PASSWORD, None).unwrap();
    assert_eq!(titles(&v), ["GitHub"]);
    assert_eq!(work.status().state, State::Synced);
    assert_eq!(work.base_version, 1);
    assert_eq!(work.status().branding["name"], "Firma");
}

#[test]
fn change_on_one_device_arrives_on_other() {
    let (server, dir) = (FakeServer::new(), tmp("change"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    let mut hv = bootstrap(&server, &mut home);
    work.open(PASSWORD, None).unwrap();
    hv.add_entry(VaultEntry::new("Bank"));
    home.save_and_push(&blob(&hv), None).unwrap();
    assert_eq!(home.status().state, State::Synced);
    assert!(!home.pending);
    let update = work.poll().unwrap();
    assert_eq!(titles(&update.vault), ["Bank", "GitHub"]);
    assert_eq!(update.updated_by, "home");
    work.adopt(&update).unwrap();
    assert!(work.status().message.contains("home"));
    assert!(work.poll().is_none());
}

#[test]
fn conflict_is_detected_and_resolved_and_history_restores() {
    let (server, dir) = (FakeServer::new(), tmp("conflict"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    let mut hv = bootstrap(&server, &mut home);
    let mut wv = work.open(PASSWORD, None).unwrap();
    wv.add_entry(VaultEntry::new("Z pracy"));
    work.save_and_push(&blob(&wv), None).unwrap();
    hv.add_entry(VaultEntry::new("Z domu"));
    home.save_and_push(&blob(&hv), None).unwrap();
    assert_eq!(home.status().state, State::Conflict);
    assert_eq!(home.status().remote_meta.unwrap()["updated_by"], "work");
    assert!(home.poll().is_none());
    assert_eq!(home.status().state, State::Conflict);
    home.resolve_keep_local().unwrap();
    assert_eq!(home.status().state, State::Synced);
    let refreshed = work.poll().unwrap();
    assert!(titles(&refreshed.vault).contains(&"Z domu".to_string()));
    let versions: Vec<i64> = home.history().unwrap().iter().map(|v| v["version"].as_i64().unwrap()).collect();
    assert_eq!(&versions[..3], &[3, 2, 1]);
    let restored = home.restore_version(2).unwrap();
    assert!(titles(&restored).contains(&"Z pracy".to_string()));
}

#[test]
fn resolve_use_server_discards_local() {
    let (server, dir) = (FakeServer::new(), tmp("useserver"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    let mut hv = bootstrap(&server, &mut home);
    let mut wv = work.open(PASSWORD, None).unwrap();
    wv.add_entry(VaultEntry::new("Z pracy"));
    work.save_and_push(&blob(&wv), None).unwrap();
    hv.add_entry(VaultEntry::new("Lokalna zmiana"));
    home.save_and_push(&blob(&hv), None).unwrap();
    let v = home.resolve_use_server().unwrap();
    assert_eq!(titles(&v), ["GitHub", "Z pracy"]);
    assert_eq!(home.status().state, State::Synced);
}

#[test]
fn offline_mode_and_later_push() {
    let (server, dir) = (FakeServer::new(), tmp("offline"));
    let mut home = session(&server, &dir, "home");
    bootstrap(&server, &mut home);
    server.0.lock().unwrap().offline = true;
    let mut offline = reopen(&server, &home.profile, "home");
    let mut v = offline.open(PASSWORD, None).unwrap();
    assert_eq!(offline.status().state, State::Offline);
    v.add_entry(VaultEntry::new("Offline"));
    offline.save_and_push(&blob(&v), None).unwrap();
    assert_eq!(offline.status().state, State::Offline);
    assert!(offline.pending);
    server.0.lock().unwrap().offline = false;
    let mut back = reopen(&server, &home.profile, "home");
    back.open(PASSWORD, None).unwrap();
    assert_eq!(back.status().state, State::Synced);
    let mut work = session(&server, &dir, "work");
    assert!(titles(&work.open(PASSWORD, None).unwrap()).contains(&"Offline".to_string()));
}

#[test]
fn local_save_racing_with_remote_update_becomes_conflict() {
    let (server, dir) = (FakeServer::new(), tmp("race"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    let mut hv = bootstrap(&server, &mut home);
    let mut wv = work.open(PASSWORD, None).unwrap();
    hv.add_entry(VaultEntry::new("Z domu"));
    home.save_and_push(&blob(&hv), None).unwrap();
    let update = work.poll().unwrap();
    wv.add_entry(VaultEntry::new("Z pracy"));
    work.save_and_push(&blob(&wv), None).unwrap();
    work.adopt(&update).unwrap();
    assert_eq!(work.status().state, State::Conflict);
    assert_eq!(server.0.lock().unwrap().versions[&2].1, "home");
}

#[test]
fn first_open_without_server_and_cache_fails() {
    let (server, dir) = (FakeServer::new(), tmp("nocache"));
    server.0.lock().unwrap().offline = true;
    let mut s = session(&server, &dir, "new");
    assert!(matches!(s.open(PASSWORD, None), Err(SyncError::Network(_))));
}

#[test]
fn wrong_password_does_not_overwrite_cache() {
    let (server, dir) = (FakeServer::new(), tmp("wrongpw"));
    let mut home = session(&server, &dir, "home");
    bootstrap(&server, &mut home);
    let mut work = session(&server, &dir, "work");
    assert!(work.open("zle-haslo", None).is_err());
    assert_eq!(work.open(PASSWORD, None).unwrap().name, "Sejf");
}

#[test]
fn revoked_device_is_kicked_out_and_local_copy_wiped() {
    let (server, dir) = (FakeServer::new(), tmp("revoke"));
    let mut home = session(&server, &dir, "home");
    let mut work = session(&server, &dir, "work");
    bootstrap(&server, &mut home);
    let mut wv = work.open(PASSWORD, None).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let ev = events.clone();
    work.add_listener(Box::new(move |st| ev.lock().unwrap().push(st.state)));
    assert!(work.cache_path().exists());
    server.0.lock().unwrap().revoked.push("work".into());
    assert!(work.poll().is_none());
    assert_eq!(work.status().state, State::Revoked);
    assert!(events.lock().unwrap().contains(&State::Revoked));
    assert!(!work.cache_path().exists());
    wv.add_entry(VaultEntry::new("Po odcięciu"));
    work.save_and_push(&blob(&wv), None).unwrap();
    assert!(!work.cache_path().exists());
    assert!(home.poll().is_none());
    assert_eq!(home.status().state, State::Synced);
}

#[test]
fn revoked_device_cannot_open_offline_copy() {
    let (server, dir) = (FakeServer::new(), tmp("revoke2"));
    let mut home = session(&server, &dir, "home");
    bootstrap(&server, &mut home);
    let mut work = session(&server, &dir, "work");
    work.open(PASSWORD, None).unwrap();
    let cache = work.cache_path();
    server.0.lock().unwrap().revoked.push("work".into());
    let mut again = reopen(&server, &work.profile, "work");
    assert!(matches!(again.open(PASSWORD, None), Err(SyncError::Auth(_))));
    assert!(!cache.exists());
}

// ---------------------------------------------------------------- ochrona przed cofnięciem (rollback)
fn rollback_setup(name: &str) -> (FakeServer, PathBuf, SyncSession) {
    let (server, dir) = (FakeServer::new(), tmp(name));
    server.publish(blob(&vault_with(&["stare hasło (wyciekło)"], 1)), "Laptop");
    server.publish(blob(&vault_with(&["NOWE hasło"], 2)), "Laptop");
    let s = session(&server, &dir, "pc");
    (server, dir, s)
}

#[test]
fn replayed_old_version_rejected_on_poll() {
    let (server, _dir, mut s) = rollback_setup("rb1");
    assert_eq!(titles(&s.open(PASSWORD, None).unwrap()), ["NOWE hasło"]);
    assert_eq!(s.max_revision, 2);
    server.publish(server.blob(1), "Laptop");
    assert!(s.poll().is_none());
    assert_eq!(s.status().state, State::Error);
    assert!(s.status().message.contains("STARSZĄ"));
}

#[test]
fn replay_rejected_when_opening() {
    let (server, _dir, mut s) = rollback_setup("rb2");
    s.open(PASSWORD, None).unwrap();
    server.publish(server.blob(1), "Laptop");
    let mut again = reopen(&server, &s.profile, "pc");
    let v = again.open(PASSWORD, None).unwrap();
    assert_eq!(titles(&v), ["NOWE hasło"]);
    assert_eq!(again.status().state, State::Error);
}

#[test]
fn newer_version_accepted_and_older_only_explicitly() {
    let (server, _dir, mut s) = rollback_setup("rb3");
    s.open(PASSWORD, None).unwrap();
    server.publish(blob(&vault_with(&["jeszcze nowsze"], 3)), "Laptop");
    let update = s.poll().unwrap();
    assert_eq!(titles(&update.vault), ["jeszcze nowsze"]);
    s.adopt(&update).unwrap();
    assert_eq!(s.status().state, State::Synced);
    server.publish(server.blob(1), "Laptop");
    assert!(s.poll().is_none());
    let v = s.resolve_use_server().unwrap();
    assert_eq!(titles(&v), ["stare hasło (wyciekło)"]);
    assert_eq!(s.max_revision, 1);
    assert_eq!(s.next_revision(v.revision), 2);
}

#[test]
fn restore_from_history_gets_new_revision() {
    let (_server, _dir, mut s) = rollback_setup("rb4");
    s.open(PASSWORD, None).unwrap();
    let v = s.restore_version(1).unwrap();
    assert_eq!(titles(&v), ["stare hasło (wyciekło)"]);
    assert!(v.revision > 2);
}

#[test]
fn login_after_password_change_on_other_device() {
    let (server, _dir, mut s) = rollback_setup("rb5");
    s.open(PASSWORD, None).unwrap();
    let v = vault_with(&["po zmianie hasła"], 3);
    server.publish(encrypt_v1(v.to_json().as_bytes(), "NOWE-haslo-456", None, FAST).unwrap(), "Laptop");
    let mut again = reopen(&server, &s.profile, "pc");
    let opened = again.open("NOWE-haslo-456", None).unwrap();
    assert_eq!(titles(&opened), ["po zmianie hasła"]);
    assert_eq!(again.status().state, State::Synced);
}

#[test]
fn server_url_rules() {
    assert!(check_server_url("https://serwer.tail1234.ts.net").is_ok());
    assert!(check_server_url("http://100.101.102.103:8787").is_ok());
    assert!(check_server_url("http://127.0.0.1:8787").is_ok());
    assert!(check_server_url("http://localhost:8787").is_ok());
    assert!(check_server_url("http://moj-serwer.pl").is_err());
    assert!(check_server_url("ftp://100.100.1.1").is_err());
}
