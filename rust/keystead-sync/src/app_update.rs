//! Sprawdzanie i pobieranie aktualizacji aplikacji (sieć). Logika i weryfikacja: `keystead_core::app_update`.
//!
//! Pasek „Dostępna nowa wersja” pojawia się tylko dla wydania z POPRAWNYM podpisem wydawcy – samo przejęcie
//! konta GitHub (bez klucza) nie wystarczy, by podsunąć fałszywą aktualizację. Pobrany instalator jest
//! uruchamiany tylko przez [`VerifiedInstaller::recheck`], który liczy sumę jeszcze raz tuż przed startem.

use keystead_core::app_update::{self as au, AppRelease, UpdateError};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const USER_AGENT: &str = "KeyStead-Manager";

/// Adres listy wydań; `KEYSTEAD_UPDATE_API` podmienia źródło (testy, firmowy serwer lustrzany) –
/// bezpieczne, bo podpis wydawcy jest wymagany niezależnie od źródła.
pub fn releases_api() -> String {
    std::env::var("KEYSTEAD_UPDATE_API")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://api.github.com/repos/{}/releases", au::REPOSITORY))
}

fn client(timeout: Duration) -> Result<reqwest::blocking::Client, UpdateError> {
    reqwest::blocking::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .build()
        .map_err(net_error)
}

fn net_error(e: impl std::fmt::Display) -> UpdateError {
    UpdateError::new("Błąd pobierania: {error}", &[("error", &e.to_string())])
}

fn http_url(url: &str) -> Option<reqwest::Url> {
    reqwest::Url::parse(url).ok().filter(|u| matches!(u.scheme(), "http" | "https"))
}

/// Najnowsze wydanie, jeśli jest nowsze od `current` i ma poprawnie podpisaną listę z instalatorem.
pub fn check_for_update(current: &str, api: &str, public_key: &str) -> Result<Option<AppRelease>, UpdateError> {
    let http = client(Duration::from_secs(20))?;
    let url = http_url(api).ok_or_else(|| net_error(api))?;
    let resp = http
        .get(url)
        .query(&[("per_page", "30")])
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(net_error)?;
    if resp.status().as_u16() != 200 {
        return Err(UpdateError::new("GitHub odpowiedział kodem {code}.", &[("code", &resp.status().as_u16().to_string())]));
    }
    let mut body = Vec::new();
    resp.take(8 * 1024 * 1024).read_to_end(&mut body).map_err(net_error)?;
    let list: serde_json::Value = serde_json::from_slice(&body).map_err(net_error)?;
    let Some(mut best) = au::latest_release(&list) else { return Ok(None) };
    if !au::is_newer(&best.version, current) {
        return Ok(None);
    }
    let signed = fetch_signed_list(&http, &best).and_then(|(sums, sig)| {
        au::verify_sums(&sums, &sig, public_key)?;
        au::expected_hash(&sums, &au::asset_names(&best.version).setup)
    });
    if signed.is_err() {
        return Ok(None);
    }
    best.page_url = au::safe_page_url(&best.page_url, au::REPOSITORY);
    Ok(Some(best))
}

fn fetch_signed_list(http: &reqwest::blocking::Client, release: &AppRelease) -> Result<(Vec<u8>, Vec<u8>), UpdateError> {
    let names = au::asset_names(&release.version);
    let mut out = Vec::new();
    for name in [&names.sums, &names.sig] {
        let failed = || UpdateError::new("Nie udało się pobrać {name}.", &[("name", name)]);
        let url = release
            .assets
            .get(name.as_str())
            .ok_or_else(|| UpdateError::new("Wydanie nie zawiera pliku {name}.", &[("name", name)]))?;
        let resp = http.get(http_url(url).ok_or_else(failed)?).send().map_err(|_| failed())?;
        if resp.status().as_u16() != 200 {
            return Err(failed());
        }
        let mut data = Vec::new();
        resp.take(au::MAX_SUMS_BYTES as u64 + 1).read_to_end(&mut data).map_err(|_| failed())?;
        if data.len() > au::MAX_SUMS_BYTES {
            return Err(failed());
        }
        out.push(data);
    }
    let sig = out.pop().unwrap();
    Ok((out.pop().unwrap(), sig))
}

/// Instalator, którego suma zgadzała się z podpisaną listą w chwili pobrania.
#[derive(Debug, Clone)]
pub struct VerifiedInstaller {
    pub version: String,
    pub path: PathBuf,
    sha256: String,
}

impl VerifiedInstaller {
    /// Ponowna kontrola tuż przed uruchomieniem: plik w %TEMP% mógł zostać podmieniony po pobraniu.
    pub fn recheck(&self) -> Result<(), UpdateError> {
        let changed = || UpdateError::new("Plik instalatora zmienił się po weryfikacji – instalacja przerwana.", &[]);
        let mut file = File::open(&self.path).map_err(|_| changed())?;
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = file.read(&mut buf).map_err(|_| changed())?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        if hex(&hash.finalize()) == self.sha256 {
            Ok(())
        } else {
            Err(changed())
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn default_download_dir() -> PathBuf {
    std::env::temp_dir().join("KeyStead-update")
}

/// Pobiera instalator, sprawdza podpis listy i sumę kontrolną. `progress(pobrane, całość)`; całość 0 = nieznana.
pub fn download_update(
    release: &AppRelease,
    dest_dir: &Path,
    public_key: &str,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<VerifiedInstaller, UpdateError> {
    let names = au::asset_names(&release.version);
    let missing: Vec<&str> = [&names.setup, &names.sums, &names.sig]
        .into_iter()
        .filter(|n| !release.assets.contains_key(n.as_str()))
        .map(|n| n.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(UpdateError::new("Wydanie nie zawiera plików: {files}.", &[("files", &missing.join(", "))]));
    }
    let http = client(Duration::from_secs(30 * 60))?;
    let (sums, sig) = fetch_signed_list(&http, release)?;
    au::verify_sums(&sums, &sig, public_key)?;
    let want = au::expected_hash(&sums, &names.setup)?;

    std::fs::create_dir_all(dest_dir).map_err(net_error)?;
    let target = dest_dir.join(&names.setup);
    let part = dest_dir.join(format!("{}.part", names.setup));
    let result = stream_to(&http, &release.assets[&names.setup], &part, progress);
    let got = match result {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    if got != want {
        let _ = std::fs::remove_file(&part);
        return Err(UpdateError::new("Suma kontrolna instalatora nie zgadza się z podpisaną listą – instalacja odrzucona.", &[]));
    }
    std::fs::rename(&part, &target).map_err(net_error)?;
    Ok(VerifiedInstaller { version: release.version.clone(), path: target, sha256: want })
}

fn stream_to(http: &reqwest::blocking::Client, url: &str, part: &Path, progress: &mut dyn FnMut(u64, u64)) -> Result<String, UpdateError> {
    let url = http_url(url).ok_or_else(|| net_error(url))?;
    let mut resp = http.get(url).send().map_err(net_error)?;
    let code = resp.status().as_u16();
    if code != 200 {
        return Err(UpdateError::new("Nie udało się pobrać instalatora (kod {code}).", &[("code", &code.to_string())]));
    }
    let total = resp.content_length().unwrap_or(0);
    if total > au::MAX_INSTALLER_BYTES {
        return Err(UpdateError::new("Instalator jest zbyt duży.", &[]));
    }
    let mut file = File::create(part).map_err(net_error)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut done = 0u64;
    loop {
        let n = resp.read(&mut buf).map_err(net_error)?;
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > au::MAX_INSTALLER_BYTES {
            return Err(UpdateError::new("Instalator jest zbyt duży.", &[]));
        }
        hash.update(&buf[..n]);
        file.write_all(&buf[..n]).map_err(net_error)?;
        progress(done, total);
    }
    file.sync_all().map_err(net_error)?;
    Ok(hex(&hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystead_core::app_update::{asset_names, SIGNING_NAMESPACE};
    use keystead_core::sshsig::testkit::{make_key, sign, ssh_keygen, temp_dir};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Routes = Arc<Mutex<HashMap<String, (u16, Vec<u8>)>>>;

    /// Minimalny serwer HTTP z podmienialną tablicą tras (ścieżka bez zapytania → kod, treść).
    fn serve() -> (String, Routes) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let routes: Routes = Arc::default();
        let table = routes.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) <= 2 {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap().to_string();
                let (code, body) = table.lock().unwrap().get(&path).cloned().unwrap_or((404, b"brak".to_vec()));
                let head = format!("HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        (base, routes)
    }

    struct Fixture {
        dir: PathBuf,
        key: PathBuf,
        public: String,
        base: String,
        routes: Routes,
    }

    impl Fixture {
        fn new(tag: &str) -> Option<Self> {
            ssh_keygen()?;
            let dir = temp_dir(&format!("upd-{tag}"));
            let (key, public) = make_key(&dir, "k");
            let (base, routes) = serve();
            Some(Fixture { dir, key, public, base, routes })
        }

        fn route(&self, path: &str, code: u16, body: Vec<u8>) {
            self.routes.lock().unwrap().insert(path.to_string(), (code, body));
        }

        /// Wydanie z kompletem plików; lista sum podpisana kluczem `signer` (domyślnie zaufanym).
        fn release(&self, tag: &str, installer: &[u8], signer: Option<&Path>) -> serde_json::Value {
            let ver = &tag[1..];
            let names = asset_names(ver);
            let sums = format!("{}  {}\n", hex(&Sha256::digest(installer)), names.setup).into_bytes();
            self.route(&format!("/dl/{tag}/{}", names.setup), 200, installer.to_vec());
            self.route(&format!("/dl/{tag}/{}", names.sig), 200, sign(signer.unwrap_or(&self.key), &sums, SIGNING_NAMESPACE));
            self.route(&format!("/dl/{tag}/{}", names.sums), 200, sums);
            let assets: Vec<_> = [&names.setup, &names.sums, &names.sig]
                .iter()
                .map(|n| serde_json::json!({"name": n, "browser_download_url": format!("{}/dl/{tag}/{n}", self.base)}))
                .collect();
            serde_json::json!({"tag_name": tag, "draft": false, "prerelease": false, "body": "zmiany",
                               "html_url": format!("https://github.com/{}/releases/tag/{tag}", au::REPOSITORY), "assets": assets})
        }

        fn check(&self, releases: serde_json::Value, current: &str) -> Result<Option<AppRelease>, UpdateError> {
            self.route("/releases", 200, releases.to_string().into_bytes());
            check_for_update(current, &format!("{}/releases", self.base), &self.public)
        }

        fn dest(&self) -> PathBuf {
            self.dir.join("dl")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn offers_newest_signed_release() {
        let Some(f) = Fixture::new("newest") else { return };
        let list = serde_json::json!([f.release("v3.0.0", b"a", None), f.release("v2.9.0", b"b", None)]);
        let rel = f.check(list.clone(), "3.0.0-alpha.1").unwrap().unwrap();
        assert_eq!(rel.version, "3.0.0");
        assert_eq!(rel.notes, "zmiany");
        assert_eq!(rel.page_url, format!("https://github.com/{}/releases/tag/v3.0.0", au::REPOSITORY));
        assert!(f.check(list, "3.0.0").unwrap().is_none());
        assert!(f.check(serde_json::json!([]), "1.0.0").unwrap().is_none());
    }

    #[test]
    fn unsigned_or_foreign_signed_release_not_offered() {
        let Some(f) = Fixture::new("foreign") else { return };
        let mut bare = f.release("v9.0.0", b"x", None);
        bare["assets"] = serde_json::json!([]);
        assert!(f.check(serde_json::json!([bare]), "1.0.0").unwrap().is_none());
        let (intruder, _) = make_key(&f.dir, "intruz");
        assert!(f.check(serde_json::json!([f.release("v9.0.0", b"x", Some(&intruder))]), "1.0.0").unwrap().is_none());
    }

    #[test]
    fn page_url_from_release_data_is_restricted() {
        let Some(f) = Fixture::new("url") else { return };
        let mut rel = f.release("v2.0.0", b"x", None);
        rel["html_url"] = serde_json::json!(r"\\attacker.example\share\evil.exe");
        let got = f.check(serde_json::json!([rel]), "1.0.0").unwrap().unwrap();
        assert_eq!(got.page_url, format!("https://github.com/{}/releases/latest", au::REPOSITORY));
    }

    #[test]
    fn github_error_is_reported() {
        let Some(f) = Fixture::new("gh") else { return };
        f.route("/releases", 403, b"{}".to_vec());
        let err = check_for_update("1.0.0", &format!("{}/releases", f.base), &f.public).unwrap_err();
        assert!(err.0.contains("403"), "{err}");
    }

    fn release_of(f: &Fixture, tag: &str, installer: &[u8]) -> AppRelease {
        au::latest_release(&serde_json::json!([f.release(tag, installer, None)])).unwrap()
    }

    #[test]
    fn download_ok_and_recheck() {
        let Some(f) = Fixture::new("ok") else { return };
        let installer: Vec<u8> = (0..700_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let rel = release_of(&f, "v1.1.0", &installer);
        let mut seen = Vec::new();
        let got = download_update(&rel, &f.dest(), &f.public, &mut |d, t| seen.push((d, t))).unwrap();
        assert_eq!(std::fs::read(&got.path).unwrap(), installer);
        assert_eq!(*seen.last().unwrap(), (installer.len() as u64, installer.len() as u64));
        got.recheck().unwrap();
        // Inny proces podmienia plik w %TEMP% przed uruchomieniem
        std::fs::OpenOptions::new().append(true).open(&got.path).unwrap().write_all(b"podmiana").unwrap();
        assert!(got.recheck().unwrap_err().0.contains("zmienił się"));
        std::fs::remove_file(&got.path).unwrap();
        assert!(got.recheck().is_err());
    }

    #[test]
    fn tampered_installer_rejected_and_removed() {
        let Some(f) = Fixture::new("tamper") else { return };
        let rel = release_of(&f, "v1.1.0", b"oryginal");
        f.route("/dl/v1.1.0/KeyStead-Manager-Setup-1.1.0.exe", 200, b"oryginalx".to_vec());
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("Suma kontrolna"), "{err}");
        assert_eq!(std::fs::read_dir(f.dest()).unwrap().count(), 0, "nic nie zostaje na dysku");
    }

    #[test]
    fn forged_sums_rejected() {
        let Some(f) = Fixture::new("forged") else { return };
        let rel = release_of(&f, "v1.1.0", b"dobry");
        let forged = format!("{}  KeyStead-Manager-Setup-1.1.0.exe\n", hex(&Sha256::digest(b"zly"))).into_bytes();
        f.route("/dl/v1.1.0/KeyStead-Manager-Setup-1.1.0.exe", 200, b"zly".to_vec());
        f.route("/dl/v1.1.0/SHA256SUMS", 200, forged.clone());
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("PODPIS"), "{err}");
        let (attacker, _) = make_key(&f.dir, "attacker");
        f.route("/dl/v1.1.0/SHA256SUMS.sig", 200, sign(&attacker, &forged, SIGNING_NAMESPACE));
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("PODPIS"), "{err}");
    }

    #[test]
    fn server_release_signature_not_reusable() {
        let Some(f) = Fixture::new("server") else { return };
        let rel = release_of(&f, "v1.1.0", b"x");
        let sums = b"abc  keystead-server-1.2.1.tar.gz\n".to_vec();
        f.route("/dl/v1.1.0/SHA256SUMS.sig", 200, sign(&f.key, &sums, SIGNING_NAMESPACE));
        f.route("/dl/v1.1.0/SHA256SUMS", 200, sums);
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("nie zawiera instalatora"), "{err}");
    }

    #[test]
    fn missing_assets_and_oversized_sums() {
        let Some(f) = Fixture::new("missing") else { return };
        let mut rel = release_of(&f, "v1.1.0", b"x");
        let sig_url = rel.assets.remove("SHA256SUMS.sig").unwrap();
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("SHA256SUMS.sig"), "{err}");
        rel.assets.insert("SHA256SUMS.sig".into(), sig_url);
        f.route("/dl/v1.1.0/SHA256SUMS", 200, vec![b'a'; au::MAX_SUMS_BYTES + 1]);
        let err = download_update(&rel, &f.dest(), &f.public, &mut |_, _| {}).unwrap_err();
        assert!(err.0.contains("SHA256SUMS"), "{err}");
    }
}
