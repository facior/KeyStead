//! Ikony stron (favicony) przy wpisach – część bez sieci: domena wpisu, wybór ikony ze strony,
//! dekodowanie obrazu i pamięć podręczna `~/.keystead/icons` (te same pliki co w wersji 2.x).
//!
//! Prywatność: ikona jest pobierana BEZPOŚREDNIO ze strony wpisu (jak w przeglądarce), bez pośredników,
//! którzy poznaliby listę stron z kontami użytkownika. Pobieranie: `keystead_sync::site_icons`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const ICON_SIZE: u32 = 64;
pub const MAX_HTML_BYTES: usize = 256 * 1024;
pub const MAX_ICON_BYTES: usize = 200 * 1024;
/// Najwięcej pikseli obrazu przed dekodowaniem (ochrona przed „bombami”).
pub const MAX_ICON_PIXELS: u64 = 1024 * 1024;
pub const REFRESH_DAYS: u64 = 30;
pub const RETRY_MISSING_DAYS: u64 = 7;

/// Domena do ikony: `https://www.github.com/login` → `github.com`. `None` dla adresów spoza internetu.
pub fn site_domain(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.starts_with('[') {
        return None; // adres IPv6
    }
    let host = host_port.split(':').next().unwrap_or("").to_ascii_lowercase();
    let host = host.trim_matches('.');
    if host.is_empty() || !host.contains('.') || host.len() > 253 {
        return None;
    }
    let host = host.strip_prefix("www.").unwrap_or(host);
    if host.parse::<IpAddr>().is_ok() {
        return None; // adresy IP (zwykle urządzenia w sieci lokalnej) – bez ikon
    }
    const LOCAL: [&str; 6] = [".local", ".lan", ".internal", ".home.arpa", ".corp", ".localhost"];
    if LOCAL.iter().any(|s| host.ends_with(s)) {
        return None;
    }
    Some(host.to_string())
}

/// Adres publiczny (nie sieć prywatna, loopback, link-local, multicast, zarezerwowany ani nieokreślony).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || a >= 240 // zarezerwowane
                || (a == 100 && (64..128).contains(&b)) // sieć współdzielona (CGNAT, Tailscale)
                || (a == 198 && (b == 18 || b == 19))) // testy wydajności
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // adresy lokalne (ULA)
                || (first & 0xffc0) == 0xfe80 // link-local
                || (first == 0x2001 && v6.segments()[1] == 0x0db8)) // dokumentacja
        }
    }
}

/// Odnośniki do ikon z `<link rel="…icon…">`, od najlepszej: apple-touch-icon > icon z rozmiarem > reszta.
/// SVG pomijamy (brak bezpiecznego dekodera).
pub fn icon_links(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<(u8, String)> = Vec::new();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("<link") {
        let start = pos + i + 5;
        let end = lower[start..].find('>').map_or(html.len(), |j| start + j);
        pos = end.min(html.len());
        if !html[start..].starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let attrs = tag_attrs(&html[start..end]);
        let get = |name: &str| attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("");
        let rel = get("rel").to_ascii_lowercase();
        let href = get("href").trim();
        if !rel.contains("icon") || href.is_empty() {
            continue;
        }
        if get("type").eq_ignore_ascii_case("image/svg+xml") || href.to_ascii_lowercase().ends_with(".svg") {
            continue;
        }
        let score = if rel.contains("apple-touch-icon") { 3 } else if !get("sizes").is_empty() { 2 } else { 1 };
        found.push((score, href.to_string()));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, href)| href).collect()
}

/// Atrybuty znacznika (nazwy małymi literami, wartości z rozwiniętymi podstawowymi encjami).
fn tag_attrs(tag: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = tag.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == '/') {
            i += 1;
        }
        let name_start = i;
        while i < chars.len() && !chars[i].is_whitespace() && !matches!(chars[i], '=' | '/' | '>') {
            i += 1;
        }
        if name_start == i {
            i += 1;
            continue;
        }
        let name: String = chars[name_start..i].iter().collect::<String>().to_ascii_lowercase();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < chars.len() && chars[i] == '=' {
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
                let quote = chars[i];
                i += 1;
                let v_start = i;
                while i < chars.len() && chars[i] != quote {
                    i += 1;
                }
                value = chars[v_start..i].iter().collect();
                i += 1;
            } else {
                let v_start = i;
                while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '>' {
                    i += 1;
                }
                value = chars[v_start..i].iter().collect();
            }
        }
        let value = value.replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
        out.push((name, value));
    }
    out
}

/// Obraz ikony (PNG, ICO, JPEG, GIF, BMP, WebP) → PNG najwyżej 64×64. `None`, gdy to nie obraz, jest za duży
/// albo mniejszy niż 8×8.
pub fn decode_icon(data: &[u8]) -> Option<Vec<u8>> {
    let reader = || {
        let mut r = image::ImageReader::new(std::io::Cursor::new(data)).with_guessed_format().ok()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(4096);
        limits.max_image_height = Some(4096);
        limits.max_alloc = Some(64 * 1024 * 1024);
        r.limits(limits);
        Some(r)
    };
    let (w, h) = reader()?.into_dimensions().ok()?;
    if u64::from(w) * u64::from(h) > MAX_ICON_PIXELS || w < 8 || h < 8 {
        return None;
    }
    let mut img = reader()?.decode().ok()?;
    if img.width() > ICON_SIZE || img.height() > ICON_SIZE {
        img = img.resize(ICON_SIZE, ICON_SIZE, image::imageops::FilterType::Lanczos3);
    }
    let mut out = Vec::new();
    img.to_rgba8().write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).ok()?;
    Some(out)
}

pub struct IconCache {
    dir: PathBuf,
}

impl IconCache {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn default_dir() -> PathBuf {
        crate::paths::app_dir().join("icons")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn base(&self, domain: &str) -> PathBuf {
        use sha2::Digest;
        let hex: String = sha2::Sha256::digest(domain.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(&hex[..24])
    }

    fn file(&self, domain: &str, ext: &str) -> PathBuf {
        let mut p = self.base(domain).into_os_string();
        p.push(ext);
        p.into()
    }

    pub fn cached_path(&self, domain: &str) -> Option<PathBuf> {
        Some(self.file(domain, ".png")).filter(|p| p.is_file())
    }

    /// Ikona do pobrania: brak w pamięci, ikona starsza niż 30 dni albo „brak ikony” starszy niż 7 dni.
    pub fn needs_fetch(&self, domain: &str) -> bool {
        let older_than = |p: PathBuf, days: u64| match std::fs::metadata(&p).and_then(|m| m.modified()) {
            Ok(t) => Some(SystemTime::now().duration_since(t).unwrap_or_default() > Duration::from_secs(days * 86400)),
            Err(_) => None,
        };
        older_than(self.file(domain, ".png"), REFRESH_DAYS)
            .or_else(|| older_than(self.file(domain, ".none"), RETRY_MISSING_DAYS))
            .unwrap_or(true)
    }

    pub fn store(&self, domain: &str, png: &[u8]) -> std::io::Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)?;
        let path = self.file(domain, ".png");
        let tmp = self.file(domain, ".png.tmp");
        std::fs::write(&tmp, png)?;
        std::fs::rename(&tmp, &path)?;
        let _ = std::fs::remove_file(self.file(domain, ".none"));
        Ok(path)
    }

    /// Zapamiętuje brak ikony – ponowna próba po kilku dniach.
    pub fn mark_missing(&self, domain: &str) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        std::fs::write(self.file(domain, ".none"), b"")
    }

    pub fn clear(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_from_entry_urls() {
        assert_eq!(site_domain("https://www.github.com/login").as_deref(), Some("github.com"));
        assert_eq!(site_domain("allegro.pl").as_deref(), Some("allegro.pl"));
        assert_eq!(site_domain("HTTP://Konto.Bank.PL./x?y").as_deref(), Some("konto.bank.pl"));
        assert_eq!(site_domain("https://user:pw@mail.example.com:8443/").as_deref(), Some("mail.example.com"));
        for bad in ["", "localhost", "https://192.168.1.1/", "http://[::1]/", "ftp://example.com", "ssh://serwer.pl",
                    "https://nas.local/", "router.lan", "intranet.corp", "x.home.arpa", "app.localhost", "rdp://host.pl"] {
            assert_eq!(site_domain(bad), None, "{bad}");
        }
    }

    #[test]
    fn public_ip_filter() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "172.16.5.4", "192.168.0.10", "127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
                   "255.255.255.255", "100.64.0.1", "::1", "::", "fe80::1", "fc00::1", "ff02::1", "::ffff:127.0.0.1",
                   "::ffff:192.168.1.1", "240.0.0.1"] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn picks_icon_links_best_first_and_skips_svg() {
        let html = r#"<html><head>
            <LINK rel="shortcut icon" href="/favicon.ico">
            <link href='/i/32.png' rel=icon sizes="32x32">
            <link rel="icon" type="image/svg+xml" href="/logo.svg">
            <link rel="stylesheet" href="/a.css">
            <link rel="apple-touch-icon" href="https://cdn.example.com/t.png?a=1&amp;b=2">
            <link rel="icon" href="">
        </head>"#;
        assert_eq!(icon_links(html), vec!["https://cdn.example.com/t.png?a=1&b=2", "/i/32.png", "/favicon.ico"]);
        assert!(icon_links("<p>bez ikon</p>").is_empty());
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(w, h, image::Rgba([200, 10, 10, 255]));
        let mut out = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn decodes_and_shrinks_icons() {
        let out = decode_icon(&png(180, 120)).unwrap();
        let img = image::load_from_memory(&out).unwrap();
        assert_eq!((img.width(), img.height()), (64, 43));
        let small = image::load_from_memory(&decode_icon(&png(16, 16)).unwrap()).unwrap();
        assert_eq!(small.width(), 16, "małych ikon nie powiększamy");
        assert!(decode_icon(&png(4, 4)).is_none());
        assert!(decode_icon(&png(1100, 1100)).is_none(), "za dużo pikseli");
        assert!(decode_icon(b"<html>nie obraz</html>").is_none());
    }

    #[test]
    fn decodes_ico_files() {
        let mut ico = Vec::new();
        image::RgbaImage::from_pixel(32, 32, image::Rgba([0, 0, 255, 255]))
            .write_to(&mut std::io::Cursor::new(&mut ico), image::ImageFormat::Ico)
            .unwrap();
        let img = image::load_from_memory(&decode_icon(&ico).unwrap()).unwrap();
        assert_eq!(img.width(), 32);
    }

    #[test]
    fn cache_files_match_version_2() {
        let dir = std::env::temp_dir().join(format!("ks-icons-{}", std::process::id()));
        let cache = IconCache::new(&dir);
        assert!(cache.needs_fetch("github.com"));
        assert!(cache.cached_path("github.com").is_none());
        let path = cache.store("github.com", &png(8, 8)).unwrap();
        // Python: sha256(domena)[:24] + ".png"
        assert_eq!(path.file_name().unwrap().to_str().unwrap(), "3aeb002460381c6f258e8395.png");
        assert_eq!(cache.cached_path("github.com"), Some(path));
        assert!(!cache.needs_fetch("github.com"));
        cache.mark_missing("brak.pl").unwrap();
        assert!(!cache.needs_fetch("brak.pl"), "brak ikony pamiętamy przez kilka dni");
        assert!(dir.join(format!("{}.none", expected_base("brak.pl"))).is_file());
        cache.store("brak.pl", &png(8, 8)).unwrap();
        assert!(!dir.join(format!("{}.none", expected_base("brak.pl"))).exists());
        cache.clear();
        assert!(!dir.exists());
    }

    fn expected_base(domain: &str) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(domain.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>()[..24].to_string()
    }
}
