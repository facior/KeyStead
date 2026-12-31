//! Pobieranie ikon stron prosto ze strony wpisu (bez pośredników).
//!
//! Bezpieczeństwo: tylko http(s) i tylko adresy publiczne. Filtr działa w resolverze, więc obejmuje każde
//! połączenie – także po przekierowaniu – i nie da się go obejść zmianą DNS między sprawdzeniem a połączeniem.
//! Adresy IP w odnośnikach i przekierowaniach są sprawdzane osobno. Odpowiedzi mają limity rozmiaru,
//! a obraz – limit pikseli przed dekodowaniem.

use keystead_core::site_icons::{self as icons, IconCache};
use reqwest::dns::{Name, Resolve, Resolving};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use url::{Host, Url};

const TIMEOUT: Duration = Duration::from_secs(6);
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) KeyStead-Manager";
const MAX_REDIRECTS: usize = 5;
/// Ile odnośników do ikon (razem z /favicon.ico) próbujemy, jak w 2.x.
const MAX_CANDIDATES: usize = 4;

type Filter = fn(IpAddr) -> bool;

/// Resolver, który zwraca adresy tylko wtedy, gdy WSZYSTKIE są dozwolone.
struct FilteredResolver(Filter);

impl Resolve for FilteredResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow = self.0;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = (host.as_str(), 0).to_socket_addrs()?.collect();
            if addrs.is_empty() || !addrs.iter().all(|a| allow(a.ip())) {
                return Err("adres spoza internetu".into());
            }
            Ok(Box::new(addrs.into_iter()) as Box<dyn Iterator<Item = SocketAddr> + Send>)
        })
    }
}

fn url_allowed(url: &Url, allow: Filter) -> bool {
    matches!(url.scheme(), "http" | "https")
        && match url.host() {
            Some(Host::Domain(d)) => !d.is_empty(),
            Some(Host::Ipv4(ip)) => allow(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => allow(IpAddr::V6(ip)),
            None => false,
        }
}

pub struct IconFetcher {
    client: reqwest::blocking::Client,
    allow: Filter,
}

impl IconFetcher {
    /// Pobieranie wyłącznie z adresów publicznych.
    pub fn new() -> Option<Self> {
        Self::with_filter(icons::is_public_ip)
    }

    fn with_filter(allow: Filter) -> Option<Self> {
        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS || !url_allowed(attempt.url(), allow) {
                attempt.stop()
            } else {
                attempt.follow()
            }
        });
        let client = reqwest::blocking::Client::builder()
            .timeout(TIMEOUT)
            .user_agent(USER_AGENT)
            .redirect(policy)
            // Pośrednik (proxy) sam rozwiązywałby nazwy – filtr adresów by nie działał.
            .no_proxy()
            .dns_resolver(Arc::new(FilteredResolver(allow)))
            .build()
            .ok()?;
        Some(Self { client, allow })
    }

    /// Treść odpowiedzi 200 (najwyżej `limit` bajtów) i adres końcowy po przekierowaniach.
    fn get(&self, url: &str, limit: usize) -> Option<(Vec<u8>, Url)> {
        let url = Url::parse(url).ok()?;
        if !url_allowed(&url, self.allow) {
            return None;
        }
        let resp = self.client.get(url).send().ok()?;
        if resp.status() != reqwest::StatusCode::OK {
            return None;
        }
        let final_url = resp.url().clone();
        let mut data = Vec::new();
        resp.take(limit as u64 + 1).read_to_end(&mut data).ok()?;
        (data.len() <= limit).then_some((data, final_url))
    }

    /// Pobiera ikonę domeny do pamięci podręcznej. Zwraca ścieżkę PNG albo `None` (strona bez ikony –
    /// zapamiętane, ponowna próba za kilka dni).
    pub fn fetch(&self, cache: &IconCache, domain: &str) -> Option<PathBuf> {
        self.fetch_from(cache, domain, &format!("https://{domain}/"))
    }

    fn fetch_from(&self, cache: &IconCache, domain: &str, base: &str) -> Option<PathBuf> {
        let mut candidates: Vec<Url> = Vec::new();
        let base_url = Url::parse(base).ok()?;
        if let Some((page, final_url)) = self.get(base, icons::MAX_HTML_BYTES) {
            let html = String::from_utf8_lossy(&page);
            candidates.extend(icons::icon_links(&html).iter().filter_map(|href| final_url.join(href).ok()));
        }
        if let Ok(favicon) = base_url.join("/favicon.ico") {
            candidates.push(favicon);
        }
        for url in candidates.iter().take(MAX_CANDIDATES) {
            let Some((data, _)) = self.get(url.as_str(), icons::MAX_ICON_BYTES) else { continue };
            if let Some(png) = icons::decode_icon(&data) {
                return cache.store(domain, &png).ok();
            }
        }
        let _ = cache.mark_missing(domain);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Minimalny serwer HTTP: ścieżka → (typ, treść). Liczy połączenia.
    fn serve(routes: Vec<(&'static str, &'static str, Vec<u8>)>) -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).unwrap_or(0) <= 2 {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let found = routes.iter().find(|(p, _, _)| *p == path);
                let (status, ctype, body) = match found {
                    Some((_, t, b)) => ("200 OK", *t, b.clone()),
                    None => ("404 Not Found", "text/plain", b"brak".to_vec()),
                };
                let head = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        (port, hits)
    }

    fn png(w: u32) -> Vec<u8> {
        let mut out = Vec::new();
        image::RgbaImage::from_pixel(w, w, image::Rgba([1, 2, 3, 255]))
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    fn cache(tag: &str) -> IconCache {
        IconCache::new(std::env::temp_dir().join(format!("ks-icon-fetch-{tag}-{}", std::process::id())))
    }

    #[test]
    fn private_addresses_are_never_contacted() {
        let (port, hits) = serve(vec![("/", "text/html", b"<link rel=icon href=/i.png>".to_vec()), ("/i.png", "image/png", png(32))]);
        let f = IconFetcher::new().unwrap();
        let c = cache("private");
        for base in [format!("http://127.0.0.1:{port}/"), format!("http://localhost:{port}/"), format!("http://[::1]:{port}/")] {
            assert!(f.fetch_from(&c, "lokalny.test", &base).is_none(), "{base}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "żadne połączenie nie może dotrzeć do sieci lokalnej");
        c.clear();
    }

    #[test]
    fn follows_icon_link_and_stores_png() {
        let html = b"<html><head><link rel=\"shortcut icon\" href=\"/favicon.ico\"><link rel=\"apple-touch-icon\" href=\"/touch.png\"></head></html>".to_vec();
        let (port, _) = serve(vec![("/", "text/html", html), ("/touch.png", "image/png", png(180))]);
        let f = IconFetcher::with_filter(|_| true).unwrap();
        let c = cache("ok");
        let path = f.fetch_from(&c, "strona.test", &format!("http://127.0.0.1:{port}/")).unwrap();
        let img = image::open(&path).unwrap();
        assert_eq!((img.width(), img.height()), (64, 64));
        assert_eq!(c.cached_path("strona.test"), Some(path));
        c.clear();
    }

    #[test]
    fn page_without_icons_is_remembered() {
        let (port, hits) = serve(vec![("/", "text/html", b"<p>nic</p>".to_vec()), ("/favicon.ico", "text/html", b"<p>to nie ikona</p>".to_vec())]);
        let f = IconFetcher::with_filter(|_| true).unwrap();
        let c = cache("none");
        assert!(f.fetch_from(&c, "bez-ikony.test", &format!("http://127.0.0.1:{port}/")).is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 2, "strona + /favicon.ico");
        assert!(!c.needs_fetch("bez-ikony.test"));
        c.clear();
    }

    #[test]
    fn oversized_responses_are_rejected() {
        let big = vec![b'a'; icons::MAX_ICON_BYTES + 10];
        let (port, _) = serve(vec![("/favicon.ico", "image/x-icon", big)]);
        let f = IconFetcher::with_filter(|_| true).unwrap();
        assert!(f.get(&format!("http://127.0.0.1:{port}/favicon.ico"), icons::MAX_ICON_BYTES).is_none());
    }

    #[test]
    fn only_http_urls_with_allowed_hosts() {
        let public = icons::is_public_ip;
        assert!(url_allowed(&Url::parse("https://github.com/x").unwrap(), public));
        assert!(!url_allowed(&Url::parse("file:///C:/Windows/win.ini").unwrap(), public));
        assert!(!url_allowed(&Url::parse("ftp://example.com/").unwrap(), public));
        assert!(!url_allowed(&Url::parse("http://192.168.1.1/").unwrap(), public));
        assert!(!url_allowed(&Url::parse("http://[fe80::1]/").unwrap(), public));
        assert!(url_allowed(&Url::parse("http://8.8.8.8/").unwrap(), public));
    }
}

#[cfg(test)]
mod live {
    /// Prawdziwa strona (sieć): `cargo test -p keystead-sync -- --ignored live`.
    #[test]
    #[ignore]
    fn live_fetch_public_site() {
        let dir = std::env::temp_dir().join(format!("ks-icon-live-{}", std::process::id()));
        let cache = keystead_core::site_icons::IconCache::new(&dir);
        let path = super::IconFetcher::new().unwrap().fetch(&cache, "github.com").expect("ikona github.com");
        let img = image::open(&path).unwrap();
        assert!(img.width() >= 16 && img.width() <= 64);
        cache.clear();
    }
}
