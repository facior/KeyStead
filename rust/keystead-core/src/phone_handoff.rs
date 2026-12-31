//! Hasło na telefon przez domowe Wi-Fi, bez aplikacji (wtyczka „Hasło na telefon”) – port `core/phone_handoff.py`.
//!
//! Komputer na chwilę (60 s) udostępnia w sieci lokalnej stronę `http://<IP>:<port>/h/<token>`. Kod QR zawiera
//! ten adres i – po „#” – losowy klucz. Telefon pobiera stronę, a potem jeden raz zaszyfrowane hasło; strona
//! odszyfrowuje je u siebie (ChaCha20 w JavaScript – na stronie http przeglądarka nie daje WebCrypto). Klucz nie
//! przechodzi przez sieć, więc inne urządzenia widzą tylko szyfrogram. Po pierwszym pobraniu, po czasie albo po
//! serii złych prób serwer się wyłącza.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use rand::RngCore;
use serde_json::json;
use zeroize::Zeroizing;

pub const LIFETIME_SECONDS: u64 = 60;
pub const MAX_BAD_REQUESTS: u32 = 20;
const MAGIC: &str = "KS1";
const PAGE: &str = include_str!("phone_handoff_page.html");

/// Adres tego komputera w sieci lokalnej (UDP connect tylko wybiera trasę – nic nie jest wysyłane).
pub fn lan_ip() -> Result<IpAddr, String> {
    let ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("10.255.255.255:1")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .ok()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
    ip.ok_or_else(|| "Komputer nie jest połączony z siecią lokalną (Wi-Fi lub kablem).".to_string())
}

/// ChaCha20 (RFC 8439, licznik od 0) – ten sam algorytm, który liczy strona w telefonie.
pub fn encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut out = plaintext.to_vec();
    chacha20::ChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut out);
    out
}

pub fn render_page() -> String {
    let texts = json!({
        "incomplete": "Niepełny link – zeskanuj kod QR jeszcze raz.",
        "gone": "Hasło zostało już odebrane albo minął czas. Wygeneruj nowy kod w KeyStead.",
        "copy": "Kopiuj hasło", "copied": "Skopiowano ✓",
        "note": "Hasło nie jest nigdzie zapisane. Zamknij tę kartę po użyciu.",
    });
    // </ w tekście nie może zamknąć skryptu
    PAGE.replace("__LANG__", "pl").replace("__TEXTS__", &texts.to_string().replace("</", "<\\/"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Fetched,
    Timeout,
    Attack,
    Closed,
}

struct Shared {
    token: String,
    page: String,
    cipher: Mutex<Option<Zeroizing<String>>>,
    closed: AtomicBool,
    fetched: AtomicBool,
    bad: AtomicU32,
    reason: Mutex<Option<Event>>,
    on_event: Box<dyn Fn(Event) + Send + Sync>,
}

impl Shared {
    fn close(&self, reason: Event) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.cipher.lock().unwrap() = None; // szyfrogram znika z pamięci
        *self.reason.lock().unwrap() = Some(reason);
        (self.on_event)(reason);
    }
}

pub struct HandoffServer {
    shared: Arc<Shared>,
    pub url: String,
}

impl HandoffServer {
    /// Uruchamia serwer na `host` (domyślnie adres w sieci lokalnej). `on_event` woła wątek serwera.
    pub fn start(title: &str, secret: &str, host: Option<IpAddr>, lifetime: Duration, on_event: impl Fn(Event) + Send + Sync + 'static) -> Result<Self, String> {
        let host = match host {
            Some(h) => h,
            None => lan_ip()?,
        };
        let listener = TcpListener::bind(SocketAddr::new(host, 0)).map_err(|e| format!("Nie udało się uruchomić: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let mut rng = rand::thread_rng();
        let mut token = [0u8; 16];
        rng.fill_bytes(&mut token);
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *key);
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let payload = Zeroizing::new(json!({"m": MAGIC, "t": title, "p": secret}).to_string());
        let cipher = json!({"n": STANDARD.encode(nonce), "c": STANDARD.encode(encrypt(&key, &nonce, payload.as_bytes()))}).to_string();
        let token = URL_SAFE_NO_PAD.encode(token);
        let host_text = match host {
            IpAddr::V6(v6) => format!("[{v6}]"),
            v4 => v4.to_string(),
        };
        let url = format!("http://{host_text}:{port}/h/{token}#{}", URL_SAFE_NO_PAD.encode(*key));
        let shared = Arc::new(Shared {
            token,
            page: render_page(),
            cipher: Mutex::new(Some(Zeroizing::new(cipher))),
            closed: AtomicBool::new(false),
            fetched: AtomicBool::new(false),
            bad: AtomicU32::new(0),
            reason: Mutex::new(None),
            on_event: Box::new(on_event),
        });
        let s = shared.clone();
        std::thread::Builder::new()
            .name("phone-handoff".into())
            .spawn(move || {
                let deadline = Instant::now() + lifetime;
                while !s.closed.load(Ordering::SeqCst) {
                    if Instant::now() >= deadline {
                        s.close(Event::Timeout);
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let s2 = s.clone();
                            std::thread::spawn(move || handle(&s2, stream));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(50)),
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(HandoffServer { shared, url })
    }

    pub fn fetched(&self) -> bool {
        self.shared.fetched.load(Ordering::SeqCst)
    }

    pub fn close(&self) {
        self.shared.close(Event::Closed);
    }

    pub fn closed_reason(&self) -> Option<Event> {
        *self.shared.reason.lock().unwrap()
    }
}

impl Drop for HandoffServer {
    fn drop(&mut self) {
        self.close();
    }
}

fn send(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn handle(s: &Arc<Shared>, mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8192 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let line = String::from_utf8_lossy(&buf);
    let mut parts = line.lines().next().unwrap_or("").split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let base = format!("/h/{}", s.token);
    if s.closed.load(Ordering::SeqCst) {
        return send(&mut stream, "410 Gone", "application/json", b"{}");
    }
    if method == "GET" && path == base {
        send(&mut stream, "200 OK", "text/html; charset=utf-8", s.page.as_bytes());
    } else if method == "GET" && path == format!("{base}/data") {
        let data = {
            let mut c = s.cipher.lock().unwrap();
            if s.fetched.swap(true, Ordering::SeqCst) { None } else { c.take() }
        };
        match data {
            None => send(&mut stream, "410 Gone", "application/json", b"{}"),
            Some(d) => {
                send(&mut stream, "200 OK", "application/json", d.as_bytes());
                (s.on_event)(Event::Fetched);
                let s2 = s.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(2));
                    s2.close(Event::Closed);
                });
            }
        }
    } else {
        if s.bad.fetch_add(1, Ordering::SeqCst) + 1 >= MAX_BAD_REQUESTS {
            s.close(Event::Attack);
        }
        send(&mut stream, "404 Not Found", "text/plain", b"Not Found");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::mpsc;

    #[test]
    fn chacha_matches_python() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| i as u8);
        let ct = encrypt(&key, &nonce, "Zażółć gęślą jaźń 123 – długi tekst, żeby przekroczyć 64 bajty bloku ChaCha20!".as_bytes());
        assert_eq!(STANDARD.encode(ct), "Sls0rQI4kR/9o6/XufkHAfkVXqiy8zIOavS6buZJvqlVbLoBSFdZF+LPa2oJWENrJMofMHF5kYLhb2/jEGI8l/A/jyAfI4Ui1ulLirh/YgyiBZKkORXu0YelH+Q=");
        assert!(render_page().contains("Kopiuj hasło") && !render_page().contains("__TEXTS__"));
    }

    fn get(url: &str, path: &str) -> (String, String) {
        let addr = url.trim_start_matches("http://").split('/').next().unwrap();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        (head.lines().next().unwrap().to_string(), body.to_string())
    }

    #[test]
    fn serves_once_then_closes() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let srv = HandoffServer::start("Wi-Fi", "tajne", Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Duration::from_secs(30), move |e| {
            let _ = tx.lock().unwrap().send(e);
        })
        .unwrap();
        let path = srv.url.split_once("127.0.0.1:").unwrap().1;
        let path = &path[path.find('/').unwrap()..path.find('#').unwrap()];
        let key: [u8; 32] = URL_SAFE_NO_PAD.decode(srv.url.split('#').nth(1).unwrap()).unwrap().try_into().unwrap();
        assert!(get(&srv.url, path).0.contains("200"));
        let (status, body) = get(&srv.url, &format!("{path}/data"));
        assert!(status.contains("200"));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let nonce: [u8; 12] = STANDARD.decode(v["n"].as_str().unwrap()).unwrap().try_into().unwrap();
        let plain = encrypt(&key, &nonce, &STANDARD.decode(v["c"].as_str().unwrap()).unwrap());
        let p: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!((p["m"].as_str(), p["p"].as_str()), (Some("KS1"), Some("tajne")));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), Event::Fetched);
        assert!(get(&srv.url, &format!("{path}/data")).0.contains("410"), "drugi raz nie wydaje");
        assert_eq!(rx.recv_timeout(Duration::from_secs(4)).unwrap(), Event::Closed);
    }

    #[test]
    fn bad_requests_shut_it_down() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let srv = HandoffServer::start("x", "y", Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Duration::from_secs(30), move |e| {
            let _ = tx.lock().unwrap().send(e);
        })
        .unwrap();
        for _ in 0..MAX_BAD_REQUESTS {
            get(&srv.url, "/h/zgadywanie");
        }
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), Event::Attack);
        assert_eq!(srv.closed_reason(), Some(Event::Attack));
    }
}
