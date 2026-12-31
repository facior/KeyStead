//! Zaufanie przy pierwszym użyciu dla certyfikatu, którego nie zna system (samopodpisany / firmowe CA):
//! aplikacja pokazuje odcisk SHA-256, użytkownik porównuje go z podanym przez administratora i przypina.

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub fn fingerprint_of_der(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn der_to_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

pub fn fingerprint_of_pem(pem: &str) -> Option<String> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(body.trim()).ok().map(|der| fingerprint_of_der(&der))
}

/// Pobiera certyfikat prezentowany przez serwer (bez weryfikacji): (PEM, odcisk SHA-256).
pub fn fetch_server_certificate(url: &str) -> Result<(String, String), String> {
    let parsed = url::Url::parse(url).map_err(|e| e.to_string())?;
    let host = parsed.host_str().ok_or("Brak nazwy serwera")?.trim_matches(['[', ']']).to_string();
    let port = parsed.port().unwrap_or(443);
    let connector = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .map_err(|e| e.to_string())?;
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("Nie znaleziono adresu serwera")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(8)).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(8))).ok();
    let mut tls = connector.connect(&host, tcp).map_err(|e| e.to_string())?;
    let _ = tls.write_all(b"");
    let _ = tls.read(&mut [0u8; 0]);
    let cert = tls.peer_certificate().map_err(|e| e.to_string())?.ok_or("Serwer nie przedstawił certyfikatu")?;
    let der = cert.to_der().map_err(|e| e.to_string())?;
    Ok((der_to_pem(&der), fingerprint_of_der(&der)))
}

/// Zapisuje zaakceptowany certyfikat i zwraca ścieżkę do użycia jako jedyny zaufany.
pub fn save_pinned_certificate(url: &str, pem: &str) -> std::io::Result<PathBuf> {
    let parsed = url::Url::parse(url).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let raw = format!("{}_{}", parsed.host_str().unwrap_or_default(), parsed.port().unwrap_or(443));
    let safe: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    let dir = keystead_core::paths::certs_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{safe}.pem"));
    std::fs::write(&path, pem)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_roundtrip_keeps_fingerprint() {
        let der = vec![7u8; 300];
        assert_eq!(fingerprint_of_pem(&der_to_pem(&der)).unwrap(), fingerprint_of_der(&der));
        assert_eq!(fingerprint_of_der(&der).len(), 32 * 3 - 1);
    }
}
