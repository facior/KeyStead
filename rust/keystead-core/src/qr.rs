//! Kody QR: hasło (albo dane Wi-Fi) jako kod do zeskanowania telefonem – port core/qr.py.

use indexmap::IndexMap;

pub const SSID_FIELD: &str = "SSID";
pub const SECURITY_FIELD: &str = "Zabezpieczenia";

fn wifi_escape(value: &str) -> String {
    value.chars().fold(String::new(), |mut out, c| {
        if "\\;,:\"".contains(c) {
            out.push('\\');
        }
        out.push(c);
        out
    })
}

/// Kod „połącz z Wi-Fi” (format WIFI:…) dla wpisów z polem SSID.
pub fn wifi_payload(fields: &IndexMap<String, String>, password: &str) -> Option<String> {
    let ssid = fields.get(SSID_FIELD).map(|s| s.trim()).filter(|s| !s.is_empty())?;
    let security = fields.get(SECURITY_FIELD).map(|s| s.to_uppercase()).unwrap_or_default();
    let kind = if password.is_empty() { "nopass" } else if security.contains("WEP") { "WEP" } else { "WPA" };
    let mut payload = format!("WIFI:T:{kind};S:{};", wifi_escape(ssid));
    if !password.is_empty() {
        payload.push_str(&format!("P:{};", wifi_escape(password)));
    }
    Some(payload + ";")
}

/// Moduły kodu QR (wiersze, true = ciemny), bez marginesu.
pub fn matrix(text: &str) -> Option<Vec<Vec<bool>>> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    Some(colors.chunks(width).map(|row| row.iter().map(|c| *c == qrcode::Color::Dark).collect()).collect())
}

// ------------------------------------------------------------------ odczyt (wtyczka „Kod QR 2FA z obrazka”)
/// Największy obraz, jaki odczytujemy (zrzut 8K ma 7680×4320).
const MAX_SIDE: u32 = 10_000;
const MAX_ALLOC: u64 = 512 * 1024 * 1024;

/// Teksty wszystkich kodów QR na obrazku (PNG, JPEG, BMP, GIF, WebP). Obraz nie opuszcza komputera.
pub fn read_codes(bytes: &[u8]) -> Result<Vec<String>, String> {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_ALLOC);
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
    reader.limits(limits);
    let img = reader.decode().map_err(|_| "To nie jest obsługiwany obrazek (PNG, JPG, BMP, GIF lub WebP).".to_string())?.to_luma8();
    let (w, h) = img.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| img.get_pixel(x as u32, y as u32).0[0]);
    Ok(prepared.detect_grids().iter().filter_map(|g| g.decode().ok().map(|(_, text)| text)).filter(|t| !t.is_empty()).collect())
}

pub fn find_otpauth(texts: &[String]) -> Option<&str> {
    texts.iter().map(String::as_str).find(|t| t.len() >= 10 && t[..10].eq_ignore_ascii_case("otpauth://"))
}

/// Obraz ze schowka Windows (CF_DIB: nagłówek BITMAPINFO + piksele) jako plik BMP do dekodera.
pub fn dib_to_bmp(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([dib[o], dib[o + 1]]) as u32;
    let u32_at = |o: usize| u32::from_le_bytes(dib[o..o + 4].try_into().unwrap());
    let header = u32_at(0);
    if !(40..=124).contains(&header) || header as usize > dib.len() {
        return None;
    }
    let bits = u16_at(14);
    let compression = u32_at(16);
    let used = u32_at(32);
    let palette = if bits <= 8 { if used > 0 { used } else { 1 << bits } } else { used };
    // BI_BITFIELDS przy nagłówku 40 bajtów: maski kolorów stoją zaraz za nagłówkiem
    let masks = if header == 40 && (compression == 3 || compression == 6) { if compression == 6 { 16 } else { 12 } } else { 0 };
    let offset = 14 + header + masks + palette * 4;
    let total = 14 + dib.len() as u32;
    if offset > total {
        return None;
    }
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(dib);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_payload_escapes_and_picks_type() {
        let mut f = IndexMap::new();
        f.insert("SSID".to_string(), "Dom;1".to_string());
        f.insert("Zabezpieczenia".to_string(), "wpa2".to_string());
        assert_eq!(wifi_payload(&f, "a:b").unwrap(), "WIFI:T:WPA;S:Dom\\;1;P:a\\:b;;");
        assert_eq!(wifi_payload(&f, "").unwrap(), "WIFI:T:nopass;S:Dom\\;1;;");
        assert!(wifi_payload(&IndexMap::new(), "x").is_none());
    }

    fn png_of(text: &str) -> Vec<u8> {
        let m = matrix(text).unwrap();
        let (scale, quiet) = (4u32, 4u32);
        let n = (m.len() as u32 + quiet * 2) * scale;
        let img = image::GrayImage::from_fn(n, n, |x, y| {
            let (cx, cy) = ((x / scale) as i64 - quiet as i64, (y / scale) as i64 - quiet as i64);
            let dark = cx >= 0 && cy >= 0 && (cy as usize) < m.len() && (cx as usize) < m.len() && m[cy as usize][cx as usize];
            image::Luma([if dark { 0 } else { 255 }])
        });
        let mut out = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn reads_back_generated_code() {
        let uri = "otpauth://totp/Firma:jan?secret=JBSWY3DPEHPK3PXP&issuer=Firma";
        let codes = read_codes(&png_of(uri)).unwrap();
        assert_eq!(find_otpauth(&codes), Some(uri));
        assert!(read_codes(b"nie obrazek").is_err());
    }

    #[test]
    fn clipboard_dib_becomes_bmp() {
        let png = png_of("haslo");
        let img = image::load_from_memory(&png).unwrap().to_rgb8();
        let mut bmp = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut bmp), image::ImageFormat::Bmp).unwrap();
        let rebuilt = dib_to_bmp(&bmp[14..]).unwrap();
        assert_eq!(&rebuilt[10..14], &bmp[10..14], "przesunięcie pikseli");
        assert_eq!(read_codes(&rebuilt).unwrap(), vec!["haslo".to_string()]);
        assert!(dib_to_bmp(&[0; 10]).is_none());
    }

    #[test]
    fn matrix_is_square() {
        let m = matrix("haslo").unwrap();
        assert!(m.len() >= 21 && m.iter().all(|r| r.len() == m.len()));
    }
}
