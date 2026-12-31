//! Karta awaryjna (A4 do wydruku): wszystko, czego Ty lub bliscy potrzebujecie, żeby dostać się do sejfu,
//! gdy zapomnisz hasła, zepsuje się komputer albo Ciebie zabraknie.
//!
//! Strona powstaje jako samodzielny dokument HTML (bez zewnętrznych zasobów, kod QR jako SVG),
//! który aplikacja zapisuje do PDF silnikiem WebView. Hasło główne NIGDY nie jest drukowane – karta ma
//! tylko miejsce, by wpisać je ręcznie, jeśli użytkownik tak zdecyduje.

use crate::qr;

/// Strona projektu – stąd karta każe pobrać aplikację, gdy sejf nie jest na serwerze.
pub const APP_REPOSITORY_URL: &str = "https://github.com/facior/KeyStead";

#[derive(Debug, Clone, Default)]
pub struct CardInfo {
    pub vault_name: String,
    /// Sejf na serwerze KeyStead (inaczej plik).
    pub server: bool,
    /// Ścieżka pliku sejfu albo adres serwera.
    pub location: String,
    /// Login na serwerze.
    pub account: String,
    pub keyfile: bool,
    pub yubikey: bool,
    /// Świeżo utworzony kod odzyskiwania (jeśli użytkownik chciał go na karcie).
    pub recovery_code: String,
    /// Sejf ma kod odzyskiwania (ale nie jest drukowany).
    pub has_recovery: bool,
    /// Firma może przywrócić dostęp.
    pub org_recovery: bool,
    pub download_url: String,
    /// Miejsce na ręczne wpisanie hasła głównego.
    pub password_box: bool,
}

/// Skąd pobrać aplikację na nowym komputerze: z serwera sejfu albo ze strony projektu.
pub fn download_url(server_url: Option<&str>) -> String {
    match server_url {
        Some(url) => format!("{}/download", url.trim_end_matches('/')),
        None => format!("{APP_REPOSITORY_URL}/releases/latest"),
    }
}

/// Dokument HTML karty (`date` w formacie dd.mm.rrrr).
pub fn render_html(info: &CardInfo, date: &str) -> String {
    crate::i18n::with_catalog(|c| render_html_in(c, info, date))
}

/// Karta w języku katalogu `c` (teksty i klucze jak w `core/emergency_card.py`).
pub fn render_html_in(c: &crate::i18n::Catalog, info: &CardInfo, date: &str) -> String {
    let mut out = String::new();
    let b = &mut out;
    let p = |b: &mut String, class: &str, text: &str| b.push_str(&format!("<p class=\"{class}\">{}</p>\n", esc(text)));
    let section = |b: &mut String, title: &str| b.push_str(&format!("</section>\n<section><h2>{}</h2>\n", esc(title)));

    // Nagłówek (zamykający </section> pierwszej sekcji domyka ten pusty blok)
    p(b, "title", &c.t("KeyStead – karta awaryjna", &[]));
    p(b, "meta", &c.t("Sejf: {name}   ·   Utworzono: {date}", &[("name", info.vault_name.as_str()), ("date", date)]));
    p(b, "small warn", &c.t("Przechowuj tę kartę w bezpiecznym miejscu (sejf domowy, u zaufanej osoby lub notariusza). Kto ma \
                        tę kartę i hasło główne, ma dostęp do wszystkich Twoich haseł.", &[]));
    b.push_str("<section class=\"head\">");

    section(b, &c.t("Gdzie jest sejf", &[]));
    if info.server {
        p(b, "strong", &c.t("Serwer KeyStead: {url}", &[("url", info.location.as_str())]));
        if !info.account.is_empty() {
            p(b, "", &c.t("Login: {account}", &[("account", info.account.as_str())]));
        }
        p(b, "small muted", &c.t("Na nowym komputerze potrzebny jest kod aktywacyjny od administratora serwera.", &[]));
    } else {
        p(b, "strong path", &c.t("Plik sejfu: {path}", &[("path", info.location.as_str())]));
        p(b, "small muted", &c.t("Kopie zapasowe sejfu (jeśli są włączone) są w chmurze lub na dysku wskazanym w Ustawieniach \
                             → Kopie i chmura.", &[]));
    }

    section(b, &c.t("Co jest potrzebne do otwarcia", &[]));
    p(b, "item", &c.t("• hasło główne", &[]));
    if info.keyfile {
        p(b, "item", &c.t("• plik-klucz (ten sam plik, który wskazujesz przy logowaniu – zrób jego kopię!)", &[]));
    }
    if info.yubikey {
        p(b, "item", &c.t("• klucz YubiKey (dotknięcie przy otwieraniu)", &[]));
    }
    if info.password_box {
        p(b, "small muted gap", &c.t("Hasło główne – wpisz ręcznie, tylko jeśli chcesz (np. dla bliskich w kopercie):", &[]));
        b.push_str("<div class=\"box\"></div>\n");
    }

    section(b, &c.t("Gdy zapomnisz hasła głównego", &[]));
    if !info.recovery_code.is_empty() {
        p(b, "", &c.t("Kod odzyskiwania (pozwala ustawić nowe hasło główne):", &[]));
        p(b, "code", &info.recovery_code);
        p(b, "small muted", &c.t("Na ekranie logowania kliknij „Nie pamiętam hasła” i wpisz ten kod.", &[]));
        if info.yubikey {
            p(b, "small muted", &c.t("Kod odzyskiwania otwiera sejf także bez klucza YubiKey.", &[]));
        }
    } else if info.has_recovery {
        p(b, "", &c.t("Sejf ma kod odzyskiwania – przechowujesz go osobno (nie jest wydrukowany na tej karcie).", &[]));
    } else {
        p(b, "warn", &c.t("Sejf NIE ma kodu odzyskiwania – zapomniane hasło oznacza utratę dostępu. Utwórz kod: Ustawienia → \
                      Odzyskiwanie dostępu.", &[]));
    }
    if info.org_recovery {
        p(b, "small muted", &c.t("Dostęp może też przywrócić administrator serwera firmy.", &[]));
    }

    section(b, &c.t("Jak otworzyć sejf na nowym komputerze", &[]));
    b.push_str("<div class=\"steps\"><div class=\"list\">\n");
    p(b, "item", &c.t("1. Pobierz i zainstaluj KeyStead Manager (kod QR obok).", &[]));
    p(b, "item", &c.t(if info.server {
        "2. Uruchom program i wybierz zakładkę „Serwer” – podaj adres i kod aktywacyjny."
    } else {
        "2. Wybierz zakładkę „Odblokuj sejf” i wskaż plik sejfu (albo jego kopię)."
    }, &[]));
    p(b, "item", &c.t("3. Wpisz hasło główne – albo kliknij „Nie pamiętam hasła” i użyj kodu odzyskiwania.", &[]));
    b.push_str("</div>\n");
    if !info.download_url.is_empty() {
        if let Some(svg) = qr_svg(&info.download_url) {
            b.push_str(&format!("<div class=\"qr\">{svg}<p class=\"url\">{}</p></div>\n", esc(&info.download_url)));
        }
    }
    b.push_str("</div>\n</section>\n");
    p(b, "footer", &c.t("KeyStead Manager – karta awaryjna. Nie wysyłaj jej zdjęcia ani skanu przez internet.", &[]));

    let (lang, title) = (c.language(), esc(&c.t("KeyStead – karta awaryjna", &[])));
    format!("<!DOCTYPE html>\n<html lang=\"{lang}\"><head><meta charset=\"utf-8\"><title>{title}</title>\
             <style>{STYLE}</style></head>\n<body><main class=\"page\">\n{out}</main></body></html>\n")
}

/// Kolory jak w karcie z wersji 2.x: atrament, szary opis, granatowy akcent, linie, czerwone ostrzeżenia.
const STYLE: &str = "\
@page{size:A4;margin:0}\
*{box-sizing:border-box;margin:0;padding:0}\
html,body{background:#fff}\
body{font-family:'Segoe UI',Arial,sans-serif;color:#111827;font-size:11.5pt;line-height:1.35;\
-webkit-print-color-adjust:exact;print-color-adjust:exact}\
.page{width:210mm;height:296.5mm;padding:15mm;display:flex;flex-direction:column;overflow:hidden}\
p{margin-bottom:4pt;overflow-wrap:anywhere}\
.title{font-size:22pt;font-weight:700;line-height:1.2;margin-bottom:2pt}\
.meta{color:#4b5563;font-size:10.5pt;margin-bottom:3pt;white-space:pre-wrap}\
.small{font-size:10.5pt}.muted{color:#4b5563}.warn{color:#b91c1c}\
.strong{font-size:12.5pt;font-weight:700}\
.item{margin-bottom:1.5pt}.gap{margin-top:5pt}\
.head{display:none}section{border-top:1px solid #9ca3af;margin-top:9pt;padding-top:7pt}\
h2{color:#4338ca;font-size:14.4pt;font-weight:700;margin-bottom:4pt}\
.box{border:1px solid #9ca3af;height:12mm;margin:2pt 0 6pt}\
.code{font-size:19pt;font-weight:700;color:#4338ca;letter-spacing:.03em}\
.steps{display:flex;gap:7mm;align-items:flex-start}.list{flex:1}\
.qr{width:44mm;text-align:right}.qr svg{display:block;width:44mm;height:44mm}\
.url{font-size:7.7pt;color:#4b5563;margin-top:2pt}\
.footer{margin-top:auto;font-size:8.6pt;color:#4b5563}";

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pl() -> crate::i18n::Catalog {
        crate::i18n::Catalog::new("pl")
    }

    #[test]
    fn english_card() {
        let html = render_html_in(&crate::i18n::Catalog::new("en"), &file_card(), "31.12.2026");
        assert!(html.contains("<html lang=\"en\">"));
        assert!(html.contains("Where the vault is"));
        assert!(html.contains("Vault: Dom &lt;rodzina&gt;   ·   Created: 31.12.2026"));
        assert!(!html.contains("Gdzie jest sejf"));
    }

    fn file_card() -> CardInfo {
        CardInfo {
            vault_name: "Dom <rodzina>".into(),
            location: r"C:\Users\Ala\Dokumenty\dom.vault".into(),
            download_url: download_url(None),
            password_box: true,
            ..Default::default()
        }
    }

    #[test]
    fn download_url_points_at_server_or_releases() {
        assert_eq!(download_url(Some("https://vault.example.pl/")), "https://vault.example.pl/download");
        assert_eq!(download_url(Some("https://vault.example.pl")), "https://vault.example.pl/download");
        assert_eq!(download_url(None), "https://github.com/facior/KeyStead/releases/latest");
    }

    #[test]
    fn file_card_has_sections_escaped_name_and_qr() {
        let html = render_html_in(&pl(), &file_card(), "31.12.2026");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("KeyStead – karta awaryjna"));
        assert!(html.contains("Sejf: Dom &lt;rodzina&gt;"), "nazwa sejfu musi być escapowana");
        assert!(!html.contains("<rodzina>"));
        assert!(html.contains("Utworzono: 31.12.2026"));
        for section in ["Gdzie jest sejf", "Co jest potrzebne do otwarcia", "Gdy zapomnisz hasła głównego",
                        "Jak otworzyć sejf na nowym komputerze"] {
            assert!(html.contains(section), "brak sekcji {section}");
        }
        assert!(html.contains(r"Plik sejfu: C:\Users\Ala\Dokumenty\dom.vault"));
        assert!(html.contains("Sejf NIE ma kodu odzyskiwania"));
        assert!(html.contains("Odblokuj sejf"));
        assert!(html.contains("class=\"box\""), "pole na ręczne wpisanie hasła");
        assert!(html.contains("<svg") && html.contains("https://github.com/facior/KeyStead/releases/latest"));
        assert!(html.contains("Nie wysyłaj jej zdjęcia ani skanu przez internet."));
        assert!(!html.contains("<script"), "karta nie potrzebuje skryptów");
    }

    #[test]
    fn server_card_with_new_code_yubikey_and_keyfile() {
        let info = CardInfo {
            vault_name: "Firma".into(),
            server: true,
            location: "https://vault.example.pl".into(),
            account: "ala".into(),
            keyfile: true,
            yubikey: true,
            recovery_code: "ABCD-EFGH-IJKL".into(),
            has_recovery: true,
            org_recovery: true,
            download_url: download_url(Some("https://vault.example.pl")),
            password_box: false,
        };
        let html = render_html_in(&pl(), &info, "01.01.2027");
        assert!(html.contains("Serwer KeyStead: https://vault.example.pl"));
        assert!(html.contains("Login: ala"));
        assert!(html.contains("kod aktywacyjny od administratora"));
        assert!(html.contains("plik-klucz") && html.contains("klucz YubiKey"));
        assert!(html.contains("ABCD-EFGH-IJKL"));
        assert!(html.contains("także bez klucza YubiKey"));
        assert!(html.contains("administrator serwera firmy"));
        assert!(html.contains("zakładkę „Serwer”"));
        assert!(!html.contains("class=\"box\""));
        assert!(html.contains("https://vault.example.pl/download"));
    }

    #[test]
    fn stored_code_is_mentioned_but_not_printed() {
        let info = CardInfo { has_recovery: true, ..file_card() };
        let html = render_html_in(&pl(), &info, "31.12.2026");
        assert!(html.contains("przechowujesz go osobno"));
        assert!(!html.contains("Sejf NIE ma kodu"));
    }

    #[test]
    fn qr_svg_decodes_back_to_the_download_url() {
        let svg = qr_svg("https://github.com/facior/KeyStead/releases/latest").unwrap();
        // Rasteryzujemy ścieżkę modułów i czytamy kod tym samym czytnikiem, którego używa aplikacja.
        let modules = qr::matrix("https://github.com/facior/KeyStead/releases/latest").unwrap();
        let n = modules.len() + 8;
        let scale = 8;
        let mut img = image::GrayImage::from_pixel((n * scale) as u32, (n * scale) as u32, image::Luma([255]));
        for (x, y, w) in svg_runs(&svg) {
            for dx in 0..w * scale {
                for dy in 0..scale {
                    img.put_pixel((x * scale + dx) as u32, (y * scale + dy) as u32, image::Luma([0]));
                }
            }
        }
        let mut png = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        assert_eq!(qr::read_codes(&png).unwrap(), vec!["https://github.com/facior/KeyStead/releases/latest".to_string()]);
    }

    /// Odcinki `M{x} {y}h{w}` ze ścieżki SVG.
    fn svg_runs(svg: &str) -> Vec<(usize, usize, usize)> {
        let d = svg.split("d=\"").nth(1).unwrap().split('"').next().unwrap();
        d.split('M').filter(|s| !s.is_empty()).map(|s| {
            let (xy, rest) = s.split_once('h').unwrap();
            let (x, y) = xy.split_once(' ').unwrap();
            let w = rest.split('v').next().unwrap();
            (x.parse().unwrap(), y.parse().unwrap(), w.parse().unwrap())
        }).collect()
    }
}

/// Kod QR jako SVG (margines 4 moduły); ciemne moduły łączone w poziome odcinki.
fn qr_svg(text: &str) -> Option<String> {
    let rows = qr::matrix(text)?;
    let n = rows.len() + 8;
    let mut d = String::new();
    for (y, row) in rows.iter().enumerate() {
        let mut x = 0;
        while x < row.len() {
            if row[x] {
                let start = x;
                while x < row.len() && row[x] {
                    x += 1;
                }
                d.push_str(&format!("M{} {}h{}v1h-{}z", start + 4, y + 4, x - start, x - start));
            } else {
                x += 1;
            }
        }
    }
    Some(format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {n} {n}\" shape-rendering=\"crispEdges\">\
                  <rect width=\"{n}\" height=\"{n}\" fill=\"#fff\"/><path fill=\"#000\" d=\"{d}\"/></svg>"))
}
