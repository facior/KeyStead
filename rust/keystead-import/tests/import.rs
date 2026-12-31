//! Zgodność z importerami 2.x: każdy plik z tests/fixtures daje te same wpisy co Python
//! (expected.json wygenerowany przez tools/make_import_vectors.py).

use std::path::PathBuf;

use keystead_import::{apply_import, detect_importer, run_import, tidy_login, ImportItem, Strategy};
use serde_json::Value;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn item_json(i: &ImportItem) -> Value {
    serde_json::json!({
        "title": i.title, "category": i.category, "username": i.username, "password": i.password, "url": i.url,
        "totp_secret": i.totp_secret, "notes": i.notes, "tags": i.tags,
        "custom_fields": i.custom_fields.iter().map(|(k, v)| vec![k.clone(), v.clone()]).collect::<Vec<_>>(),
        "favorite": i.favorite,
    })
}

#[test]
fn matches_python_importers() {
    let dir = fixtures();
    let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(dir.join("expected.json")).unwrap()).unwrap();
    assert_eq!(cases.len(), 23, "liczba przypadków w expected.json");
    let mut failures = Vec::new();
    for case in &cases {
        let file = case["file"].as_str().unwrap();
        let path = dir.join(file);
        let keyfile = case["keyfile"].as_str().map(|k| dir.join(k));
        let label = format!("{file} (hasło {:?})", case["password"]);
        let detected = detect_importer(&path).map(|i| i.name());
        if detected != case["detected"].as_str() {
            failures.push(format!("{label}: wykryto {detected:?}"));
        }
        let result = run_import(&path, None, case["password"].as_str(), keyfile.as_deref());
        if result.source_format != case["format"].as_str().unwrap() {
            failures.push(format!("{label}: format {}", result.source_format));
        }
        if Value::from(result.errors.clone()) != case["errors"] || result.success != case["success"].as_bool().unwrap() {
            failures.push(format!("{label}: błędy {:?}, success {}", result.errors, result.success));
        }
        let items: Vec<Value> = result.items.iter().map(item_json).collect();
        let expected = case["items"].as_array().unwrap();
        if items.len() != expected.len() {
            failures.push(format!("{label}: {} wpisów zamiast {}", items.len(), expected.len()));
        }
        for (got, want) in items.iter().zip(expected) {
            if got != want {
                failures.push(format!("{label}:\n  jest:     {got}\n  powinno:  {want}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn tidy_login_strips_matching_site_prefix() {
    assert_eq!(tidy_login("--", "slack.com, jan@firma.pl", "https://www.slack.com/login"), ("slack.com".into(), "jan@firma.pl".into()));
    // domena z loginu nie pasuje do adresu – login zostaje
    assert_eq!(tidy_login("Poczta", "onet.pl, jan", "https://wp.pl"), ("Poczta".into(), "onet.pl, jan".into()));
    assert_eq!(tidy_login("", "jan", ""), ("".into(), "jan".into()));
}

#[test]
fn apply_import_strategies() {
    use keystead_core::vault::Vault;
    let item = |title: &str, password: &str| ImportItem { title: title.into(), username: "jan".into(), password: password.into(), url: "https://a.pl/".into(), ..Default::default() };
    let mut vault = Vault::new("t");
    let first = apply_import(&mut vault, &[item("A", "p1"), item("Nowa", "x")], Strategy::Skip);
    assert_eq!((first.added, first.skipped), (2, 0));
    let skipped = apply_import(&mut vault, &[item("a", "p2")], Strategy::Skip);
    assert_eq!((skipped.added, skipped.skipped), (0, 1));
    let updated = apply_import(&mut vault, &[ImportItem { url: "https://A.pl".into(), ..item("A ", "p2") }], Strategy::Update);
    assert_eq!(updated.updated, 1);
    let a = vault.entries.values().find(|e| e.title == "A").unwrap();
    assert_eq!(a.password, "p2");
    assert_eq!(a.password_history.len(), 1, "stare hasło trafia do historii");
    let all = apply_import(&mut vault, &[item("A", "p3")], Strategy::AddAll);
    assert_eq!(all.added, 1);
    assert_eq!(vault.entries.len(), 3);
}

#[test]
fn rejects_hostile_kdbx_parameters() {
    let dir = std::env::temp_dir().join(format!("ks-import-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut data = std::fs::read(fixtures().join("test_db_kdbx4_with_password_argon2.kdbx")).unwrap();
    // podmiana pamięci Argon2 (klucz "M") na 64 GiB – plik musi zostać odrzucony przed liczeniem klucza
    let pos = data.windows(5).position(|w| w == b"\x01\x00\x00\x00M").expect("klucz M");
    let value_at = pos + 5 + 4; // długość nazwy + nazwa, potem długość wartości
    data[value_at..value_at + 8].copy_from_slice(&(64u64 << 30).to_le_bytes());
    let path = dir.join("bomb.kdbx");
    std::fs::write(&path, &data).unwrap();
    let result = run_import(&path, None, Some("demopass"), None);
    assert!(!result.success);
    assert!(result.errors[0].contains("Argon2"), "{:?}", result.errors);
    std::fs::remove_dir_all(&dir).ok();
}
