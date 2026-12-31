//! Generator haseł i ocena siły – zachowanie jak w aplikacji 2.x (testy przeniesione z tests/test_generator_options.py,
//! ocena siły porównywana z wektorami z `rust/tools/make_strength_vectors.py`).

use keystead_core::generator::{
    check_master_password, evaluate_password_strength, generate_from_options, sanitize_extra_chars, GeneratorOptions,
    Mode, CHAR_GROUPS, LENGTH_MAX, LENGTH_MIN,
};
use serde_json::{json, Value};
use std::collections::HashSet;

fn set(s: &str) -> HashSet<char> {
    s.chars().collect()
}

#[test]
fn defaults_match_spec() {
    let o = GeneratorOptions::default();
    assert_eq!((o.mode, o.length, o.words, o.separator.as_str()), (Mode::Random, 20, 5, "-"));
    assert!(o.upper && o.lower && o.digits && o.special && o.avoid_ambiguous);
    assert!(!(o.minus || o.underline || o.space || o.brackets || o.latin1));
    assert!(o.capitalize && o.add_number);
}

#[test]
fn group_contents() {
    let names: Vec<_> = CHAR_GROUPS.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["upper", "lower", "digits", "minus", "underline", "space", "special", "brackets", "latin1"]);
    let get = |n: &str| CHAR_GROUPS.iter().find(|(k, _)| *k == n).unwrap().1.clone();
    assert_eq!(get("special"), "!\"#$%&'*+,./:;=?@\\^`|~");
    assert_eq!(get("brackets"), "[]{}()<>");
    assert!(!get("latin1").contains('\u{ad}'));
    assert_eq!(get("latin1").chars().count(), 94);
}

#[test]
fn only_checked_groups_and_each_present() {
    let o = GeneratorOptions { upper: false, lower: false, special: false, digits: true, minus: true, length: 40, ..Default::default() };
    for _ in 0..50 {
        let p = generate_from_options(&o).unwrap();
        assert_eq!(p.chars().count(), 40);
        assert!(set(&p).is_subset(&set("23456789-")));
        assert!(p.contains('-'));
    }
}

#[test]
fn exclude_removes_everywhere() {
    let o = GeneratorOptions { exclude: "abcABC123!".into(), include: "!xyz".into(), length: 128, ..Default::default() };
    let p = generate_from_options(&o).unwrap();
    assert!(set(&p).is_disjoint(&set("abcABC123!")));
    assert!(!set(&p).is_disjoint(&set("xyz")));
}

#[test]
fn custom_chars_not_filtered_by_ambiguous() {
    let o = GeneratorOptions { upper: false, lower: false, digits: false, special: false, include: "0O".into(), ..Default::default() };
    let p = generate_from_options(&o).unwrap();
    assert!(set(&p).is_subset(&set("0O")));
    assert_eq!(p.chars().count(), 20);
}

#[test]
fn empty_pool_is_an_error() {
    let o = GeneratorOptions { upper: false, lower: false, special: false, exclude: "0123456789".into(), ..Default::default() };
    assert!(generate_from_options(&o).is_err());
}

#[test]
fn length_clamped() {
    let len = |o: GeneratorOptions| generate_from_options(&o).unwrap().chars().count();
    assert_eq!(len(GeneratorOptions { length: 1, ..Default::default() }), LENGTH_MIN as usize);
    assert_eq!(len(GeneratorOptions { length: 10_000, ..Default::default() }), LENGTH_MAX as usize);
    let many = GeneratorOptions { minus: true, underline: true, brackets: true, latin1: true, length: 4, ..Default::default() };
    assert_eq!(len(many), 8);
}

#[test]
fn passphrase_separator_kept_verbatim_and_word_count() {
    let p = generate_from_options(&GeneratorOptions {
        mode: Mode::Passphrase, words: 3, separator: " - ".into(), add_number: false, ..Default::default()
    })
    .unwrap();
    assert_eq!(p.split(" - ").count(), 3);
    let p = generate_from_options(&GeneratorOptions {
        mode: Mode::Passphrase, words: 4, separator: ".".into(), add_number: false, ..Default::default()
    })
    .unwrap();
    assert_eq!(p.split('.').count(), 4);
}

#[test]
fn sanitize_extra_chars_keeps_printable_unique_bmp() {
    assert_eq!(sanitize_extra_chars("a\n\tab😀€a"), "ab€");
}

#[test]
fn from_value_is_forgiving() {
    let o = GeneratorOptions::from_value(&json!({"length": "20", "upper": "yes", "words": 99, "mode": "x",
        "separator": "------x", "minus": true, "unknown": 1}));
    assert_eq!((o.length, o.upper, o.words, o.mode, o.separator.as_str(), o.minus), (20, true, 10, Mode::Random, "-----", true));
    let sep = |s: &str| GeneratorOptions::from_value(&json!({ "separator": s })).separator;
    assert_eq!(sep("abcdefg"), "abcde");
    assert_eq!(sep(" - "), " - ");
    assert_eq!(sep("-\n-"), "--");
    assert_eq!(GeneratorOptions::from_value(&json!("garbage")), GeneratorOptions::default());
    assert_eq!(GeneratorOptions::from_value(&json!({"length": true})).length, 20);
    assert_eq!(GeneratorOptions::from_value(&json!({"length": 1})).length, LENGTH_MIN);
    let o2 = GeneratorOptions { length: 33, include: "#".into(), ..Default::default() };
    assert_eq!(GeneratorOptions::from_value(&o2.to_value()), o2);
}

#[test]
fn strength_matches_python() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/strength.json");
    let vectors: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut failures = Vec::new();
    for v in &vectors {
        let pw = v["password"].as_str().unwrap();
        let r = evaluate_password_strength(pw);
        let want = v["entropy"].as_f64().unwrap();
        if r.score != v["score"].as_u64().unwrap() as u8
            || (r.entropy - want).abs() > 0.051
            || r.feedback.len() != v["feedback_count"].as_u64().unwrap() as usize
            || check_master_password(pw).is_ok() != v["master_ok"].as_bool().unwrap()
        {
            failures.push(format!("{pw:?}: rust {} / {:.1} / {}, python {} / {want} / {}", r.score, r.entropy,
                r.feedback.len(), v["score"], v["feedback_count"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
