//! Generator haseł (tryb losowy w stylu KeePass i fraza ze słów EFF) oraz ocena siły hasła, która szacuje
//! entropię tak, jak widzi ją atakujący (popularne hasła, słowa, lata, sekwencje, powtórzenia, zamiany leet).

use fancy_regex::Regex;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::LazyLock;

pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const AMBIGUOUS: &str = "0Ool1I|";

pub const LENGTH_MIN: u32 = 4;
pub const LENGTH_MAX: u32 = 128;
pub const WORDS_MIN: u32 = 3;
pub const WORDS_MAX: u32 = 10;
pub const SEPARATOR_MAX: usize = 5;

static WORDLIST_TEXT: &str = include_str!("../data/wordlist_eff.txt");

/// Lista EFF Large Wordlist (7776 słów, ~12,9 bita na słowo).
pub static WORDLIST: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let words: Vec<&str> =
        WORDLIST_TEXT.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    assert!(words.len() >= 7776, "uszkodzona lista słów");
    words
});
static WORDSET: LazyLock<HashSet<&'static str>> = LazyLock::new(|| WORDLIST.iter().copied().collect());

fn bits_per_word() -> f64 {
    7776f64.log2()
}

/// Grupy znaków jak w KeePassie; kolejność = kolejność pól wyboru w oknie.
pub static CHAR_GROUPS: LazyLock<Vec<(&'static str, String)>> = LazyLock::new(|| {
    vec![
        ("upper", UPPERCASE.into()),
        ("lower", LOWERCASE.into()),
        ("digits", DIGITS.into()),
        ("minus", "-".into()),
        ("underline", "_".into()),
        ("space", " ".into()),
        ("special", "!\"#$%&'*+,./:;=?@\\^`|~".into()),
        ("brackets", "[]{}()<>".into()),
        ("latin1", (0xA1u32..0x100).filter(|&c| c != 0xAD).filter_map(char::from_u32).collect()),
    ]
});

/// Odpowiednik `str.isprintable()` z Pythona (przybliżenie bez tablic kategorii Unicode).
pub fn is_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    let u = c as u32;
    !(c.is_control()
        || c.is_whitespace()
        || u == 0xAD
        || (0x200B..=0x200F).contains(&u)
        || (0x202A..=0x202E).contains(&u)
        || (0x2060..=0x206F).contains(&u)
        || u == 0xFEFF
        || (0xFFF9..=0xFFFB).contains(&u)
        || (0xD800..=0xF8FF).contains(&u)
        || u == 0x0600
        || u == 0x061C)
}

/// Tylko znaki drukowalne do U+FFFF.
fn printable(text: &str) -> String {
    text.chars().filter(|&c| is_printable(c) && (c as u32) <= 0xFFFF).collect()
}

/// Zbiór znaków wpisany przez użytkownika („dodaj” / „nigdy nie używaj”): drukowalne, bez powtórzeń.
pub fn sanitize_extra_chars(text: &str) -> String {
    let mut seen = HashSet::new();
    printable(text).chars().filter(|c| seen.insert(*c)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Random,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratorOptions {
    pub mode: Mode,
    pub length: u32,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub minus: bool,
    pub underline: bool,
    pub space: bool,
    pub special: bool,
    pub brackets: bool,
    pub latin1: bool,
    pub avoid_ambiguous: bool,
    pub include: String,
    pub exclude: String,
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub add_number: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        GeneratorOptions {
            mode: Mode::Random,
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            minus: false,
            underline: false,
            space: false,
            special: true,
            brackets: false,
            latin1: false,
            avoid_ambiguous: true,
            include: String::new(),
            exclude: String::new(),
            words: 5,
            separator: "-".into(),
            capitalize: true,
            add_number: true,
        }
    }
}

impl GeneratorOptions {
    fn group_enabled(&self, name: &str) -> bool {
        match name {
            "upper" => self.upper,
            "lower" => self.lower,
            "digits" => self.digits,
            "minus" => self.minus,
            "underline" => self.underline,
            "space" => self.space,
            "special" => self.special,
            "brackets" => self.brackets,
            "latin1" => self.latin1,
            _ => false,
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "mode": if self.mode == Mode::Passphrase { "passphrase" } else { "random" },
            "length": self.length, "upper": self.upper, "lower": self.lower, "digits": self.digits,
            "minus": self.minus, "underline": self.underline, "space": self.space, "special": self.special,
            "brackets": self.brackets, "latin1": self.latin1, "avoid_ambiguous": self.avoid_ambiguous,
            "include": self.include, "exclude": self.exclude, "words": self.words, "separator": self.separator,
            "capitalize": self.capitalize, "add_number": self.add_number,
        })
    }

    /// Odczyt z pliku ustawień – nigdy nie zawodzi; złe lub brakujące pole = wartość domyślna.
    pub fn from_value(data: &Value) -> Self {
        let mut o = Self::default();
        let Some(map) = data.as_object() else { return o };
        let b = |k: &str, d: bool| map.get(k).and_then(Value::as_bool).unwrap_or(d);
        let i = |k: &str, d: u32| match map.get(k) {
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => {
                n.as_i64().map(|v| v.clamp(0, u32::MAX as i64) as u32).unwrap_or(u32::MAX)
            }
            _ => d,
        };
        let s = |k: &str, d: &str| map.get(k).and_then(Value::as_str).unwrap_or(d).to_string();
        o.mode = if map.get("mode").and_then(Value::as_str) == Some("passphrase") { Mode::Passphrase } else { Mode::Random };
        o.length = i("length", o.length).clamp(LENGTH_MIN, LENGTH_MAX);
        o.words = i("words", o.words).clamp(WORDS_MIN, WORDS_MAX);
        o.upper = b("upper", o.upper);
        o.lower = b("lower", o.lower);
        o.digits = b("digits", o.digits);
        o.minus = b("minus", o.minus);
        o.underline = b("underline", o.underline);
        o.space = b("space", o.space);
        o.special = b("special", o.special);
        o.brackets = b("brackets", o.brackets);
        o.latin1 = b("latin1", o.latin1);
        o.avoid_ambiguous = b("avoid_ambiguous", o.avoid_ambiguous);
        o.capitalize = b("capitalize", o.capitalize);
        o.add_number = b("add_number", o.add_number);
        o.include = sanitize_extra_chars(&s("include", ""));
        o.exclude = sanitize_extra_chars(&s("exclude", ""));
        // separator to tekst, nie zbiór – powtórzenia zostają
        o.separator = printable(&s("separator", "-")).chars().take(SEPARATOR_MAX).collect();
        o
    }
}

fn pick<T: Copy>(items: &[T]) -> T {
    items[OsRng.gen_range(0..items.len())]
}

fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = OsRng.gen_range(0..=i);
        items.swap(i, j);
    }
}

fn capitalize(word: &str) -> String {
    let mut c = word.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c.flat_map(char::to_lowercase)).collect(),
        None => String::new(),
    }
}

/// Fraza ze słów EFF (Diceware): 5 słów ≈ 64,6 bita (+ ~6,5 bita za liczbę).
pub fn generate_passphrase(word_count: u32, separator: &str, capitalize_words: bool, include_number: bool) -> String {
    let mut words: Vec<String> = (0..word_count.max(1))
        .map(|_| {
            let w = pick(&WORDLIST);
            if capitalize_words { capitalize(w) } else { w.to_string() }
        })
        .collect();
    if include_number {
        let num = OsRng.gen_range(10..100).to_string();
        let idx = OsRng.gen_range(0..words.len());
        words[idx].push_str(&num);
    }
    words.join(separator)
}

#[derive(Debug, PartialEq, Eq)]
pub struct EmptyPool;

impl std::fmt::Display for EmptyPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Brak znaków do losowania – zaznacz grupę znaków albo dodaj własne.")
    }
}

impl std::error::Error for EmptyPool {}

/// Hasło według ustawień okna generatora. Każda zaznaczona (niepusta) grupa i własne znaki dają co najmniej
/// jeden znak.
pub fn generate_from_options(opts: &GeneratorOptions) -> Result<String, EmptyPool> {
    if opts.mode == Mode::Passphrase {
        let words = opts.words.clamp(WORDS_MIN, WORDS_MAX);
        return Ok(generate_passphrase(words, &opts.separator, opts.capitalize, opts.add_number));
    }
    let excluded: HashSet<char> = opts.exclude.chars().collect();
    let mut groups: Vec<Vec<char>> = CHAR_GROUPS
        .iter()
        .filter(|(name, _)| opts.group_enabled(name))
        .map(|(_, chars)| {
            chars
                .chars()
                .filter(|c| !excluded.contains(c) && !(opts.avoid_ambiguous && AMBIGUOUS.contains(*c)))
                .collect::<Vec<_>>()
        })
        .filter(|g| !g.is_empty())
        .collect();
    // Własne znaki wpisał użytkownik – „unikaj mylących” ich nie dotyczy
    let custom: Vec<char> = sanitize_extra_chars(&opts.include).chars().filter(|c| !excluded.contains(c)).collect();
    if !custom.is_empty() {
        groups.push(custom);
    }
    if groups.is_empty() {
        return Err(EmptyPool);
    }
    let mut seen = HashSet::new();
    let pool: Vec<char> = groups.iter().flatten().copied().filter(|c| seen.insert(*c)).collect();
    let length = (opts.length.max(LENGTH_MIN).max(groups.len() as u32)).min(LENGTH_MAX) as usize;
    let mut chars: Vec<char> = groups.iter().map(|g| pick(g)).collect();
    while chars.len() < length {
        chars.push(pick(&pool));
    }
    shuffle(&mut chars);
    Ok(chars.into_iter().collect())
}

// --------------------------------------------------------------------- ocena siły
pub const COMMON_PASSWORDS: &[&str] = &[
    "password", "passw0rd", "haslo", "haslo1", "qwerty", "qwertyuiop", "azerty", "zaq12wsx", "zaq1",
    "1qaz2wsx", "admin", "administrator", "root", "welcome", "letmein", "login", "master", "secret",
    "dragon", "monkey", "football", "baseball", "soccer", "iloveyou", "princess", "sunshine", "shadow",
    "superman", "batman", "michael", "jennifer", "jordan", "hunter", "killer", "trustno1", "starwars",
    "pokemon", "minecraft", "freedom", "whatever", "computer", "internet", "samsung", "google", "abc123",
    "kocham", "kochamcie", "kochanie", "misiek", "misiaczek", "polska", "polska1", "zaq123", "qazwsx",
    "marcin", "mateusz", "kasia", "agnieszka", "piotr", "tomek", "lukasz", "michal", "krzysiek", "bartek",
    "kacper", "kuba", "ania", "monika", "magda", "karolina", "natalia", "zuzia", "slonko", "skarbie",
    "legia", "lech", "wisla", "barcelona", "liverpool", "arsenal", "chelsea", "juventus", "realmadrid",
    "matrix", "hello", "test", "testing", "summer", "winter", "spring", "autumn", "love", "lovely",
    "flower", "orange", "banana", "cheese", "cookie", "chocolate", "pepper", "ginger", "angel", "lucky",
    "tigger", "charlie", "buster", "maggie", "bailey", "daniel", "thomas", "robert", "andrew", "joshua",
];
const KEYBOARD_ROWS: [&str; 6] = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qwertzuiop", "yxcvbnm"];

const POPULAR: &str = "popularne hasło";
const WORD: &str = "słowo";
const YEAR: &str = "rok";
const SEQUENCE: &str = "sekwencja";
const REPEAT: &str = "powtórzenie";

fn leet(c: char) -> char {
    match c {
        '0' => 'o',
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '@' => 'a',
        '$' => 's',
        '!' => 'i',
        '|' => 'l',
        other => other,
    }
}

fn lower_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn char_pool_size(chars: &[char]) -> u32 {
    let mut pool = 0;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if chars.iter().any(|c| !c.is_alphanumeric() && (*c as u32) < 128) {
        pool += 33;
    }
    if chars.iter().any(|c| (*c as u32) > 127) {
        pool += 50;
    }
    pool.max(1)
}

/// Naiwna górna granica entropii (długość × log2 alfabetu) – tylko informacyjnie.
pub fn calculate_entropy(password: &str) -> f64 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    chars.len() as f64 * (char_pool_size(&chars) as f64).log2()
}

static PHRASE_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s\-_.,;:+/]+").unwrap());
static TRAILING_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+$").unwrap());
static YEAR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(19|20)\d{2}").unwrap());
static REPEAT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(.+?)\1{2,}|(.{2,}?)\2+").unwrap());

/// Jeśli hasło to fraza ze słów listy EFF – jej entropia, w przeciwnym razie 0.
fn passphrase_bits(password: &str) -> f64 {
    let mut tokens = Vec::new();
    let mut last = 0;
    for m in PHRASE_SPLIT.find_iter(password).flatten() {
        tokens.push(&password[last..m.start()]);
        last = m.end();
    }
    tokens.push(&password[last..]);
    let tokens: Vec<&str> = tokens.into_iter().filter(|t| !t.is_empty()).collect();
    if tokens.len() < 3 {
        return 0.0;
    }
    let mut bits = 0.0;
    for tok in tokens {
        let core = TRAILING_DIGITS.replace(tok, "").to_lowercase();
        if !WORDSET.contains(core.as_str()) {
            return 0.0;
        }
        bits += bits_per_word();
        if core != tok.to_lowercase() {
            bits += 3.3;
        }
    }
    bits
}

struct Pattern {
    start: usize,
    end: usize,
    bits: f64,
    kind: &'static str,
}

fn char_index(text: &str, byte: usize) -> usize {
    text[..byte].chars().count()
}

fn find_all(haystack: &[char], needle: &[char]) -> Vec<usize> {
    if needle.len() > haystack.len() {
        return Vec::new();
    }
    (0..=haystack.len() - needle.len()).filter(|&i| &haystack[i..i + needle.len()] == needle).collect()
}

fn find_patterns(password: &str) -> Vec<Pattern> {
    let pw: Vec<char> = password.chars().collect();
    let lower: Vec<char> = pw.iter().map(|&c| lower_char(c)).collect();
    let leeted: Vec<char> = lower.iter().map(|&c| leet(c)).collect();
    let n = pw.len();
    let mut found = Vec::new();

    // 1. Popularne hasła (także w wersji leet)
    let mut common: Vec<&str> = COMMON_PASSWORDS.to_vec();
    common.sort();
    common.dedup();
    let common_bits = (COMMON_PASSWORDS.len() as f64).log2();
    for word in common {
        let w: Vec<char> = word.chars().collect();
        for (is_leet, text) in [(false, &lower), (true, &leeted)] {
            for start in find_all(text, &w) {
                let seg = &pw[start..start + w.len()];
                let seg_lower: String = seg.iter().map(|&c| lower_char(c)).collect();
                let bits = common_bits
                    + if seg.iter().any(|c| c.is_uppercase()) { 1.0 } else { 0.0 }
                    + if is_leet && seg_lower != word { 1.0 } else { 0.0 };
                found.push(Pattern { start, end: start + w.len(), bits, kind: POPULAR });
            }
        }
    }

    // 2. Słowa ze słownika (min. 4 litery)
    for i in 0..n {
        let mut j = n.min(i + 12);
        while j > i + 3 {
            let a: String = leeted[i..j].iter().collect();
            let b: String = lower[i..j].iter().collect();
            if WORDSET.contains(a.as_str()) || WORDSET.contains(b.as_str()) {
                let upper = if pw[i..j].iter().any(|c| c.is_uppercase()) { 1.0 } else { 0.0 };
                found.push(Pattern { start: i, end: j, bits: bits_per_word() + upper, kind: WORD });
                break;
            }
            j -= 1;
        }
    }

    // 3. Lata
    for m in YEAR_RE.find_iter(password).flatten() {
        found.push(Pattern { start: char_index(password, m.start()), end: char_index(password, m.end()), bits: 6.6, kind: YEAR });
    }

    // 4. Sekwencje: abcd, 4321, qwerty, asdf…
    let is_seq = |a: char, b: char| {
        if (a as i64 - b as i64).abs() == 1 && a.is_alphanumeric() && b.is_alphanumeric() {
            return true;
        }
        let ab: String = [a, b].iter().collect();
        let ba: String = [b, a].iter().collect();
        KEYBOARD_ROWS.iter().any(|row| row.contains(&ab) || row.contains(&ba))
    };
    let mut i = 0;
    while i + 1 < n {
        let mut j = i;
        while j + 1 < n && is_seq(lower[j], lower[j + 1]) {
            j += 1;
        }
        if j - i + 1 >= 3 {
            found.push(Pattern { start: i, end: j + 1, bits: 4.0 + ((j - i + 1) as f64).log2(), kind: SEQUENCE });
            i = j + 1;
        } else {
            i += 1;
        }
    }

    // 5. Powtórzenia: aaaa, abcabc
    for caps in REPEAT_RE.captures_iter(password).flatten() {
        let whole = caps.get(0).unwrap();
        let unit = caps.get(1).or_else(|| caps.get(2)).unwrap().as_str();
        let unit_chars: Vec<char> = unit.chars().collect();
        let whole_len = whole.as_str().chars().count() as f64;
        let ulen = unit_chars.len() as f64;
        let bits = ulen * (char_pool_size(&unit_chars) as f64).log2() + (whole_len / ulen + 1.0).log2();
        found.push(Pattern {
            start: char_index(password, whole.start()),
            end: char_index(password, whole.end()),
            bits,
            kind: REPEAT,
        });
    }
    found
}

/// Entropia z perspektywy atakującego: najtańsze pokrycie hasła wzorcami.
fn estimate_bits(password: &str) -> f64 {
    let chars: Vec<char> = password.chars().collect();
    let pool_bits = (char_pool_size(&chars) as f64).log2();
    let n = chars.len();
    let patterns = find_patterns(password);
    let mut best = vec![f64::INFINITY; n + 1];
    best[0] = 0.0;
    for i in 0..n {
        if best[i].is_infinite() {
            continue;
        }
        best[i + 1] = best[i + 1].min(best[i] + pool_bits);
        for p in patterns.iter().filter(|p| p.start == i) {
            best[p.end] = best[p.end].min(best[i] + p.bits);
        }
    }
    let matched = patterns.iter().filter(|p| p.kind == POPULAR || p.kind == WORD).count();
    best[n] + if matched > 0 { ((matched + 1) as f64).log2() } else { 0.0 }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Strength {
    /// 0 (bardzo słabe) … 4 (bardzo silne)
    pub score: u8,
    pub label: &'static str,
    pub color: &'static str,
    /// Szacowana entropia w bitach (zaokrąglona do 0,1).
    pub entropy: f64,
    pub feedback: Vec<&'static str>,
}

/// Ocena 0–4: <28 bitów bardzo słabe, <45 słabe, <60 średnie, <75 silne, ≥75 bardzo silne.
pub fn evaluate_password_strength(password: &str) -> Strength {
    if password.is_empty() {
        return Strength { score: 0, label: "Brak hasła", color: "#e74c3c", entropy: 0.0, feedback: vec!["Wprowadź hasło."] };
    }
    let phrase = passphrase_bits(password);
    let entropy = if phrase > 0.0 { phrase } else { estimate_bits(password) };
    let score = match entropy {
        e if e < 28.0 => 0,
        e if e < 45.0 => 1,
        e if e < 60.0 => 2,
        e if e < 75.0 => 3,
        _ => 4,
    };
    let (label, color) = [
        ("Bardzo słabe", "#e74c3c"),
        ("Słabe", "#e67e22"),
        ("Średnie", "#f1c40f"),
        ("Silne", "#2ecc71"),
        ("Bardzo silne", "#27ae60"),
    ][score as usize];
    let kinds: HashSet<&str> =
        if phrase > 0.0 { HashSet::new() } else { find_patterns(password).iter().map(|p| p.kind).collect() };
    let mut feedback = Vec::new();
    if phrase > 0.0 && score < 3 {
        feedback.push("Fraza ma za mało słów – użyj co najmniej 5 losowych słów.");
    }
    if kinds.contains(POPULAR) {
        feedback.push("Zawiera popularne hasło – jest w słownikach ataków.");
    }
    if kinds.contains(YEAR) {
        feedback.push("Lata i daty łatwo zgadnąć.");
    }
    if kinds.contains(SEQUENCE) || kinds.contains(REPEAT) {
        feedback.push("Unikaj sekwencji (abc, 123, qwerty) i powtórzeń.");
    }
    if score < 3 && password.chars().count() < 14 {
        feedback.push("Wydłuż hasło – najlepiej do 16+ losowych znaków lub 5-6 losowych słów.");
    }
    Strength { score, label, color, entropy: (entropy * 10.0).round() / 10.0, feedback }
}

pub const MASTER_MIN_LENGTH: usize = 12;
pub const MASTER_MIN_SCORE: u8 = 3;

/// Polityka hasła głównego: co najmniej 12 znaków i ocena „silne”. `Err` niesie komunikat dla użytkownika.
pub fn check_master_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MASTER_MIN_LENGTH {
        return Err(format!("Hasło główne musi mieć co najmniej {MASTER_MIN_LENGTH} znaków."));
    }
    let r = evaluate_password_strength(password);
    if r.score < MASTER_MIN_SCORE {
        let hint = r.feedback.join(" ");
        return Err(format!("Hasło główne jest zbyt słabe ({}, ~{} bitów). {hint}", r.label, r.entropy).trim().to_string());
    }
    Ok(())
}
