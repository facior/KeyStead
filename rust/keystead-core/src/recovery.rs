//! Kod odzyskiwania: 30 znaków z alfabetu bez mylących 0/O, 1/I (150 bitów), w grupach po 5.

use rand::Rng;

pub const ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const GROUPS: usize = 6;
pub const GROUP_LEN: usize = 5;

pub fn normalize_recovery_code(code: &str) -> String {
    code.to_uppercase().chars().filter(|c| ALPHABET.contains(*c)).collect()
}

pub fn generate_recovery_code() -> String {
    let alphabet: Vec<char> = ALPHABET.chars().collect();
    let mut rng = rand::rngs::OsRng;
    let raw: Vec<char> = (0..GROUPS * GROUP_LEN).map(|_| alphabet[rng.gen_range(0..alphabet.len())]).collect();
    raw.chunks(GROUP_LEN).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_code_has_six_groups_of_five_and_normalizes_to_itself() {
        let code = generate_recovery_code();
        assert_eq!(code.split('-').count(), GROUPS);
        assert!(code.split('-').all(|g| g.len() == GROUP_LEN));
        assert_eq!(normalize_recovery_code(&code), code.replace('-', ""));
    }
}
