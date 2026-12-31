//! Have I Been Pwned (zakresy skrótów, k-anonimowość): do sieci trafia tylko 5 znaków SHA-1 hasła.

use std::time::Duration;

use keystead_core::audit::BreachSource;

pub const HIBP_API_URL: &str = "https://api.pwnedpasswords.com/range/";

pub struct Hibp {
    client: Option<reqwest::blocking::Client>,
}

impl Hibp {
    pub fn new() -> Self {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(6))
            .user_agent("KeyStead-Manager")
            .build()
            .ok();
        Self { client }
    }
}

impl Default for Hibp {
    fn default() -> Self {
        Self::new()
    }
}

impl BreachSource for Hibp {
    fn range(&mut self, prefix: &str) -> Option<String> {
        // dopełnienie odpowiedzi chroni przed analizą jej rozmiaru
        let resp = self.client.as_ref()?.get(format!("{HIBP_API_URL}{prefix}")).header("Add-Padding", "true").send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.text().ok()
    }
}
