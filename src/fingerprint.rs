//! Device fingerprints — trait and implementations for device identification.

use sha2::{Digest, Sha256};
use std::fmt::Write;

/// Trait for turning a request into a stable device identifier.
pub trait DeviceFingerprinter: Send + Sync {
    /// Generate a fingerprint for the given request.
    fn fingerprint(&self, _request: Option<&str>) -> String;
}

/// `UserAgentFingerprinter` — hashes the user agent with version numbers removed.
pub struct UserAgentFingerprinter;

impl UserAgentFingerprinter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UserAgentFingerprinter {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceFingerprinter for UserAgentFingerprinter {
    fn fingerprint(&self, request: Option<&str>) -> String {
        let user_agent = request.unwrap_or("");
        let normalised = normalise_user_agent(user_agent);
        hash_sha256(&normalised)
    }
}

/// `CookieFingerprinter` — uses a long-lived cookie to distinguish browsers.
pub struct CookieFingerprinter {
    cookie_name: String,
}

impl CookieFingerprinter {
    pub fn new(cookie_name: impl Into<String>) -> Self {
        Self {
            cookie_name: cookie_name.into(),
        }
    }

    pub fn with_cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }
}

impl Default for CookieFingerprinter {
    fn default() -> Self {
        Self::new("device")
    }
}

impl DeviceFingerprinter for CookieFingerprinter {
    fn fingerprint(&self, request: Option<&str>) -> String {
        let cookie_value = request.unwrap_or("");
        if cookie_value.is_empty() {
            // Generate a random value
            let random: u64 = rand::random();
            return hash_sha256(&format!("{random:x}"));
        }
        hash_sha256(cookie_value)
    }
}

/// Normalise a user agent by removing version numbers.
fn normalise_user_agent(ua: &str) -> String {
    let lower = ua.to_lowercase();
    // Remove dotted version numbers (e.g. 120.0.6099.109)
    let normalised = regex::Regex::new(r"\d+(?:\.\d+)+")
        .unwrap()
        .replace_all(&lower, "")
        .to_string();
    // Collapse whitespace
    let normalised = regex::Regex::new(r"\s+")
        .unwrap()
        .replace_all(&normalised, " ")
        .trim()
        .to_string();
    normalised
}

/// Hash a string using SHA-256.
fn hash_sha256(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in result {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_fingerprinter_ignores_versions() {
        let fingerprinter = UserAgentFingerprinter;
        let a = fingerprinter.fingerprint(Some("Mozilla/5.0 Chrome/120.0.6099.109 Safari/537.36"));
        let b = fingerprinter.fingerprint(Some("Mozilla/5.0 Chrome/121.0.6167.85 Safari/537.36"));
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn user_agent_fingerprinter_different_agents() {
        let fingerprinter = UserAgentFingerprinter;
        let a = fingerprinter.fingerprint(Some("Mozilla/5.0 Chrome/120.0.0.1"));
        let b = fingerprinter.fingerprint(Some("Mozilla/5.0 Firefox/121.0"));
        assert_ne!(a, b);
    }

    #[test]
    fn cookie_fingerprinter_stable_with_cookie() {
        let fingerprinter = CookieFingerprinter::new("test_device");
        let a = fingerprinter.fingerprint(Some("abc123"));
        let b = fingerprinter.fingerprint(Some("abc123"));
        assert_eq!(a, b);
        assert_eq!(a, hash_sha256("abc123"));
    }

    #[test]
    fn cookie_fingerprinter_creates_when_missing() {
        let fingerprinter = CookieFingerprinter::new("test_device");
        let result = fingerprinter.fingerprint(None);
        assert_eq!(result.len(), 64);
    }

    #[test]
    fn cookie_fingerprinter_custom_name() {
        let fingerprinter = CookieFingerprinter::new("my_device");
        let result = fingerprinter.fingerprint(Some("xyz"));
        assert_eq!(result, hash_sha256("xyz"));
    }

    #[test]
    fn normalise_removes_versions() {
        let result = normalise_user_agent("Mozilla/5.0 Chrome/120.0.6099.109");
        assert!(!result.contains("120"));
        assert!(!result.contains("6099"));
        assert!(!result.contains("109"));
    }
}
