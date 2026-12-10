//! Login attempt history — the baseline that history-based security checks
//! need in order to distinguish a genuinely new device/country from a repeat
//! login.
//!
//! The PHP package queries an Eloquent table (`LoginHistory`). This crate
//! abstracts that behind [`AttemptHistory`]. [`MemoryHistory`] is provided for
//! development, tests, and single-process demos; applications that need
//! history to survive restarts should implement [`AttemptHistory`] on top of
//! their database and load recent entries.

use crate::attempt::LoginAttempt;
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;

/// A recorded login attempt summary kept in history.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// Stable key identifying the authenticatable (see [`user_key`]).
    pub user_key: String,
    /// Raw IP address, when recorded.
    pub ip: Option<String>,
    /// SHA-256 hash of the IP, used for matching without storing the raw IP.
    pub ip_hash: Option<String>,
    /// ISO country code reported by the provider.
    pub country_code: Option<String>,
    /// City name reported by the provider.
    pub city: Option<String>,
    /// Latitude, when the provider returned coordinates.
    pub latitude: Option<f64>,
    /// Longitude, when the provider returned coordinates.
    pub longitude: Option<f64>,
    /// Device fingerprint hash.
    pub device_fingerprint: Option<String>,
    /// Whether the attempt succeeded.
    pub successful: bool,
    /// When the attempt occurred.
    pub created_at: DateTime<Utc>,
}

impl HistoryEntry {
    /// Build a history entry from a login attempt. Uses the attempt's
    /// `created_at`, or now if unset.
    pub fn from_attempt(attempt: &LoginAttempt) -> Self {
        Self {
            user_key: user_key(attempt),
            ip: attempt.ip.clone(),
            ip_hash: attempt.ip_hash.clone(),
            country_code: attempt.country_code.clone(),
            city: attempt.city.clone(),
            latitude: attempt.latitude,
            longitude: attempt.longitude,
            device_fingerprint: attempt.device_fingerprint.clone(),
            successful: attempt.successful,
            created_at: attempt.created_at.unwrap_or_else(Utc::now),
        }
    }
}

/// Stable key identifying the authenticatable behind an attempt.
///
/// Prefers the polymorphic authenticatable, then the identifier hash, and
/// finally the guard. Attempts with no identity at all share the `anonymous`
/// key.
pub fn user_key(attempt: &LoginAttempt) -> String {
    if let Some(id) = &attempt.authenticatable_id {
        let ty = attempt.authenticatable_type.as_deref().unwrap_or("");
        return format!("{ty}:{id}");
    }
    if let Some(hash) = &attempt.identifier_hash {
        return format!("id:{hash}");
    }
    attempt
        .guard
        .clone()
        .unwrap_or_else(|| "anonymous".to_string())
}

/// SHA-256 hash of an IP address, as used for `ip_hash`.
pub fn hash_ip(ip: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ip.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Read/write access to a user's login history.
///
/// Implementations query prior *successful, non-blocked* attempts for the same
/// authenticatable; the "new device / new country / impossible travel" checks
/// call these methods to decide whether an attempt stands out.
pub trait AttemptHistory: Send + Sync {
    /// Record an attempt summary.
    fn record(&self, entry: HistoryEntry);

    /// Whether the user has no successful attempts before `before`.
    fn is_first_successful_login(&self, key: &str, before: DateTime<Utc>) -> bool;

    /// Whether the fingerprint was seen in a prior successful attempt.
    fn has_device(&self, key: &str, before: DateTime<Utc>, fingerprint: &str) -> bool;

    /// Whether the IP hash was seen in a prior successful attempt.
    fn has_ip(&self, key: &str, before: DateTime<Utc>, ip_hash: &str) -> bool;

    /// Whether the country was seen in a prior successful attempt.
    fn has_country(&self, key: &str, before: DateTime<Utc>, country: &str) -> bool;

    /// Countries other than `current` seen successfully within `minutes`.
    fn other_countries_within(
        &self,
        key: &str,
        before: DateTime<Utc>,
        minutes: i64,
        current: &str,
    ) -> Vec<String>;

    /// Most recent successful attempt with coordinates before `before`.
    fn last_with_coordinates(&self, key: &str, before: DateTime<Utc>) -> Option<HistoryEntry>;

    /// Failed attempts for the user since `since`.
    fn failed_count_within(&self, key: &str, since: DateTime<Utc>) -> u32;

    /// Distinct identifiers that failed from the same IP hash since `since`.
    fn distinct_identifiers_from_ip(&self, ip_hash: &str, since: DateTime<Utc>) -> u32;

    /// Hours of day (0-23) at which the user has logged in successfully.
    fn known_hours(&self, key: &str, before: DateTime<Utc>) -> Vec<u32>;

    /// Entries for the user at or after `since`.
    ///
    /// The default returns nothing so existing implementations keep compiling;
    /// the anomaly detector needs this to inspect recent locations.
    fn recent_entries(&self, _key: &str, _since: DateTime<Utc>) -> Vec<HistoryEntry> {
        Vec::new()
    }

    /// Remove all history.
    fn clear(&self);
}

/// In-memory [`AttemptHistory`] backed by a `RwLock<Vec<HistoryEntry>>`.
///
/// Suitable for development, tests, and demos. History does not survive a
/// restart; use a database-backed implementation for production.
#[derive(Default)]
pub struct MemoryHistory {
    entries: RwLock<Vec<HistoryEntry>>,
}

impl MemoryHistory {
    /// Create an empty history.
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<HistoryEntry>> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<HistoryEntry>> {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl AttemptHistory for MemoryHistory {
    fn record(&self, entry: HistoryEntry) {
        self.write().push(entry);
    }

    fn is_first_successful_login(&self, key: &str, before: DateTime<Utc>) -> bool {
        !self
            .read()
            .iter()
            .any(|e| e.user_key == key && e.successful && e.created_at < before)
    }

    fn has_device(&self, key: &str, before: DateTime<Utc>, fingerprint: &str) -> bool {
        self.read().iter().any(|e| {
            e.user_key == key
                && e.successful
                && e.created_at < before
                && e.device_fingerprint.as_deref() == Some(fingerprint)
        })
    }

    fn has_ip(&self, key: &str, before: DateTime<Utc>, ip_hash: &str) -> bool {
        self.read().iter().any(|e| {
            e.user_key == key
                && e.successful
                && e.created_at < before
                && e.ip_hash.as_deref() == Some(ip_hash)
        })
    }

    fn has_country(&self, key: &str, before: DateTime<Utc>, country: &str) -> bool {
        self.read().iter().any(|e| {
            e.user_key == key
                && e.successful
                && e.created_at < before
                && e.country_code.as_deref() == Some(country)
        })
    }

    fn other_countries_within(
        &self,
        key: &str,
        before: DateTime<Utc>,
        minutes: i64,
        current: &str,
    ) -> Vec<String> {
        let since = before - Duration::minutes(minutes);
        let mut countries: Vec<String> = Vec::new();
        for entry in self.read().iter() {
            if entry.user_key != key || !entry.successful {
                continue;
            }
            if entry.created_at < since || entry.created_at >= before {
                continue;
            }
            if let Some(cc) = &entry.country_code
                && !cc.eq_ignore_ascii_case(current)
                && !countries.contains(cc)
            {
                countries.push(cc.clone());
            }
        }
        countries
    }

    fn last_with_coordinates(&self, key: &str, before: DateTime<Utc>) -> Option<HistoryEntry> {
        self.read()
            .iter()
            .filter(|e| {
                e.user_key == key
                    && e.successful
                    && e.created_at < before
                    && e.latitude.is_some()
                    && e.longitude.is_some()
            })
            .max_by_key(|e| e.created_at)
            .cloned()
    }

    fn failed_count_within(&self, key: &str, since: DateTime<Utc>) -> u32 {
        self.read()
            .iter()
            .filter(|e| e.user_key == key && !e.successful && e.created_at >= since)
            .count() as u32
    }

    fn distinct_identifiers_from_ip(&self, ip_hash: &str, since: DateTime<Utc>) -> u32 {
        let entries = self.read();
        let mut identifiers: HashMap<&str, ()> = HashMap::new();
        for entry in entries.iter() {
            if !entry.successful
                && entry.created_at >= since
                && entry.ip_hash.as_deref() == Some(ip_hash)
            {
                identifiers.insert(entry.user_key.as_str(), ());
            }
        }
        identifiers.len() as u32
    }

    fn known_hours(&self, key: &str, before: DateTime<Utc>) -> Vec<u32> {
        use chrono::Timelike;
        let mut hours: Vec<u32> = self
            .read()
            .iter()
            .filter(|e| e.user_key == key && e.successful && e.created_at < before)
            .map(|e| e.created_at.hour())
            .collect();
        hours.sort_unstable();
        hours.dedup();
        hours
    }

    fn recent_entries(&self, key: &str, since: DateTime<Utc>) -> Vec<HistoryEntry> {
        self.read()
            .iter()
            .filter(|e| e.user_key == key && e.created_at >= since)
            .cloned()
            .collect()
    }

    fn clear(&self) {
        self.write().clear();
    }
}

/// Great-circle distance in kilometres between two coordinates.
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let earth_radius_km = 6371.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    earth_radius_km * 2.0 * a.sqrt().atan2((1.0 - a).sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(key_id: &str, country: &str, ip: &str) -> LoginAttempt {
        let mut a = LoginAttempt::new();
        a.authenticatable_id = Some(key_id.to_string());
        a.country_code = Some(country.to_string());
        a.ip = Some(ip.to_string());
        a.ip_hash = Some(hash_ip(ip));
        a.device_fingerprint = Some("fp".into());
        a.successful = true;
        a
    }

    #[test]
    fn first_login_is_not_flagged_new() {
        let history = MemoryHistory::new();
        let a = attempt("1", "US", "8.8.8.8");
        assert!(history.is_first_successful_login(&user_key(&a), a.created_at.unwrap()));
    }

    #[test]
    fn records_and_matches_device() {
        let history = MemoryHistory::new();
        let a = attempt("1", "US", "8.8.8.8");
        let before = a.created_at.unwrap();
        history.record(HistoryEntry::from_attempt(&a));
        assert!(history.has_device(&user_key(&a), before + Duration::seconds(1), "fp"));
        assert!(!history.has_device(&user_key(&a), before + Duration::seconds(1), "other"));
    }

    #[test]
    fn other_countries_within_window() {
        let history = MemoryHistory::new();
        let a = attempt("1", "US", "8.8.8.8");
        history.record(HistoryEntry::from_attempt(&a));
        let later = a.created_at.unwrap() + Duration::minutes(10);
        let others = history.other_countries_within(&user_key(&a), later, 60, "DE");
        assert_eq!(others, vec!["US".to_string()]);
    }

    #[test]
    fn haversine_is_sane() {
        // New York to London is roughly 5570 km.
        let d = haversine_km(40.7128, -74.0060, 51.5074, -0.1278);
        assert!((d - 5570.0).abs() < 100.0);
    }

    #[test]
    fn hash_ip_is_stable() {
        assert_eq!(hash_ip("8.8.8.8"), hash_ip("8.8.8.8"));
        assert_eq!(hash_ip("8.8.8.8").len(), 64);
    }
}
