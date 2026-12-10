//! Location anomaly detection — mirrors the PHP `AnomalyDetector`.
//!
//! Detects impossible travel and users logging in from too many countries,
//! plus new-country/new-city signals.

use std::sync::Arc;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::attempt::LoginAttempt;
use crate::details::GeolocationDetails;
use crate::history::{AttemptHistory, HistoryEntry, haversine_km, user_key};

/// Anomaly detection settings.
#[derive(Debug, Clone)]
pub struct AnomalyConfig {
    /// Maximum plausible speed in km/h before travel is "impossible".
    pub max_speed_kmh: f64,
    /// Number of distinct countries allowed in the history window.
    pub max_countries: usize,
    /// How many days of history to inspect.
    pub history_days: i64,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            max_speed_kmh: 1000.0,
            max_countries: 3,
            history_days: 30,
        }
    }
}

/// Detailed anomaly report for one login.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyReport {
    pub is_anomalous: bool,
    pub is_impossible_travel: bool,
    pub is_new_country: bool,
    pub is_new_city: bool,
    pub too_many_countries: bool,
    pub country_count: usize,
    pub previous_countries: Vec<String>,
    pub distance_from_last_login: Option<f64>,
    pub travel_speed_kmh: Option<f64>,
}

/// Detects unusual location patterns using an [`AttemptHistory`].
pub struct AnomalyDetector {
    history: Arc<dyn AttemptHistory>,
    config: AnomalyConfig,
}

impl AnomalyDetector {
    pub fn new(history: Arc<dyn AttemptHistory>) -> Self {
        Self {
            history,
            config: AnomalyConfig::default(),
        }
    }

    pub fn with_config(mut self, config: AnomalyConfig) -> Self {
        self.config = config;
        self
    }

    /// Convenience wrapper that derives the user key from an attempt.
    pub fn detect_for_attempt(
        &self,
        attempt: &LoginAttempt,
        current: &GeolocationDetails,
    ) -> AnomalyReport {
        self.detect(&user_key(attempt), current)
    }

    /// Build a full anomaly report for `key` at the `current` location.
    pub fn detect(&self, key: &str, current: &GeolocationDetails) -> AnomalyReport {
        let since = Utc::now() - Duration::days(self.config.history_days);
        let entries: Vec<HistoryEntry> = self
            .history
            .recent_entries(key, since)
            .into_iter()
            .filter(|entry| entry.successful)
            .collect();

        let mut previous_countries: Vec<String> = Vec::new();
        let mut previous_cities: Vec<String> = Vec::new();
        for entry in &entries {
            if let Some(country) = &entry.country_code
                && !previous_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(country))
            {
                previous_countries.push(country.clone());
            }
            if let Some(city) = &entry.city
                && !previous_cities.iter().any(|c| c.eq_ignore_ascii_case(city))
            {
                previous_cities.push(city.clone());
            }
        }

        let country_count = previous_countries.len();
        let too_many_countries = country_count > self.config.max_countries;

        let is_new_country = current
            .country_code
            .as_ref()
            .map(|country| {
                !previous_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(country))
            })
            .unwrap_or(false);

        let is_new_city = current
            .city
            .as_ref()
            .map(|city| !previous_cities.iter().any(|c| c.eq_ignore_ascii_case(city)))
            .unwrap_or(false);

        let last_with_coordinates = entries
            .iter()
            .filter(|entry| entry.latitude.is_some() && entry.longitude.is_some())
            .max_by(|a, b| a.created_at.cmp(&b.created_at));

        let (distance_from_last_login, travel_speed_kmh) =
            match (last_with_coordinates, current.latitude, current.longitude) {
                (Some(last), Some(lat), Some(lon)) => {
                    let distance = haversine_km(
                        last.latitude.unwrap_or(0.0),
                        last.longitude.unwrap_or(0.0),
                        lat,
                        lon,
                    );
                    let hours = (Utc::now() - last.created_at).num_hours().max(1) as f64;
                    (Some(distance), Some(distance / hours))
                }
                _ => (None, None),
            };

        let is_impossible_travel = travel_speed_kmh
            .map(|speed| speed > self.config.max_speed_kmh)
            .unwrap_or(false);

        // PHP returns false when there is no history at all.
        let is_anomalous = !entries.is_empty() && (too_many_countries || is_impossible_travel);

        AnomalyReport {
            is_anomalous,
            is_impossible_travel,
            is_new_country,
            is_new_city,
            too_many_countries,
            country_count,
            previous_countries,
            distance_from_last_login,
            travel_speed_kmh,
        }
    }

    pub fn is_anomalous(&self, key: &str, current: &GeolocationDetails) -> bool {
        self.detect(key, current).is_anomalous
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::MemoryHistory;

    fn entry(
        key: &str,
        country: &str,
        city: &str,
        lat: f64,
        lon: f64,
        hours_ago: i64,
    ) -> HistoryEntry {
        HistoryEntry {
            user_key: key.to_string(),
            ip: Some("1.2.3.4".into()),
            ip_hash: Some("hash".into()),
            country_code: Some(country.into()),
            city: Some(city.into()),
            latitude: Some(lat),
            longitude: Some(lon),
            device_fingerprint: Some("fp".into()),
            successful: true,
            created_at: Utc::now() - Duration::hours(hours_ago),
        }
    }

    fn current(country: &str, city: &str, lat: f64, lon: f64) -> GeolocationDetails {
        let mut details = GeolocationDetails::new("8.8.8.8");
        details.country_code = Some(country.into());
        details.city = Some(city.into());
        details.latitude = Some(lat);
        details.longitude = Some(lon);
        details
    }

    #[test]
    fn empty_history_is_never_anomalous() {
        let history: Arc<dyn AttemptHistory> = Arc::new(MemoryHistory::new());
        let detector = AnomalyDetector::new(history);
        let report = detector.detect("user", &current("FR", "Paris", 48.85, 2.35));
        assert!(!report.is_anomalous);
        // It is still technically a "new" country with no history.
        assert!(report.is_new_country);
    }

    #[test]
    fn detects_impossible_travel() {
        let memory = Arc::new(MemoryHistory::new());
        memory.record(entry("user", "US", "New York", 40.71, -74.0, 1));
        let history: Arc<dyn AttemptHistory> = memory.clone();
        let detector = AnomalyDetector::new(history);

        let report = detector.detect("user", &current("GB", "London", 51.5, -0.12));
        assert!(report.is_impossible_travel);
        assert!(report.is_anomalous);
        assert!(report.travel_speed_kmh.unwrap() > 1000.0);
    }

    #[test]
    fn allows_normal_travel() {
        let memory = Arc::new(MemoryHistory::new());
        // Paris -> Lille (~200 km) over 24h.
        memory.record(entry("user", "FR", "Paris", 48.85, 2.35, 24));
        let history: Arc<dyn AttemptHistory> = memory.clone();
        let detector = AnomalyDetector::new(history);

        let report = detector.detect("user", &current("FR", "Lille", 50.63, 3.06));
        assert!(!report.is_impossible_travel);
        assert!(!report.is_anomalous);
        assert!(!report.is_new_country);
        assert!(report.is_new_city);
    }

    #[test]
    fn detects_too_many_countries() {
        let memory = Arc::new(MemoryHistory::new());
        for (country, city, lat, lon) in [
            ("US", "New York", 40.71, -74.0),
            ("FR", "Paris", 48.85, 2.35),
            ("DE", "Berlin", 52.52, 13.4),
            ("JP", "Tokyo", 35.68, 139.69),
        ] {
            memory.record(entry("user", country, city, lat, lon, 24 * 10));
        }
        let history: Arc<dyn AttemptHistory> = memory.clone();
        let detector = AnomalyDetector::new(history);

        let report = detector.detect("user", &current("FR", "Paris", 48.85, 2.35));
        assert_eq!(report.country_count, 4);
        assert!(report.too_many_countries);
        assert!(report.is_anomalous);
    }

    #[test]
    fn custom_config_is_respected() {
        let memory = Arc::new(MemoryHistory::new());
        for (country, city, lat, lon) in [
            ("US", "New York", 40.71, -74.0),
            ("FR", "Paris", 48.85, 2.35),
            ("DE", "Berlin", 52.52, 13.4),
            ("JP", "Tokyo", 35.68, 139.69),
        ] {
            memory.record(entry("user", country, city, lat, lon, 24 * 10));
        }
        let history: Arc<dyn AttemptHistory> = memory.clone();
        let detector = AnomalyDetector::new(history).with_config(AnomalyConfig {
            max_countries: 10,
            ..Default::default()
        });

        let report = detector.detect("user", &current("FR", "Paris", 48.85, 2.35));
        assert!(!report.too_many_countries);
    }
}
