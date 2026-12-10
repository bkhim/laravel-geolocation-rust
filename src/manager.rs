//! LoginSecurity manager — scores login attempts and runs security actions.

use crate::action::SecurityAction;
use crate::attempt::{LoginAttempt, Reason, RiskLevel};
use crate::cache::CacheStore;
use crate::fingerprint::DeviceFingerprinter;
use crate::history::{self, AttemptHistory, HistoryEntry, MemoryHistory};
use crate::preset::{CheckRegistry, SecurityPreset, Thresholds};
use crate::provider::GeolocationProvider;
use crate::reputation::IpReputation;
use chrono::Timelike;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

/// Configuration for the login security manager.
#[derive(Debug, Clone)]
pub struct LoginSecurityConfig {
    pub enabled: bool,
    pub auto_record: bool,
    pub skip_remembered: bool,
    pub dedupe_seconds: u64,
    pub prune_after_days: u64,
    pub notify_enabled: bool,
}

impl Default for LoginSecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_record: true,
            skip_remembered: true,
            dedupe_seconds: 2,
            prune_after_days: 365,
            notify_enabled: true,
        }
    }
}

/// Resolves the preset to use for a given attempt.
type PresetResolver = Box<dyn Fn(&LoginAttempt) -> Box<dyn SecurityPreset> + Send + Sync>;

/// The main login security manager.
///
/// This is the Rust equivalent of the PHP `LoginSecurityManager`.
/// It records login attempts, scores them, and runs actions.
pub struct LoginSecurity<
    P: GeolocationProvider + Default,
    C: CacheStore + Default,
    F: DeviceFingerprinter + Default,
    R: IpReputation + Default,
> {
    config: LoginSecurityConfig,
    provider: Option<Arc<P>>,
    cache: Arc<C>,
    fingerprinter: Arc<F>,
    reputation: Arc<R>,
    history: Arc<dyn AttemptHistory>,
    check_options: serde_json::Value,
    preset_resolver: Option<PresetResolver>,
    custom_checks: HashMap<String, u32>,
    table_ready: bool,
}

impl<
    P: GeolocationProvider + Default,
    C: CacheStore + Default,
    F: DeviceFingerprinter + Default,
    R: IpReputation + Default,
> LoginSecurity<P, C, F, R>
{
    /// Create a new `LoginSecurity` manager.
    pub fn new(config: LoginSecurityConfig) -> Self {
        Self {
            config,
            provider: None,
            cache: Arc::new(C::default()),
            fingerprinter: Arc::new(F::default()),
            reputation: Arc::new(R::default()),
            history: Arc::new(MemoryHistory::new()),
            check_options: serde_json::Value::Null,
            preset_resolver: None,
            custom_checks: HashMap::new(),
            table_ready: false,
        }
    }

    /// Set the geolocation provider.
    pub fn with_provider(mut self, provider: P) -> Self {
        self.provider = Some(Arc::new(provider));
        self
    }

    /// Set the cache store.
    pub fn with_cache(mut self, cache: C) -> Self {
        self.cache = Arc::new(cache);
        self
    }

    /// Set the device fingerprinter.
    pub fn with_fingerprinter(mut self, fingerprinter: F) -> Self {
        self.fingerprinter = Arc::new(fingerprinter);
        self
    }

    /// Set the IP reputation checker.
    pub fn with_reputation(mut self, reputation: R) -> Self {
        self.reputation = Arc::new(reputation);
        self
    }

    /// Set the attempt history used by the history-based checks.
    ///
    /// The default is an in-process [`MemoryHistory`]. Applications that need
    /// history to survive restarts should pass a database-backed implementation.
    pub fn with_history(mut self, history: impl AttemptHistory + 'static) -> Self {
        self.history = Arc::new(history);
        self
    }

    /// Set the per-check options object.
    ///
    /// Keys are shared by the checks that read them, for example
    /// `{"block": ["KP"], "allow": ["US","CA"], "max_speed": 1000}`.
    pub fn with_check_options(mut self, options: serde_json::Value) -> Self {
        self.check_options = options;
        self
    }

    /// Set a preset resolver for per-attempt preset selection.
    pub fn determine_preset_using<Resolver>(mut self, resolver: Resolver) -> Self
    where
        Resolver: Fn(&LoginAttempt) -> Box<dyn SecurityPreset> + Send + Sync + 'static,
    {
        self.preset_resolver = Some(Box::new(resolver));
        self
    }

    /// Add a custom check.
    pub fn add_custom_check(mut self, name: impl Into<String>, weight: u32) -> Self {
        self.custom_checks.insert(name.into(), weight);
        self
    }

    /// Check if the table is ready (migration has run).
    pub fn table_ready(&self) -> bool {
        self.table_ready
    }

    /// Set table ready state.
    pub fn set_table_ready(&mut self, ready: bool) {
        self.table_ready = ready;
    }

    /// Record a successful login.
    pub async fn record_successful_login(
        &mut self,
        attempt: &mut LoginAttempt,
    ) -> Option<LoginAttempt> {
        if !self.config.enabled {
            return None;
        }

        if !self.table_ready {
            return None;
        }

        // Resolve preset
        let preset = self.resolve_preset(attempt);

        // Look up location and fingerprint the device.
        if let Some(ip) = &attempt.ip {
            attempt.ip_hash = Some(history::hash_ip(ip));

            if let Some(provider) = &self.provider {
                match provider.lookup(ip).await {
                    Ok(details) => {
                        attempt.country_code = details.country_code.clone();
                        attempt.continent_code = details.continent_code.clone();
                        attempt.city = details.city.clone();
                        attempt.region = details.region.clone();
                        attempt.latitude = details.latitude;
                        attempt.longitude = details.longitude;
                    }
                    Err(e) => {
                        tracing::warn!("Geolocation lookup failed for {}: {}", ip, e);
                    }
                }
            }

            attempt.device_fingerprint = Some(
                self.fingerprinter
                    .fingerprint(attempt.user_agent.as_deref()),
            );
        }

        // NonePreset: record only, no scoring or actions.
        if preset.checks().is_empty()
            && preset.on_medium_risk().is_empty()
            && preset.on_high_risk().is_empty()
        {
            self.history.record(HistoryEntry::from_attempt(attempt));
            return Some(attempt.clone());
        }

        // Compute the history-based flags the checks read.
        self.compute_flags(attempt);

        // Score the attempt
        self.assess(attempt, preset.as_ref());

        // Run actions if suspicious
        if attempt.is_suspicious() {
            self.run_actions(attempt, preset.as_ref());
        }

        self.history.record(HistoryEntry::from_attempt(attempt));

        Some(attempt.clone())
    }

    /// Record a failed login.
    pub async fn record_failed_login(
        &mut self,
        attempt: &mut LoginAttempt,
    ) -> Option<LoginAttempt> {
        if !self.config.enabled || !self.table_ready {
            return None;
        }

        if let Some(ip) = &attempt.ip {
            attempt.ip_hash = Some(history::hash_ip(ip));
        }
        attempt.successful = false;

        // Failed logins are recorded so later attempts can count them, but they
        // are not scored or acted upon.
        self.history.record(HistoryEntry::from_attempt(attempt));
        Some(attempt.clone())
    }

    /// Populate the `properties` flags that the history-based checks read.
    fn compute_flags(&self, attempt: &mut LoginAttempt) {
        let before = attempt.created_at.unwrap_or_else(chrono::Utc::now);
        let key = history::user_key(attempt);
        let first = self.history.is_first_successful_login(&key, before);

        let mut flags = serde_json::Map::new();

        if !first {
            if let Some(fingerprint) = &attempt.device_fingerprint
                && !self.history.has_device(&key, before, fingerprint)
            {
                flags.insert("new_device".into(), json!(true));
            }
            if let Some(ip_hash) = &attempt.ip_hash
                && !self.history.has_ip(&key, before, ip_hash)
            {
                flags.insert("new_ip".into(), json!(true));
            }
            if let Some(country) = &attempt.country_code
                && !self.history.has_country(&key, before, country)
            {
                flags.insert("new_country".into(), json!(true));
            }
        }

        if let Some(country) = &attempt.country_code {
            let others = self
                .history
                .other_countries_within(&key, before, 60, country);
            if !others.is_empty() {
                flags.insert("multiple_countries".into(), json!(true));
                flags.insert("recent_countries".into(), json!(others.join(", ")));
            }
        }

        if let (Some(lat), Some(lon)) = (attempt.latitude, attempt.longitude)
            && let Some(previous) = self.history.last_with_coordinates(&key, before)
            && let (Some(prev_lat), Some(prev_lon)) = (previous.latitude, previous.longitude)
        {
            let distance = history::haversine_km(prev_lat, prev_lon, lat, lon);
            let seconds = (before - previous.created_at).num_seconds().max(60) as f64;
            let hours = seconds / 3600.0;
            let speed = distance / hours;
            if speed > 1000.0 {
                flags.insert("impossible_travel".into(), json!(true));
                flags.insert("travel_distance_km".into(), json!(format!("{distance:.0}")));
                flags.insert(
                    "travel_minutes".into(),
                    json!(format!("{:.0}", seconds / 60.0)),
                );
            }
        }

        let failed_since = before - chrono::Duration::minutes(15);
        let failed = self.history.failed_count_within(&key, failed_since);
        if failed > 0 {
            flags.insert("failure_count".into(), json!(failed));
        }

        if let Some(ip_hash) = &attempt.ip_hash {
            let since = before - chrono::Duration::minutes(60);
            let distinct = self.history.distinct_identifiers_from_ip(ip_hash, since);
            if distinct > 0 {
                flags.insert("distinct_accounts".into(), json!(distinct));
            }
        }

        let known_hours = self.history.known_hours(&key, before);
        if known_hours.len() >= 5 {
            let hour = before.hour();
            let unusual = !known_hours.iter().any(|h| {
                let diff = (*h as i64 - hour as i64).abs();
                diff.min(24 - diff) <= 1
            });
            if unusual {
                flags.insert("unusual_time".into(), json!(true));
            }
        }

        if let Some(ip) = &attempt.ip
            && self.reputation.is_threat(ip)
        {
            flags.insert("reputation_threat".into(), json!(true));
        }

        if !flags.is_empty() {
            let mut existing = attempt
                .properties
                .as_ref()
                .and_then(|value| value.as_object().cloned())
                .unwrap_or_default();
            for (name, value) in flags {
                existing.insert(name, value);
            }
            attempt.properties = Some(serde_json::Value::Object(existing));
        }
    }

    /// Assess an attempt without saving or running actions.
    pub fn assess(&self, attempt: &mut LoginAttempt, preset: &dyn SecurityPreset) {
        let checks = preset.checks();

        let mut score: u32 = 0;
        let mut reasons: Vec<Reason> = Vec::new();

        for (check_name, weight) in &checks {
            if *weight == 0 {
                continue;
            }

            if let Some(check) = CheckRegistry::resolve(check_name)
                && let Some(result) = check.check(attempt, &self.check_options)
            {
                let points = result.score_override.unwrap_or(*weight);
                score += points;
                reasons.push(Reason {
                    check: check_name.clone(),
                    score: points,
                    reason: result.reason,
                });
            }
        }

        // Add custom checks
        for (check_name, weight) in &self.custom_checks {
            if *weight == 0 {
                continue;
            }
            if let Some(check) = CheckRegistry::resolve(check_name)
                && let Some(result) = check.check(attempt, &self.check_options)
            {
                let points = result.score_override.unwrap_or(*weight);
                score += points;
                reasons.push(Reason {
                    check: check_name.clone(),
                    score: points,
                    reason: result.reason,
                });
            }
        }

        score = score.min(100);
        let thresholds = preset.thresholds();

        let level = if score >= thresholds.high {
            RiskLevel::High
        } else if score >= thresholds.medium {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        };

        attempt.risk_score = Some(score);
        attempt.risk_level = Some(level);
        if !reasons.is_empty() {
            attempt.reasons = Some(reasons);
        }
    }

    /// Run actions for the given risk level.
    fn run_actions(&self, attempt: &LoginAttempt, preset: &dyn SecurityPreset) {
        let actions = if attempt.is_high_risk() {
            preset.on_high_risk()
        } else {
            preset.on_medium_risk()
        };

        for action in actions {
            action.handle(attempt);
        }
    }

    /// Resolve the preset for an attempt.
    fn resolve_preset(&self, attempt: &LoginAttempt) -> Box<dyn SecurityPreset> {
        if let Some(resolver) = &self.preset_resolver {
            return resolver(attempt);
        }

        // Default preset from config
        Box::new(DefaultPresetImpl)
    }
}

/// Default preset implementation that uses the configured preset.
struct DefaultPresetImpl;

impl SecurityPreset for DefaultPresetImpl {
    fn checks(&self) -> HashMap<String, u32> {
        let preset = crate::preset::DefaultPreset::new();
        preset.checks()
    }

    fn thresholds(&self) -> Thresholds {
        crate::preset::DefaultPreset::new().thresholds()
    }

    fn on_medium_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        crate::preset::DefaultPreset::new().on_medium_risk()
    }

    fn on_high_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        crate::preset::DefaultPreset::new().on_high_risk()
    }

    fn default_preset() -> Self
    where
        Self: Sized,
    {
        Self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MemoryCache;
    use crate::details::GeolocationDetails;
    use crate::fingerprint::UserAgentFingerprinter;
    use crate::provider::ProviderError;
    use crate::reputation::NullReputation;

    #[test]
    fn config_defaults() {
        let config = LoginSecurityConfig::default();
        assert!(config.enabled);
        assert!(config.auto_record);
        assert!(config.skip_remembered);
        assert_eq!(config.dedupe_seconds, 2);
        assert_eq!(config.prune_after_days, 365);
    }

    #[test]
    fn manager_new() {
        let config = LoginSecurityConfig::default();
        let manager: LoginSecurity<
            crate::provider::NullProvider,
            MemoryCache,
            UserAgentFingerprinter,
            NullReputation,
        > = LoginSecurity::new(config);
        assert!(!manager.table_ready());
    }

    #[tokio::test]
    async fn record_successful_login_disabled() {
        let config = LoginSecurityConfig {
            enabled: false,
            ..Default::default()
        };
        let mut manager: LoginSecurity<
            crate::provider::NullProvider,
            MemoryCache,
            UserAgentFingerprinter,
            NullReputation,
        > = LoginSecurity::new(config);
        manager.set_table_ready(true);

        let mut attempt = LoginAttempt::new();
        attempt.ip = Some("8.8.8.8".into());
        let result = manager.record_successful_login(&mut attempt).await;
        assert!(result.is_none());
    }

    /// Provider that resolves a country and coordinates per IP.
    struct FixedProvider;

    impl Default for FixedProvider {
        fn default() -> Self {
            Self
        }
    }

    #[async_trait::async_trait]
    impl GeolocationProvider for FixedProvider {
        async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
            let mut details = GeolocationDetails::new(ip);
            if ip == "1.1.1.1" {
                details.country_code = Some("DE".into());
                details.latitude = Some(52.52);
                details.longitude = Some(13.405);
            } else {
                details.country_code = Some("US".into());
                details.latitude = Some(37.4056);
                details.longitude = Some(-122.0775);
            }
            Ok(details)
        }

        fn name(&self) -> &str {
            "fixed"
        }
    }

    fn manager() -> LoginSecurity<FixedProvider, MemoryCache, UserAgentFingerprinter, NullReputation>
    {
        let mut manager = LoginSecurity::new(LoginSecurityConfig::default())
            .with_provider(FixedProvider)
            .with_cache(MemoryCache::new())
            .with_fingerprinter(UserAgentFingerprinter)
            .with_reputation(NullReputation);
        manager.set_table_ready(true);
        manager
    }

    fn attempt(ip: &str) -> LoginAttempt {
        let mut attempt = LoginAttempt::new();
        attempt.authenticatable_id = Some("user-1".into());
        attempt.guard = Some("web".into());
        attempt.ip = Some(ip.into());
        attempt.user_agent = Some("Mozilla/5.0 (Macintosh) Chrome/120.0".into());
        attempt.successful = true;
        attempt
    }

    #[tokio::test]
    async fn first_login_is_low_risk() {
        let mut manager = manager();
        let mut login = attempt("8.8.8.8");
        let result = manager.record_successful_login(&mut login).await.unwrap();
        assert_eq!(result.risk_level, Some(RiskLevel::Low));
        assert_eq!(result.risk_score, Some(0));
    }

    #[tokio::test]
    async fn repeat_login_is_low_risk() {
        let mut manager = manager();
        let mut first = attempt("8.8.8.8");
        manager.record_successful_login(&mut first).await.unwrap();

        let mut second = attempt("8.8.8.8");
        let result = manager.record_successful_login(&mut second).await.unwrap();
        assert_eq!(result.risk_level, Some(RiskLevel::Low));
        assert_eq!(result.risk_score, Some(0));
    }

    #[tokio::test]
    async fn new_country_raises_risk() {
        let mut manager = manager();
        let mut first = attempt("8.8.8.8");
        manager.record_successful_login(&mut first).await.unwrap();

        let mut second = attempt("1.1.1.1");
        let result = manager.record_successful_login(&mut second).await.unwrap();
        // New IP (10) + new country (30) at minimum.
        assert!(result.risk_score.unwrap() >= 40);
        assert!(result.is_suspicious());
    }
}
