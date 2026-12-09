//! LoginSecurity manager — scores login attempts and runs security actions.

use crate::action::{BlockLoginAction, LogAction, NotifyUserAction, SecurityAction};
use crate::attempt::{LoginAttempt, Reason, RiskLevel};
use crate::cache::CacheStore;
use crate::check::{CheckResult, SecurityCheck};
use crate::fingerprint::DeviceFingerprinter;
use crate::preset::{CheckRegistry, SecurityPreset, Thresholds};
use crate::provider::GeolocationProvider;
use crate::reputation::IpReputation;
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

/// The main login security manager.
///
/// This is the Rust equivalent of the PHP `LoginSecurityManager`.
/// It records login attempts, scores them, and runs actions.
pub struct LoginSecurity<P: GeolocationProvider + Default, C: CacheStore + Default, F: DeviceFingerprinter + Default, R: IpReputation + Default> {
    config: LoginSecurityConfig,
    provider: Option<Arc<P>>,
    cache: Arc<C>,
    fingerprinter: Arc<F>,
    reputation: Arc<R>,
    preset_resolver: Option<Box<dyn Fn(&LoginAttempt) -> Box<dyn SecurityPreset> + Send + Sync>>,
    custom_checks: HashMap<String, u32>,
    table_ready: bool,
}

impl<P: GeolocationProvider + Default, C: CacheStore + Default, F: DeviceFingerprinter + Default, R: IpReputation + Default>
    LoginSecurity<P, C, F, R>
{
    /// Create a new `LoginSecurity` manager.
    pub fn new(config: LoginSecurityConfig) -> Self {
        Self {
            config,
            provider: None,
            cache: Arc::new(C::default()),
            fingerprinter: Arc::new(F::default()),
            reputation: Arc::new(R::default()),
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

        // NonePreset: record only, no scoring or actions
        if preset.checks().is_empty() && preset.on_medium_risk().is_empty() && preset.on_high_risk().is_empty() {
            return Some(attempt.clone());
        }

        // Look up location
        if let Some(ip) = &attempt.ip {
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

            // Set device fingerprint
            attempt.device_fingerprint = Some(self.fingerprinter.fingerprint(None));
        }

        // Score the attempt
        self.assess(attempt, preset.as_ref());

        // Run actions if suspicious
        if attempt.is_suspicious() {
            self.run_actions(attempt, preset.as_ref());
        }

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

        // Failed logins are not scored or acted upon
        Some(attempt.clone())
    }

    /// Assess an attempt without saving or running actions.
    pub fn assess(&self, attempt: &mut LoginAttempt, preset: &dyn SecurityPreset) {
        let checks = preset.checks();
        let options: HashMap<String, serde_json::Value> = HashMap::new(); // Per-check options from config

        let mut score: u32 = 0;
        let mut reasons: Vec<Reason> = Vec::new();

        for (check_name, weight) in &checks {
            if *weight == 0 {
                continue;
            }

            if let Some(check) = CheckRegistry::resolve(check_name) {
                if let Some(result) = check.check(attempt, &serde_json::Value::Null) {
                    let points = result.score_override.unwrap_or(*weight);
                    score += points;
                    reasons.push(Reason {
                        check: check_name.clone(),
                        score: points,
                        reason: result.reason,
                    });
                }
            }
        }

        // Add custom checks
        for (check_name, weight) in &self.custom_checks {
            if *weight == 0 {
                continue;
            }
            if let Some(check) = CheckRegistry::resolve(check_name) {
                if let Some(result) = check.check(attempt, &serde_json::Value::Null) {
                    let points = result.score_override.unwrap_or(*weight);
                    score += points;
                    reasons.push(Reason {
                        check: check_name.clone(),
                        score: points,
                        reason: result.reason,
                    });
                }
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
    use crate::fingerprint::UserAgentFingerprinter;
    use crate::provider::NullProvider;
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
        let manager: LoginSecurity<NullProvider, MemoryCache, UserAgentFingerprinter, NullReputation> =
            LoginSecurity::new(config);
        assert!(!manager.table_ready());
    }

    #[tokio::test]
    async fn record_successful_login_disabled() {
        let config = LoginSecurityConfig {
            enabled: false,
            ..Default::default()
        };
        let mut manager: LoginSecurity<NullProvider, MemoryCache, UserAgentFingerprinter, NullReputation> =
            LoginSecurity::new(config);
        manager.set_table_ready(true);

        let mut attempt = LoginAttempt::new();
        attempt.ip = Some("8.8.8.8".into());
        let result = manager.record_successful_login(&mut attempt).await;
        assert!(result.is_none());
    }
}
