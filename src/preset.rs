//! Presets — decide which checks run, thresholds, and actions per risk level.

use crate::action::{LogAction, NotifyUserAction, SecurityAction};
use crate::attempt::LoginAttempt;
use crate::check::SecurityCheck;
use crate::check::{
    CountryCheck, CredentialStuffingCheck, FailedAttemptsCheck, ImpossibleTravelCheck,
    IpReputationCheck, MultipleCountriesCheck, NewCountryCheck, NewDeviceCheck, NewIpCheck,
    SuspiciousUserAgentCheck, UnusualTimeCheck,
};
use std::collections::HashMap;

/// Trait for presets — decides which checks run, thresholds, and actions.
pub trait SecurityPreset: Send + Sync + 'static {
    /// Returns the checks to run, mapped to their weights (points when flagged).
    /// Return `false` weight to disable a check.
    fn checks(&self) -> HashMap<String, u32>;

    /// Returns the risk thresholds.
    fn thresholds(&self) -> Thresholds;

    /// Returns actions for medium risk.
    fn on_medium_risk(&self) -> Vec<Box<dyn SecurityAction>>;

    /// Returns actions for high risk.
    fn on_high_risk(&self) -> Vec<Box<dyn SecurityAction>>;

    /// Build the preset for a given attempt (allows per-attempt customization).
    fn for_attempt(&self, _attempt: &LoginAttempt) -> Box<dyn SecurityPreset>
    where
        Self: Sized,
    {
        Box::new(Self::default_preset())
    }

    fn default_preset() -> Self
    where
        Self: Sized;
}

/// Risk level thresholds.
#[derive(Debug, Clone)]
pub struct Thresholds {
    pub medium: u32,
    pub high: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            medium: 40,
            high: 70,
        }
    }
}

/// `DefaultPreset` — config-driven default with standard checks and actions.
pub struct DefaultPreset;

impl DefaultPreset {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DefaultPreset {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityPreset for DefaultPreset {
    fn checks(&self) -> HashMap<String, u32> {
        let mut checks = HashMap::new();
        checks.insert("NewDeviceCheck".into(), 25);
        checks.insert("NewIpCheck".into(), 10);
        checks.insert("NewCountryCheck".into(), 30);
        checks.insert("MultipleCountriesCheck".into(), 40);
        checks.insert("ImpossibleTravelCheck".into(), 60);
        checks.insert("CountryCheck".into(), 50);
        checks.insert("FailedAttemptsCheck".into(), 30);
        checks.insert("CredentialStuffingCheck".into(), 40);
        checks.insert("UnusualTimeCheck".into(), 15);
        checks.insert("SuspiciousUserAgentCheck".into(), 20);
        checks.insert("IpReputationCheck".into(), 50);
        checks
    }

    fn thresholds(&self) -> Thresholds {
        Thresholds::default()
    }

    fn on_medium_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![Box::new(LogAction)]
    }

    fn on_high_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![Box::new(LogAction)]
    }

    fn default_preset() -> Self
    where
        Self: Sized,
    {
        Self::new()
    }
}

/// `MonitorOnlyPreset` — runs checks and stores results, but never takes action.
pub struct MonitorOnlyPreset;

impl MonitorOnlyPreset {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MonitorOnlyPreset {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityPreset for MonitorOnlyPreset {
    fn checks(&self) -> HashMap<String, u32> {
        DefaultPreset.checks()
    }

    fn thresholds(&self) -> Thresholds {
        Thresholds::default()
    }

    fn on_medium_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![]
    }

    fn on_high_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![]
    }

    fn default_preset() -> Self
    where
        Self: Sized,
    {
        Self::new()
    }
}

/// `NonePreset` — only records attempts: no checks, no scoring, no actions.
pub struct NonePreset;

impl NonePreset {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NonePreset {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityPreset for NonePreset {
    fn checks(&self) -> HashMap<String, u32> {
        HashMap::new()
    }

    fn thresholds(&self) -> Thresholds {
        Thresholds {
            medium: 40,
            high: 70,
        }
    }

    fn on_medium_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![]
    }

    fn on_high_risk(&self) -> Vec<Box<dyn SecurityAction>> {
        vec![]
    }

    fn for_attempt(&self, _attempt: &LoginAttempt) -> Box<dyn SecurityPreset> {
        Box::new(Self::new())
    }

    fn default_preset() -> Self
    where
        Self: Sized,
    {
        Self::new()
    }
}

/// Resolves check instances by name.
pub struct CheckRegistry;

impl CheckRegistry {
    /// Resolve a check by its class name string.
    pub fn resolve(name: &str) -> Option<Box<dyn SecurityCheck>> {
        match name {
            "NewDeviceCheck" => Some(Box::new(NewDeviceCheck)),
            "NewIpCheck" => Some(Box::new(NewIpCheck)),
            "NewCountryCheck" => Some(Box::new(NewCountryCheck)),
            "MultipleCountriesCheck" => Some(Box::new(MultipleCountriesCheck)),
            "ImpossibleTravelCheck" => Some(Box::new(ImpossibleTravelCheck)),
            "CountryCheck" => Some(Box::new(CountryCheck)),
            "FailedAttemptsCheck" => Some(Box::new(FailedAttemptsCheck)),
            "CredentialStuffingCheck" => Some(Box::new(CredentialStuffingCheck)),
            "UnusualTimeCheck" => Some(Box::new(UnusualTimeCheck)),
            "SuspiciousUserAgentCheck" => Some(Box::new(SuspiciousUserAgentCheck)),
            "IpReputationCheck" => Some(Box::new(IpReputationCheck)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_preset_checks() {
        let preset = DefaultPreset::new();
        let checks = preset.checks();
        assert_eq!(checks.get("NewDeviceCheck"), Some(&25));
        assert_eq!(checks.get("ImpossibleTravelCheck"), Some(&60));
        assert_eq!(checks.get("IpReputationCheck"), Some(&50));
    }

    #[test]
    fn default_preset_thresholds() {
        let preset = DefaultPreset::new();
        let thresholds = preset.thresholds();
        assert_eq!(thresholds.medium, 40);
        assert_eq!(thresholds.high, 70);
    }

    #[test]
    fn default_preset_has_log_action() {
        let preset = DefaultPreset::new();
        let medium_actions = preset.on_medium_risk();
        assert!(!medium_actions.is_empty());

        let high_actions = preset.on_high_risk();
        assert!(!high_actions.is_empty());
    }

    #[test]
    fn monitor_only_has_no_actions() {
        let preset = MonitorOnlyPreset::new();
        assert!(preset.on_medium_risk().is_empty());
        assert!(preset.on_high_risk().is_empty());
    }

    #[test]
    fn none_preset_has_no_checks() {
        let preset = NonePreset::new();
        assert!(preset.checks().is_empty());
    }

    #[test]
    fn check_registry_resolve() {
        assert!(CheckRegistry::resolve("CountryCheck").is_some());
        assert!(CheckRegistry::resolve("NewDeviceCheck").is_some());
        assert!(CheckRegistry::resolve("NonExistentCheck").is_none());
    }
}
