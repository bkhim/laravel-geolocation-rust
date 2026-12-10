//! GDPR consent addon — mirrors the PHP `LocationConsentManager` core.
//!
//! Cookie transport is framework-specific, so this module exposes the pure
//! decisions (does this country need consent, is a cookie value accepted) and
//! the cookie descriptor to set/clear.

/// Regions that can require consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentRegion {
    Eu,
    Eea,
    Gdpr,
}

impl ConsentRegion {
    /// ISO country codes covered by the region.
    pub fn countries(self) -> &'static [&'static str] {
        const EU: &[&str] = &[
            "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
            "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        ];
        const EEA: &[&str] = &["IS", "LI", "NO"];
        const GDPR: &[&str] = &[
            "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
            "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "GB",
            "IS", "LI", "NO",
        ];

        match self {
            ConsentRegion::Eu => EU,
            ConsentRegion::Eea => EEA,
            ConsentRegion::Gdpr => GDPR,
        }
    }

    /// Parse a region name (case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_uppercase().as_str() {
            "EU" => Some(ConsentRegion::Eu),
            "EEA" => Some(ConsentRegion::Eea),
            "GDPR" => Some(ConsentRegion::Gdpr),
            _ => None,
        }
    }
}

/// Consent configuration.
#[derive(Debug, Clone)]
pub struct ConsentConfig {
    pub enabled: bool,
    pub regions: Vec<ConsentRegion>,
    pub cookie_name: String,
    pub lifetime_days: u64,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            regions: vec![ConsentRegion::Gdpr],
            cookie_name: "geo_consent".to_string(),
            lifetime_days: 365,
        }
    }
}

/// Decides when location consent is required.
pub struct ConsentManager {
    config: ConsentConfig,
}

impl ConsentManager {
    pub fn new(config: ConsentConfig) -> Self {
        Self { config }
    }

    /// Whether a visitor from `country` must give consent.
    pub fn needs_consent(&self, country: Option<&str>) -> bool {
        if !self.config.enabled {
            return false;
        }
        let Some(country) = country else {
            return false;
        };
        let country = country.to_uppercase();

        self.config
            .regions
            .iter()
            .any(|region| region.countries().iter().any(|code| *code == country))
    }

    /// Whether the stored cookie value represents accepted consent.
    pub fn is_accepted(&self, cookie_value: Option<&str>) -> bool {
        cookie_value == Some("accepted")
    }

    /// The value written to the consent cookie.
    pub fn consent_value(&self) -> &'static str {
        "accepted"
    }

    /// Cookie name and lifetime (days) to set when consent is granted.
    pub fn cookie(&self) -> (&str, u64) {
        (&self.config.cookie_name, self.config.lifetime_days)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(regions: Vec<ConsentRegion>) -> ConsentManager {
        ConsentManager::new(ConsentConfig {
            enabled: true,
            regions,
            ..Default::default()
        })
    }

    #[test]
    fn disabled_never_needs_consent() {
        let manager = ConsentManager::new(ConsentConfig::default());
        assert!(!manager.needs_consent(Some("FR")));
    }

    #[test]
    fn gdpr_countries_need_consent() {
        let manager = manager(vec![ConsentRegion::Gdpr]);
        assert!(manager.needs_consent(Some("FR")));
        assert!(manager.needs_consent(Some("fr")));
        assert!(manager.needs_consent(Some("GB")));
        assert!(!manager.needs_consent(Some("US")));
        assert!(!manager.needs_consent(None));
    }

    #[test]
    fn eu_region_excludes_eea_only_countries() {
        let manager = manager(vec![ConsentRegion::Eu]);
        assert!(manager.needs_consent(Some("DE")));
        assert!(!manager.needs_consent(Some("NO")));
    }

    #[test]
    fn eea_region() {
        let manager = manager(vec![ConsentRegion::Eea]);
        assert!(manager.needs_consent(Some("NO")));
        assert!(!manager.needs_consent(Some("DE")));
    }

    #[test]
    fn cookie_acceptance() {
        let manager = manager(vec![ConsentRegion::Gdpr]);
        assert!(manager.is_accepted(Some("accepted")));
        assert!(!manager.is_accepted(Some("declined")));
        assert!(!manager.is_accepted(None));
        assert_eq!(manager.consent_value(), "accepted");
        assert_eq!(manager.cookie(), ("geo_consent", 365));
    }

    #[test]
    fn parses_region_names() {
        assert_eq!(ConsentRegion::from_name("eu"), Some(ConsentRegion::Eu));
        assert_eq!(ConsentRegion::from_name("EEA"), Some(ConsentRegion::Eea));
        assert_eq!(ConsentRegion::from_name("gdpr"), Some(ConsentRegion::Gdpr));
        assert_eq!(ConsentRegion::from_name("nope"), None);
    }
}
