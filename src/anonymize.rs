//! IP anonymization addon — mirrors the PHP `IpAnonymizer`.
//!
//! Three modes:
//! - disabled                 → never mask
//! - enabled, no countries    → mask every IP
//! - enabled, country list    → mask only those countries (`"*"` means all)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Effective anonymization scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnonymizationScope {
    None,
    All,
    Gdpr,
}

/// Anonymization configuration.
#[derive(Debug, Clone)]
pub struct AnonymizationConfig {
    pub enabled: bool,
    /// Country codes to mask. Empty or containing `"*"` means every country.
    pub countries: Vec<String>,
    /// Leave private/reserved addresses untouched.
    pub preserve_local: bool,
    /// IPv4 netmask, e.g. `255.255.255.0`.
    pub ipv4_mask: Ipv4Addr,
    /// IPv6 netmask, e.g. `ffff:ffff:ffff:ffff::`.
    pub ipv6_mask: Ipv6Addr,
}

impl Default for AnonymizationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            countries: Vec::new(),
            preserve_local: false,
            ipv4_mask: Ipv4Addr::new(255, 255, 255, 0),
            ipv6_mask: Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0),
        }
    }
}

/// Applies the configured masking policy to IP addresses.
pub struct IpAnonymizer {
    config: AnonymizationConfig,
}

impl IpAnonymizer {
    pub fn new(config: AnonymizationConfig) -> Self {
        Self { config }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn scope(&self) -> AnonymizationScope {
        if !self.config.enabled {
            return AnonymizationScope::None;
        }
        let countries = self.countries();
        if countries.is_empty() || countries.iter().any(|c| c == "*") {
            AnonymizationScope::All
        } else {
            AnonymizationScope::Gdpr
        }
    }

    /// Anonymize an IP according to the policy and the resolved country.
    pub fn anonymize(&self, ip: &str, country: Option<&str>) -> String {
        if !self.should_anonymize(ip, country) {
            return ip.to_string();
        }
        self.mask(ip)
    }

    /// Decide whether the IP falls within the masking policy.
    pub fn should_anonymize(&self, ip: &str, country: Option<&str>) -> bool {
        if !self.config.enabled {
            return false;
        }
        if self.config.preserve_local && Self::is_local_ip(ip) {
            return false;
        }

        let countries = self.countries();
        if countries.is_empty() || countries.iter().any(|c| c == "*") {
            return true;
        }

        match country {
            Some(country) => countries.iter().any(|c| c.eq_ignore_ascii_case(country)),
            None => false,
        }
    }

    /// Mask an IP unconditionally using the configured masks.
    pub fn mask(&self, ip: &str) -> String {
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(addr)) => self.mask_v4(addr).to_string(),
            Ok(IpAddr::V6(addr)) => self.mask_v6(addr).to_string(),
            Err(_) => ip.to_string(),
        }
    }

    pub fn mask_v4(&self, addr: Ipv4Addr) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(addr) & u32::from(self.config.ipv4_mask))
    }

    pub fn mask_v6(&self, addr: Ipv6Addr) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(addr) & u128::from(self.config.ipv6_mask))
    }

    /// Whether an IP is loopback, private, link-local, or reserved.
    pub fn is_local_ip(ip: &str) -> bool {
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(addr)) => {
                addr.is_loopback()
                    || addr.is_private()
                    || addr.is_link_local()
                    || addr.is_unspecified()
                    || addr.is_broadcast()
                    || addr.is_documentation()
            }
            Ok(IpAddr::V6(addr)) => {
                let segments = addr.segments();
                addr.is_loopback()
                    || addr.is_unspecified()
                    || (segments[0] & 0xfe00) == 0xfc00 // unique local
                    || (segments[0] & 0xffc0) == 0xfe80 // link local
            }
            Err(_) => false,
        }
    }

    fn countries(&self) -> Vec<String> {
        self.config
            .countries
            .iter()
            .map(|c| c.to_uppercase())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_all() -> IpAnonymizer {
        IpAnonymizer::new(AnonymizationConfig {
            enabled: true,
            ..Default::default()
        })
    }

    #[test]
    fn disabled_never_masks() {
        let anonymizer = IpAnonymizer::new(AnonymizationConfig::default());
        assert_eq!(anonymizer.anonymize("8.8.8.8", Some("US")), "8.8.8.8");
        assert_eq!(anonymizer.scope(), AnonymizationScope::None);
    }

    #[test]
    fn masks_ipv4_last_octet() {
        let anonymizer = enabled_all();
        assert_eq!(anonymizer.mask("8.8.8.8"), "8.8.8.0");
        assert_eq!(anonymizer.scope(), AnonymizationScope::All);
    }

    #[test]
    fn masks_ipv6_last_64_bits() {
        let anonymizer = enabled_all();
        assert_eq!(anonymizer.mask("2001:4860:4860::8888"), "2001:4860:4860::");
    }

    #[test]
    fn preserves_local_when_configured() {
        let anonymizer = IpAnonymizer::new(AnonymizationConfig {
            enabled: true,
            preserve_local: true,
            ..Default::default()
        });
        assert_eq!(anonymizer.anonymize("192.168.1.5", None), "192.168.1.5");
        assert_eq!(anonymizer.anonymize("8.8.8.8", None), "8.8.8.0");
    }

    #[test]
    fn gdpr_scope_only_masks_listed_countries() {
        let anonymizer = IpAnonymizer::new(AnonymizationConfig {
            enabled: true,
            countries: vec!["FR".into(), "DE".into()],
            ..Default::default()
        });
        assert_eq!(anonymizer.scope(), AnonymizationScope::Gdpr);
        assert_eq!(anonymizer.anonymize("8.8.8.8", Some("FR")), "8.8.8.0");
        assert_eq!(anonymizer.anonymize("8.8.8.8", Some("fr")), "8.8.8.0");
        assert_eq!(anonymizer.anonymize("8.8.8.8", Some("US")), "8.8.8.8");
        assert_eq!(anonymizer.anonymize("8.8.8.8", None), "8.8.8.8");
    }

    #[test]
    fn star_country_masks_everything() {
        let anonymizer = IpAnonymizer::new(AnonymizationConfig {
            enabled: true,
            countries: vec!["*".into()],
            ..Default::default()
        });
        assert_eq!(anonymizer.scope(), AnonymizationScope::All);
        assert_eq!(anonymizer.anonymize("8.8.8.8", Some("US")), "8.8.8.0");
    }

    #[test]
    fn invalid_ip_is_returned_unchanged() {
        let anonymizer = enabled_all();
        assert_eq!(anonymizer.mask("not-an-ip"), "not-an-ip");
    }

    #[test]
    fn detects_local_addresses() {
        assert!(IpAnonymizer::is_local_ip("127.0.0.1"));
        assert!(IpAnonymizer::is_local_ip("10.0.0.1"));
        assert!(IpAnonymizer::is_local_ip("192.168.1.1"));
        assert!(IpAnonymizer::is_local_ip("::1"));
        assert!(!IpAnonymizer::is_local_ip("8.8.8.8"));
    }
}
