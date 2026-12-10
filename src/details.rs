//! Geolocation details — normalized location data returned by providers.

use serde::{Deserialize, Serialize};

/// Normalized geolocation details returned by a
/// [`GeolocationProvider`](crate::provider::GeolocationProvider).
///
/// All fields except `ip` are optional — a provider may return only a subset
/// of data depending on its plan and the IP being looked up.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GeolocationDetails {
    /// The IP address that was looked up.
    pub ip: Option<String>,
    /// City name.
    pub city: Option<String>,
    /// Region / state name.
    pub region: Option<String>,
    /// ISO 3166-2 region code (e.g. "CA").
    pub region_code: Option<String>,
    /// Country name.
    pub country: Option<String>,
    /// ISO 3166-1 alpha-2 country code (e.g. "US").
    pub country_code: Option<String>,
    /// Continent name.
    pub continent: Option<String>,
    /// Continent code (e.g. "NA").
    pub continent_code: Option<String>,
    /// Postal / ZIP code.
    pub postal_code: Option<String>,
    /// Latitude coordinate.
    pub latitude: Option<f64>,
    /// Longitude coordinate.
    pub longitude: Option<f64>,
    /// IANA timezone (e.g. "America/New_York").
    pub timezone: Option<String>,
    /// Timezone offset from UTC in hours (e.g. -8.0).
    pub timezone_offset: Option<f64>,
    /// Currency name (e.g. "US Dollar").
    pub currency: Option<String>,
    /// Currency code (e.g. "USD").
    pub currency_code: Option<String>,
    /// Currency symbol (e.g. "$").
    pub currency_symbol: Option<String>,
    /// ISP name.
    pub isp: Option<String>,
    /// Organization name.
    pub org: Option<String>,
    /// ASN number (e.g. "AS15169").
    pub asn: Option<String>,
    /// ASN organization name.
    pub asn_name: Option<String>,
    /// Connection type (e.g. "broadband", "mobile").
    pub connection_type: Option<String>,
    /// Whether the IP is a mobile connection.
    pub is_mobile: Option<bool>,
    /// Whether the IP is a proxy/VPN.
    pub is_proxy: Option<bool>,
    /// Whether the IP is a Tor exit node.
    pub is_tor: Option<bool>,
    /// Whether the IP is a crawler/bot.
    pub is_crawler: Option<bool>,
    /// Hostname resolved from the IP.
    pub hostname: Option<String>,
}

impl GeolocationDetails {
    /// Create a new empty `GeolocationDetails` with only the IP set.
    pub fn new(ip: impl Into<String>) -> Self {
        Self {
            ip: Some(ip.into()),
            ..Default::default()
        }
    }

    /// Returns `true` if both latitude and longitude are present.
    pub fn has_coordinates(&self) -> bool {
        self.latitude.is_some() && self.longitude.is_some()
    }

    /// Returns a short formatted address like "City, CountryCode".
    pub fn short_address(&self) -> Option<String> {
        match (&self.city, &self.country_code) {
            (Some(city), Some(cc)) => Some(format!("{city}, {cc}")),
            (Some(city), None) => Some(city.clone()),
            (None, Some(cc)) => Some(cc.clone()),
            (None, None) => None,
        }
    }

    /// Returns a full formatted address like "City, State Country PostalCode".
    pub fn full_address(&self) -> Option<String> {
        let parts: Vec<&str> = self
            .city
            .as_deref()
            .into_iter()
            .chain(self.region.as_deref())
            .chain(self.country.as_deref())
            .chain(self.postal_code.as_deref())
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }

    /// Returns the currency code when present, falling back to the currency name.
    pub fn currency_code_or_name(&self) -> Option<&str> {
        self.currency_code.as_deref().or(self.currency.as_deref())
    }
}

impl std::fmt::Display for GeolocationDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.ip.as_deref().unwrap_or("unknown"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_coordinates_works() {
        let d = GeolocationDetails {
            ip: Some("8.8.8.8".into()),
            latitude: Some(37.386),
            longitude: Some(-122.0838),
            ..Default::default()
        };
        assert!(d.has_coordinates());

        let d = GeolocationDetails {
            ip: Some("8.8.8.8".into()),
            latitude: Some(37.386),
            longitude: None,
            ..Default::default()
        };
        assert!(!d.has_coordinates());
    }

    #[test]
    fn short_address_works() {
        let d = GeolocationDetails {
            city: Some("Mountain View".into()),
            country_code: Some("US".into()),
            ..Default::default()
        };
        assert_eq!(d.short_address(), Some("Mountain View, US".into()));

        let d = GeolocationDetails {
            city: Some("Mountain View".into()),
            country_code: None,
            ..Default::default()
        };
        assert_eq!(d.short_address(), Some("Mountain View".into()));
    }
}
