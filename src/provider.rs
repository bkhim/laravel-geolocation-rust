//! Geolocation providers — trait and implementations for IP lookup.

use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use tracing::debug;

use crate::details::GeolocationDetails;
use crate::provider::provider_impl::*;

/// Trait for geolocation providers.
///
/// Implement this trait to add a new IP lookup provider. The provider is
/// responsible for calling its API (or reading local data) and normalizing
/// the result into [`GeolocationDetails`].
#[async_trait]
pub trait GeolocationProvider: Send + Sync {
    /// Look up geolocation data for an IP address.
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError>;

    /// Returns the provider name (used for cache keys and logging).
    fn name(&self) -> &str;
}

/// Error returned by geolocation providers.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Failed to parse response: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("Provider returned status {0}: {1}")]
    Status(u16, String),
    #[error("Provider '{0}' returned no data")]
    NoData(String),
    #[error("Invalid IP address: {0}")]
    InvalidIp(String),
    #[error("MaxMind database error: {0}")]
    MaxMind(String),
}

impl From<maxminddb::MaxMindDbError> for ProviderError {
    fn from(e: maxminddb::MaxMindDbError) -> Self {
        ProviderError::MaxMind(e.to_string())
    }
}

/// `IpApi` provider — free tier, no API key required.
pub struct IpApi {
    client: Client,
    base_url: String,
}

impl IpApi {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
            base_url: "https://ipapi.co/json/".to_string(),
        }
    }

    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            base_url: base_url.into(),
        }
    }
}

impl Default for IpApi {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GeolocationProvider for IpApi {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        let url = format!("{}{}/json/", self.base_url, ip);
        debug!(provider = "ipapi", ip = %ip, url = %url, "looking up IP");

        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(ProviderError::Status(
                resp.status().as_u16(),
                resp.text().await.unwrap_or_default(),
            ));
        }

        let data: IpApiResponse = resp.json().await?;
        Ok(data.into_details(ip))
    }

    fn name(&self) -> &str {
        "ipapi"
    }
}

/// `IpInfo` provider — requires an access token.
pub struct IpInfo {
    client: Client,
    access_token: Option<String>,
}

impl IpInfo {
    pub fn new(access_token: impl Into<Option<String>>) -> Self {
        Self {
            client: Client::new(),
            access_token: access_token.into(),
        }
    }
}

#[async_trait]
impl GeolocationProvider for IpInfo {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        let url = format!("https://ipinfo.io/{ip}/json");
        debug!(provider = "ipinfo", ip = %ip, "looking up IP");

        let mut req = self.client.get(&url);
        if let Some(token) = &self.access_token {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(ProviderError::Status(
                resp.status().as_u16(),
                resp.text().await.unwrap_or_default(),
            ));
        }

        let data: IpInfoResponse = resp.json().await?;
        Ok(data.into_details(ip))
    }

    fn name(&self) -> &str {
        "ipinfo"
    }
}

/// `NullProvider` — returns only the IP, never makes an external request.
/// Useful for privacy-sensitive or offline deployments.
pub struct NullProvider;

impl NullProvider {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NullProvider {
    fn default() -> Self {
        Self
    }
}

#[async_trait]
impl GeolocationProvider for NullProvider {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        Ok(GeolocationDetails::new(ip))
    }

    fn name(&self) -> &str {
        "null"
    }
}

/// `MaxMindProvider` — looks up IP addresses using a local MaxMind GeoLite2
/// MMDB database file. No external network requests are made.
pub struct MaxMindProvider {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl MaxMindProvider {
    /// Open a MaxMind GeoLite2 MMDB database file from the given path.
    pub fn new<P: AsRef<std::path::Path>>(path: P) -> Result<Self, ProviderError> {
        let reader = maxminddb::Reader::open_readfile(path)
            .map_err(|e| ProviderError::MaxMind(e.to_string()))?;
        Ok(Self { reader })
    }
}

impl Default for MaxMindProvider {
    fn default() -> Self {
        // Try the conventional path, fall back gracefully if missing.
        let path = std::env::var("MAXMIND_DATABASE_PATH").unwrap_or_else(|_| {
            "/var/www/laravel-rust-test-project/storage/app/geoip/GeoLite2-City.mmdb".to_string()
        });
        Self::new(&path)
            .unwrap_or_else(|e| panic!("Failed to open MaxMind database at {path}: {e}"))
    }
}

#[async_trait]
impl GeolocationProvider for MaxMindProvider {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        let ip_addr: std::net::IpAddr = ip
            .parse()
            .map_err(|_| ProviderError::InvalidIp(ip.to_string()))?;

        let city: provider_impl::MaxMindCity = self
            .reader
            .lookup(ip_addr)
            .map_err(|e| ProviderError::MaxMind(e.to_string()))?
            .ok_or_else(|| ProviderError::NoData(format!("no MaxMind data for {ip}")))?;

        Ok(city.into_details(ip))
    }

    fn name(&self) -> &str {
        "maxmind"
    }
}

/// Internal helper module for provider response deserialization.
#[allow(dead_code)] // Fields mirror the upstream JSON even when unused.
mod provider_impl {
    use super::*;

    /// IpAPI response fields.
    #[derive(Debug, Deserialize)]
    pub(super) struct IpApiResponse {
        pub ip: Option<String>,
        pub city: Option<String>,
        pub region: Option<String>,
        pub country: Option<String>,
        pub country_code: Option<String>,
        pub continent_code: Option<String>,
        pub region_code: Option<String>,
        pub postal: Option<String>,
        pub latitude: Option<f64>,
        pub longitude: Option<f64>,
        pub timezone: Option<String>,
        pub currency: Option<String>,
        pub currency_name: Option<String>,
        pub languages: Option<String>,
        pub asn: Option<String>,
        pub org: Option<String>,
        pub isp: Option<String>,
        pub proxy: Option<bool>,
        pub tor: Option<bool>,
    }

    impl IpApiResponse {
        pub(super) fn into_details(self, ip: &str) -> GeolocationDetails {
            let country_code = self.country_code.clone();
            let country = self.country.clone();
            let continent_code = self.continent_code.clone();
            let region = self.region.clone();
            let city = self.city.clone();
            let postal_code = self.postal.clone();
            let latitude = self.latitude;
            let longitude = self.longitude;
            let timezone = self.timezone.clone();
            let currency_code = self.currency.clone();
            let isp = self.isp.clone();
            let org = self.org.clone();
            let asn = self.asn.clone();

            GeolocationDetails {
                ip: Some(ip.to_string()),
                country_code,
                country,
                continent_code,
                region,
                city,
                postal_code,
                latitude,
                longitude,
                timezone,
                currency_code,
                isp,
                org,
                asn,
                is_proxy: self.proxy,
                is_tor: self.tor,
                ..Default::default()
            }
        }
    }

    /// IpInfo response fields.
    #[derive(Debug, Deserialize)]
    pub(super) struct IpInfoResponse {
        pub ip: Option<String>,
        pub hostname: Option<String>,
        pub city: Option<String>,
        pub region: Option<String>,
        pub country: Option<String>,
        pub continent: Option<String>,
        pub continent_code: Option<String>,
        pub region_code: Option<String>,
        pub postal: Option<String>,
        pub loc: Option<String>, // "37.4056,-122.0775"
        pub timezone: Option<String>,
        pub currency: Option<String>,
        pub currency_name: Option<String>,
        pub languages: Option<String>,
        pub org: Option<String>, // "AS15169 Google LLC"
        pub isp: Option<String>,
        pub proxy: Option<bool>,
        pub tor: Option<bool>,
        pub abuse: Option<bool>,
        pub anycast: Option<bool>,
    }

    impl IpInfoResponse {
        pub(super) fn into_details(self, ip: &str) -> GeolocationDetails {
            let country = self.country.clone();
            // IPinfo's `country` field IS the ISO 3166-1 alpha-2 code (e.g. "US").
            let country_code = self.country.clone();
            let continent = self.continent.clone();
            let continent_code = self.continent_code.clone();
            let region = self.region.clone();
            let city = self.city.clone();
            let postal_code = self.postal.clone();
            let timezone = self.timezone.clone();
            let currency_code = self.currency.clone();
            let org = self.org.clone();

            // Parse ASN from org string: "AS15169 Google LLC" -> asn="AS15169", asn_name="Google LLC"
            let (asn, asn_name) = self
                .org
                .as_deref()
                .map(|org| {
                    let parts: Vec<&str> = org.splitn(2, ' ').collect();
                    (
                        parts.first().map(|s| s.to_string()),
                        parts.get(1).map(|s| s.to_string()),
                    )
                })
                .unwrap_or((None, None));

            // Parse latitude/longitude from loc string: "37.4056,-122.0775"
            let (latitude, longitude) = self
                .loc
                .as_deref()
                .map(|loc| {
                    let parts: Vec<&str> = loc.split(',').collect();
                    let lat = parts.first().and_then(|s| s.parse::<f64>().ok());
                    let lon = parts.get(1).and_then(|s| s.parse::<f64>().ok());
                    (lat, lon)
                })
                .unwrap_or((None, None));

            GeolocationDetails {
                ip: Some(ip.to_string()),
                hostname: self.hostname,
                country_code,
                country,
                continent,
                continent_code,
                region,
                city,
                postal_code,
                latitude,
                longitude,
                timezone,
                currency_code,
                isp: self.isp,
                org,
                asn,
                asn_name,
                is_proxy: self.proxy,
                is_tor: self.tor,
                ..Default::default()
            }
        }
    }

    /// MaxMind GeoLite2 response fields (city database).
    #[derive(Debug, Deserialize)]
    pub(super) struct MaxMindCity {
        pub country: Option<MaxMindCountry>,
        pub city: Option<MaxMindCityName>,
        pub subdivisions: Option<Vec<MaxMindSubdivision>>,
        pub location: Option<MaxMindLocation>,
        pub traits: Option<MaxMindTraits>,
    }

    #[derive(Debug, Deserialize, Clone)]
    pub(super) struct MaxMindCountry {
        pub names: Option<HashMap<String, String>>,
        pub iso_code: Option<String>,
        pub continent: Option<MaxMindContinent>,
    }

    #[derive(Debug, Deserialize, Clone)]
    pub(super) struct MaxMindContinent {
        pub names: Option<HashMap<String, String>>,
        pub code: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct MaxMindCityName {
        pub names: Option<HashMap<String, String>>,
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct MaxMindSubdivision {
        pub names: Option<HashMap<String, String>>,
        pub iso_code: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct MaxMindLocation {
        pub latitude: Option<f64>,
        pub longitude: Option<f64>,
        pub timezone: Option<String>,
        pub postal_code: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct MaxMindTraits {
        pub is_proxy: Option<bool>,
    }

    impl MaxMindCity {
        pub(super) fn into_details(self, ip: &str) -> GeolocationDetails {
            let country_clone = self.country.clone();
            let country_code = self.country.as_ref().and_then(|c| c.iso_code.clone());
            let country = self
                .country
                .and_then(|c| c.names)
                .and_then(|n| n.get("en").cloned());
            let continent_code = country_clone
                .as_ref()
                .and_then(|c| c.continent.as_ref())
                .and_then(|ct| ct.code.clone());
            let continent = country_clone
                .and_then(|c| c.continent)
                .and_then(|ct| ct.names)
                .and_then(|n| n.get("en").cloned());
            let region = self
                .subdivisions
                .and_then(|s| s.into_iter().next())
                .and_then(|s| s.names)
                .and_then(|n| n.get("en").cloned());
            let city = self
                .city
                .and_then(|c| c.names)
                .and_then(|n| n.get("en").cloned());
            let postal_code = self.location.as_ref().and_then(|l| l.postal_code.clone());
            let latitude = self.location.as_ref().and_then(|l| l.latitude);
            let longitude = self.location.as_ref().and_then(|l| l.longitude);
            let timezone = self.location.as_ref().and_then(|l| l.timezone.clone());
            let is_proxy = self.traits.and_then(|t| t.is_proxy);

            GeolocationDetails {
                ip: Some(ip.to_string()),
                country_code,
                country,
                continent_code,
                continent,
                region,
                city,
                postal_code,
                latitude,
                longitude,
                timezone,
                is_proxy,
                ..Default::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn null_provider_returns_ip_only() {
        let provider = NullProvider;
        let details = provider.lookup("8.8.8.8").await.unwrap();
        assert_eq!(details.ip.as_deref(), Some("8.8.8.8"));
        assert!(details.country_code.is_none());
        assert!(details.city.is_none());
    }

    #[tokio::test]
    async fn ip_api_response_parsing() {
        let response = IpApiResponse {
            ip: Some("8.8.8.8".into()),
            city: Some("Mountain View".into()),
            region: Some("California".into()),
            country: Some("United States".into()),
            country_code: Some("US".into()),
            continent_code: Some("NA".into()),
            region_code: Some("CA".into()),
            postal: Some("94043".into()),
            latitude: Some(37.386),
            longitude: Some(-122.0838),
            timezone: Some("America/Los_Angeles".into()),
            currency: Some("USD".into()),
            currency_name: Some("US Dollar".into()),
            languages: Some("en".into()),
            asn: Some("AS15169".into()),
            org: Some("Google LLC".into()),
            isp: Some("Google LLC".into()),
            proxy: Some(false),
            tor: Some(false),
        };

        let details = response.into_details("8.8.8.8");
        assert_eq!(details.ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(details.city.as_deref(), Some("Mountain View"));
        assert_eq!(details.country_code.as_deref(), Some("US"));
        assert_eq!(details.latitude, Some(37.386));
        assert_eq!(details.longitude, Some(-122.0838));
        assert_eq!(details.is_proxy, Some(false));
    }
}
