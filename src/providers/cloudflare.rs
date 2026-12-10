//! Cloudflare provider — reads Cloudflare's visitor location headers.

use async_trait::async_trait;
use http::HeaderMap;

use crate::details::GeolocationDetails;
use crate::provider::{GeolocationProvider, ProviderError};

/// Uses Cloudflare's visitor location headers (`CF-IPCountry`, …) instead of
/// an external API. Requires the "Add visitor location headers" managed
/// transform and correctly configured trusted proxies.
#[derive(Debug, Clone, Default)]
pub struct Cloudflare {
    pub country: Option<String>,
    pub continent: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
    pub timezone: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl Cloudflare {
    /// Read the Cloudflare headers from a request.
    pub fn new(headers: &HeaderMap) -> Self {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        };
        let coordinate = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<f64>().ok())
        };

        Self {
            country: header("cf-ipcountry"),
            continent: header("cf-ipcontinent"),
            region: header("cf-region"),
            city: header("cf-ipcity"),
            postal_code: header("cf-postal-code"),
            timezone: header("cf-timezone"),
            latitude: coordinate("cf-iplatitude"),
            longitude: coordinate("cf-iplongitude"),
        }
    }

    /// Build details for the given IP from the captured headers.
    pub fn details_for(&self, ip: &str) -> GeolocationDetails {
        GeolocationDetails {
            ip: Some(ip.to_string()),
            country: self.country.clone(),
            country_code: self.country.clone(),
            continent: self.continent.clone(),
            continent_code: self.continent.clone(),
            region: self.region.clone(),
            city: self.city.clone(),
            postal_code: self.postal_code.clone(),
            timezone: self.timezone.clone(),
            latitude: self.latitude,
            longitude: self.longitude,
            ..Default::default()
        }
    }
}

#[async_trait]
impl GeolocationProvider for Cloudflare {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        Ok(self.details_for(ip))
    }

    fn name(&self) -> &str {
        "cloudflare"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("cf-ipcountry", "FR".parse().unwrap());
        headers.insert("cf-ipcontinent", "EU".parse().unwrap());
        headers.insert("cf-region", "Hauts-de-France".parse().unwrap());
        headers.insert("cf-ipcity", "Lille".parse().unwrap());
        headers.insert("cf-postal-code", "59000".parse().unwrap());
        headers.insert("cf-timezone", "Europe/Paris".parse().unwrap());
        headers.insert("cf-iplatitude", "50.63297".parse().unwrap());
        headers.insert("cf-iplongitude", "3.05858".parse().unwrap());
        headers
    }

    #[test]
    fn reads_cloudflare_headers() {
        let cf = Cloudflare::new(&headers());
        let details = cf.details_for("203.0.113.1");
        assert_eq!(details.country_code.as_deref(), Some("FR"));
        assert_eq!(details.country.as_deref(), Some("FR"));
        assert_eq!(details.city.as_deref(), Some("Lille"));
        assert_eq!(details.postal_code.as_deref(), Some("59000"));
        assert_eq!(details.timezone.as_deref(), Some("Europe/Paris"));
        assert_eq!(details.latitude, Some(50.63297));
    }

    #[test]
    fn missing_headers_are_none() {
        let details = Cloudflare::new(&HeaderMap::new()).details_for("1.1.1.1");
        assert!(details.country.is_none());
        assert!(details.latitude.is_none());
    }

    #[tokio::test]
    async fn lookup_uses_provided_ip() {
        let cf = Cloudflare::new(&headers());
        let details = cf.lookup("8.8.8.8").await.unwrap();
        assert_eq!(details.ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(cf.name(), "cloudflare");
    }
}
