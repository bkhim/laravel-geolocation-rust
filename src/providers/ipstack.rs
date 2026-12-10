//! IPStack provider.

use async_trait::async_trait;
use reqwest::Client;
use serde_json::Value;

use crate::details::GeolocationDetails;
use crate::provider::{GeolocationProvider, ProviderError};

use super::{bool_at, number_at, string_at, stringish_at};

const DEFAULT_BASE_URL: &str = "https://api.ipstack.com";

/// IPStack provider (`https://ipstack.com`).
pub struct IpStack {
    client: Client,
    access_key: String,
    base_url: String,
}

impl IpStack {
    pub fn new(access_key: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            access_key: access_key.into(),
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_base_url(access_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            access_key: access_key.into(),
            base_url: base_url.into(),
        }
    }

    /// Map an IPStack JSON body into normalized details.
    pub fn parse_response(data: &Value, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        if let Some(error) = data.get("error") {
            let code = error.get("code").and_then(|v| v.as_u64()).unwrap_or(0);
            let kind = error
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("error");
            let info = error
                .get("info")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(ProviderError::Status(
                400,
                format!("IPStack API error [{code}] {kind}: {info}"),
            ));
        }

        if data.get("country_code").is_none() {
            return Err(ProviderError::NoData("ipstack".into()));
        }

        let country_code = string_at(data, &["country_code"]);
        let asn = stringish_at(data, &["connection", "asn"]).map(|asn| {
            if asn.to_uppercase().starts_with("AS") {
                asn
            } else {
                format!("AS{asn}")
            }
        });

        Ok(GeolocationDetails {
            ip: Some(string_at(data, &["ip"]).unwrap_or_else(|| ip.to_string())),
            city: string_at(data, &["city"]),
            region: string_at(data, &["region_name"]),
            country: country_code.clone(),
            country_code,
            continent: string_at(data, &["continent_name"]),
            continent_code: string_at(data, &["continent_code"]),
            postal_code: string_at(data, &["zip"]),
            latitude: number_at(data, &["latitude"]),
            longitude: number_at(data, &["longitude"]),
            timezone: string_at(data, &["time_zone", "id"]),
            timezone_offset: number_at(data, &["time_zone", "gmt_offset"])
                .map(|seconds| seconds / 3600.0),
            currency: string_at(data, &["currency", "name"]),
            currency_code: string_at(data, &["currency", "code"]),
            currency_symbol: string_at(data, &["currency", "symbol"]),
            isp: string_at(data, &["connection", "isp"]),
            asn,
            asn_name: string_at(data, &["connection", "asn_org"]),
            connection_type: string_at(data, &["connection_type"]),
            is_proxy: bool_at(data, &["security", "is_proxy"]),
            is_crawler: bool_at(data, &["security", "is_crawler"]),
            is_tor: bool_at(data, &["security", "is_tor"]),
            ..Default::default()
        })
    }
}

#[async_trait]
impl GeolocationProvider for IpStack {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        if self.access_key.is_empty() {
            return Err(ProviderError::NoData("IPStack API key is missing".into()));
        }

        let url = format!("{}/{}", self.base_url.trim_end_matches('/'), ip);
        let response = self
            .client
            .get(&url)
            .query(&[("access_key", self.access_key.as_str()), ("format", "json")])
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(ProviderError::Status(
                response.status().as_u16(),
                response.text().await.unwrap_or_default(),
            ));
        }

        let data: Value = response.json().await?;
        Self::parse_response(&data, ip)
    }

    fn name(&self) -> &str {
        "ipstack"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_full_response() {
        let data = json!({
            "ip": "8.8.8.8",
            "city": "Mountain View",
            "region_name": "California",
            "country_code": "US",
            "latitude": 37.4,
            "longitude": -122.0,
            "time_zone": { "id": "America/Los_Angeles", "gmt_offset": -25200 },
            "currency": { "name": "US Dollar", "code": "USD", "symbol": "$" },
            "continent_name": "North America",
            "continent_code": "NA",
            "zip": "94043",
            "connection": { "isp": "Google", "asn": 15169, "asn_org": "Google LLC" },
            "security": { "is_proxy": false, "is_crawler": false, "is_tor": false }
        });

        let details = IpStack::parse_response(&data, "8.8.8.8").unwrap();
        assert_eq!(details.country_code.as_deref(), Some("US"));
        assert_eq!(details.country.as_deref(), Some("US"));
        assert_eq!(details.city.as_deref(), Some("Mountain View"));
        assert_eq!(details.region.as_deref(), Some("California"));
        assert_eq!(details.timezone_offset, Some(-7.0));
        assert_eq!(details.currency_code.as_deref(), Some("USD"));
        assert_eq!(details.currency_symbol.as_deref(), Some("$"));
        assert_eq!(details.asn.as_deref(), Some("AS15169"));
        assert_eq!(details.asn_name.as_deref(), Some("Google LLC"));
        assert_eq!(details.is_tor, Some(false));
    }

    #[test]
    fn parses_error_response() {
        let data = json!({
            "error": { "code": 101, "type": "invalid_access_key", "info": "bad key" }
        });
        let err = IpStack::parse_response(&data, "8.8.8.8").unwrap_err();
        assert!(matches!(err, ProviderError::Status(400, _)));
    }

    #[test]
    fn rejects_incomplete_response() {
        let data = json!({ "ip": "8.8.8.8" });
        assert!(IpStack::parse_response(&data, "8.8.8.8").is_err());
    }
}
