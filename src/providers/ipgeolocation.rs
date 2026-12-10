//! IPGeolocation provider.

use async_trait::async_trait;
use reqwest::Client;
use serde_json::Value;

use crate::details::GeolocationDetails;
use crate::provider::{GeolocationProvider, ProviderError};

use super::{bool_at, number_at, string_at};

const DEFAULT_BASE_URL: &str = "https://api.ipgeolocation.io/ipgeo";

/// IPGeolocation provider (`https://ipgeolocation.io`).
pub struct IpGeolocation {
    client: Client,
    api_key: String,
    language: Option<String>,
    include_hostname: bool,
    include_security: bool,
    include_useragent: bool,
    base_url: String,
}

impl IpGeolocation {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            client: Client::new(),
            api_key: api_key.into(),
            language: None,
            include_hostname: false,
            include_security: false,
            include_useragent: false,
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = Some(language.into());
        self
    }

    pub fn include_hostname(mut self, include: bool) -> Self {
        self.include_hostname = include;
        self
    }

    pub fn include_security(mut self, include: bool) -> Self {
        self.include_security = include;
        self
    }

    pub fn include_useragent(mut self, include: bool) -> Self {
        self.include_useragent = include;
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Map an IPGeolocation JSON body into normalized details.
    pub fn parse_response(data: &Value, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        if let Some(message) = data.get("message").and_then(|v| v.as_str())
            && message.to_lowercase().contains("error")
        {
            return Err(ProviderError::Status(
                400,
                format!("IPGeolocation API error: {message}"),
            ));
        }

        if data.get("ip").is_none() {
            return Err(ProviderError::NoData("ipgeolocation".into()));
        }

        // Some plans nest location fields under `location`; others are flat.
        let location = match data.get("location") {
            Some(value) if value.is_object() => value,
            _ => data,
        };

        let country_code = string_at(location, &["country_code2"]);
        let isp = string_at(data, &["isp"]);
        let organization = string_at(data, &["organization"]);

        Ok(GeolocationDetails {
            ip: Some(string_at(data, &["ip"]).unwrap_or_else(|| ip.to_string())),
            city: string_at(location, &["city"]),
            region: string_at(location, &["state_prov"]),
            country: country_code.clone(),
            country_code,
            continent: string_at(location, &["continent_name"]),
            continent_code: string_at(location, &["continent_code"]),
            postal_code: string_at(location, &["zipcode"]),
            latitude: number_at(location, &["latitude"]),
            longitude: number_at(location, &["longitude"]),
            timezone: string_at(data, &["time_zone", "name"]),
            timezone_offset: number_at(data, &["time_zone", "offset"]),
            currency: string_at(data, &["currency", "name"]),
            currency_code: string_at(data, &["currency", "code"]),
            currency_symbol: string_at(data, &["currency", "symbol"]),
            isp: isp.clone(),
            org: isp.or(organization.clone()),
            asn: string_at(data, &["asn"]),
            asn_name: organization,
            connection_type: string_at(data, &["connection_type"]),
            is_mobile: bool_at(data, &["device", "is_mobile"]),
            is_proxy: bool_at(data, &["security", "is_proxy"]),
            is_crawler: bool_at(data, &["security", "is_crawler"]),
            is_tor: bool_at(data, &["security", "is_tor"]),
            hostname: string_at(data, &["hostname"]),
            ..Default::default()
        })
    }
}

#[async_trait]
impl GeolocationProvider for IpGeolocation {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        if self.api_key.is_empty() {
            return Err(ProviderError::NoData(
                "IPGeolocation API key is missing".into(),
            ));
        }

        let mut params: Vec<(String, String)> = vec![
            ("apiKey".into(), self.api_key.clone()),
            ("format".into(), "json".into()),
            ("ip".into(), ip.to_string()),
        ];

        if let Some(language) = &self.language
            && language != "en"
        {
            params.push(("lang".into(), language.clone()));
        }

        let mut fields: Vec<&str> = Vec::new();
        if self.include_hostname {
            fields.push("hostname");
        }
        if self.include_security {
            fields.push("security");
        }
        if self.include_useragent {
            fields.push("user_agent");
        }
        if !fields.is_empty() {
            params.push(("fields".into(), fields.join(",")));
        }

        let response = self
            .client
            .get(&self.base_url)
            .query(&params)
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
        "ipgeolocation"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_nested_response() {
        let data = json!({
            "ip": "8.8.8.8",
            "location": {
                "city": "Mountain View",
                "state_prov": "California",
                "country_code2": "US",
                "latitude": 37.4,
                "longitude": -122.0,
                "continent_name": "North America",
                "continent_code": "NA",
                "zipcode": "94043"
            },
            "time_zone": { "name": "America/Los_Angeles", "offset": -7.0 },
            "currency": { "name": "US Dollar", "code": "USD", "symbol": "$" },
            "isp": "Google",
            "organization": "Google LLC",
            "asn": "AS15169",
            "connection_type": "broadband"
        });

        let details = IpGeolocation::parse_response(&data, "8.8.8.8").unwrap();
        assert_eq!(details.country_code.as_deref(), Some("US"));
        assert_eq!(details.city.as_deref(), Some("Mountain View"));
        assert_eq!(details.region.as_deref(), Some("California"));
        assert_eq!(details.timezone_offset, Some(-7.0));
        assert_eq!(details.isp.as_deref(), Some("Google"));
        assert_eq!(details.org.as_deref(), Some("Google"));
        assert_eq!(details.asn_name.as_deref(), Some("Google LLC"));
        assert_eq!(details.asn.as_deref(), Some("AS15169"));
    }

    #[test]
    fn parses_flat_response() {
        let data = json!({
            "ip": "1.1.1.1",
            "city": "Sydney",
            "state_prov": "New South Wales",
            "country_code2": "AU",
            "latitude": -33.8,
            "longitude": 151.2
        });
        let details = IpGeolocation::parse_response(&data, "1.1.1.1").unwrap();
        assert_eq!(details.country_code.as_deref(), Some("AU"));
        assert_eq!(details.city.as_deref(), Some("Sydney"));
    }

    #[test]
    fn rejects_error_message() {
        let data = json!({ "message": "Invalid API key provided" });
        assert!(IpGeolocation::parse_response(&data, "8.8.8.8").is_err());
    }

    #[test]
    fn rejects_missing_ip() {
        let data = json!({ "city": "Nowhere" });
        assert!(IpGeolocation::parse_response(&data, "8.8.8.8").is_err());
    }
}
