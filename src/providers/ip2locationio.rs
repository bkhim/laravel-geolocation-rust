//! IP2Location.io provider.

use async_trait::async_trait;
use reqwest::Client;
use serde_json::Value;

use crate::details::GeolocationDetails;
use crate::provider::{GeolocationProvider, ProviderError};
use crate::timezone;

use super::{bool_at, clean_string_at, number_at, string_at, stringish_at};

const DEFAULT_BASE_URL: &str = "https://api.ip2location.io";

/// IP2Location.io provider (`https://ip2location.io`).
pub struct Ip2LocationIo {
    client: Client,
    api_key: Option<String>,
    language: Option<String>,
    base_url: String,
}

impl Ip2LocationIo {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            client: Client::new(),
            api_key: api_key.into(),
            language: None,
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_language(mut self, language: impl Into<String>) -> Self {
        self.language = Some(language.into());
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// The API reports translation errors with code 10004 or a message.
    fn is_translation_error(data: &Value) -> bool {
        let code = super::at(data, &["error", "error_code"]).and_then(|v| v.as_u64());
        let message = super::at(data, &["error", "error_message"]).and_then(|v| v.as_str());
        code == Some(10004)
            || message
                .map(|m| m.contains("Translation is not available"))
                .unwrap_or(false)
    }

    /// Map an IP2Location.io JSON body into normalized details.
    pub fn parse_response(data: &Value, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        if let Some(message) = super::at(data, &["error", "error_message"]).and_then(|v| v.as_str())
        {
            return Err(ProviderError::Status(
                400,
                format!("IP2Location.io API error: {message}"),
            ));
        }

        if data.get("ip").is_none() {
            return Err(ProviderError::NoData("ip2locationio".into()));
        }

        let raw_asn = stringish_at(data, &["asn"]);
        let asn = raw_asn
            .as_ref()
            .map(|asn| format!("AS{}", asn.trim_start_matches("AS")));

        Ok(GeolocationDetails {
            ip: Some(string_at(data, &["ip"]).unwrap_or_else(|| ip.to_string())),
            city: string_at(data, &["city_name"]),
            region: string_at(data, &["region_name"]),
            country: string_at(data, &["country_name"])
                .or_else(|| string_at(data, &["country_code"])),
            country_code: string_at(data, &["country_code"]),
            continent: string_at(data, &["continent", "name"]),
            continent_code: string_at(data, &["continent", "code"]),
            postal_code: clean_string_at(data, &["zip_code"]),
            latitude: number_at(data, &["latitude"]),
            longitude: number_at(data, &["longitude"]),
            timezone: string_at(data, &["time_zone_info", "olson"]),
            timezone_offset: Self::calculate_timezone_offset(data),
            currency: string_at(data, &["country", "currency", "name"]),
            currency_code: string_at(data, &["country", "currency", "code"]),
            currency_symbol: string_at(data, &["country", "currency", "symbol"]),
            isp: string_at(data, &["isp"]),
            org: raw_asn,
            asn,
            asn_name: string_at(data, &["as"]),
            connection_type: Self::map_connection_type(
                super::at(data, &["net_speed"]).and_then(|v| v.as_str()),
            ),
            is_mobile: Self::detect_mobile(data),
            is_proxy: bool_at(data, &["is_proxy"]),
            is_tor: bool_at(data, &["proxy", "is_tor"]),
            is_crawler: bool_at(data, &["proxy", "is_web_crawler"]),
            hostname: string_at(data, &["domain"]),
            ..Default::default()
        })
    }

    /// Offset in hours from `time_zone_info.gmt_offset` (seconds) or the
    /// `time_zone` string (`"+08:00"`).
    pub fn calculate_timezone_offset(data: &Value) -> Option<f64> {
        if let Some(seconds) = number_at(data, &["time_zone_info", "gmt_offset"]) {
            return Some(seconds / 3600.0);
        }
        string_at(data, &["time_zone"]).and_then(|value| timezone::offset_hours_from_string(&value))
    }

    /// Map IP2Location.io `net_speed` values to connection types.
    pub fn map_connection_type(net_speed: Option<&str>) -> Option<String> {
        let net_speed = net_speed?;
        if net_speed.is_empty() {
            return None;
        }
        Some(
            match net_speed.to_uppercase().as_str() {
                "DIAL" => "dialup",
                "DSL" => "broadband",
                "COMP" => "corporate",
                "T1" => "datacenter",
                "SAT" => "satellite",
                other => return Some(other.to_lowercase()),
            }
            .to_string(),
        )
    }

    /// Mobile detection from `mcc`/`mnc`/`mobile_brand`.
    pub fn detect_mobile(data: &Value) -> Option<bool> {
        let mcc = super::at(data, &["mcc"]).and_then(|v| v.as_str())?;
        let mnc = super::at(data, &["mnc"]).and_then(|v| v.as_str())?;
        let brand = super::at(data, &["mobile_brand"]).and_then(|v| v.as_str())?;

        if mcc == "-" && mnc == "-" && brand == "-" {
            Some(false)
        } else if mcc != "-" && mnc != "-" && brand != "-" {
            Some(true)
        } else {
            None
        }
    }
}

#[async_trait]
impl GeolocationProvider for Ip2LocationIo {
    async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        let data = self.request(ip, true).await?;

        // Paid translation can fail on free plans; retry once without it.
        if Self::is_translation_error(&data) {
            let data = self.request(ip, false).await?;
            return Self::parse_response(&data, ip);
        }

        Self::parse_response(&data, ip)
    }

    fn name(&self) -> &str {
        "ip2locationio"
    }
}

impl Ip2LocationIo {
    async fn request(&self, ip: &str, allow_language: bool) -> Result<Value, ProviderError> {
        let mut params: Vec<(String, String)> = vec![
            ("format".into(), "json".into()),
            ("ip".into(), ip.to_string()),
        ];
        if let Some(key) = &self.api_key {
            params.push(("key".into(), key.clone()));
        }
        if allow_language
            && let (Some(_), Some(language)) = (&self.api_key, &self.language)
            && language != "en"
        {
            params.push(("lang".into(), language.clone()));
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
        Ok(response.json().await?)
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
            "country_code": "US",
            "country_name": "United States of America",
            "region_name": "California",
            "city_name": "Mountain View",
            "latitude": 37.4,
            "longitude": -122.0,
            "zip_code": "94043",
            "time_zone_info": { "olson": "America/Los_Angeles", "gmt_offset": -25200 },
            "asn": "15169",
            "as": "Google LLC",
            "isp": "Google",
            "domain": "google.com",
            "net_speed": "T1",
            "is_proxy": false,
            "proxy": { "is_tor": false, "is_web_crawler": false },
            "mcc": "-", "mnc": "-", "mobile_brand": "-",
            "continent": { "name": "North America", "code": "NA" },
            "country": { "currency": { "name": "US Dollar", "code": "USD", "symbol": "$" } }
        });

        let details = Ip2LocationIo::parse_response(&data, "8.8.8.8").unwrap();
        assert_eq!(details.country_code.as_deref(), Some("US"));
        assert_eq!(details.city.as_deref(), Some("Mountain View"));
        assert_eq!(details.timezone_offset, Some(-7.0));
        assert_eq!(details.asn.as_deref(), Some("AS15169"));
        assert_eq!(details.org.as_deref(), Some("15169"));
        assert_eq!(details.asn_name.as_deref(), Some("Google LLC"));
        assert_eq!(details.connection_type.as_deref(), Some("datacenter"));
        assert_eq!(details.is_mobile, Some(false));
        assert_eq!(details.currency_code.as_deref(), Some("USD"));
        assert_eq!(details.postal_code.as_deref(), Some("94043"));
    }

    #[test]
    fn dash_postal_code_is_none() {
        let data = json!({ "ip": "1.1.1.1", "zip_code": "-" });
        let details = Ip2LocationIo::parse_response(&data, "1.1.1.1").unwrap();
        assert!(details.postal_code.is_none());
    }

    #[test]
    fn timezone_offset_from_string() {
        let data = json!({ "time_zone": "+05:30" });
        assert_eq!(Ip2LocationIo::calculate_timezone_offset(&data), Some(5.5));
    }

    #[test]
    fn connection_type_mapping() {
        assert_eq!(
            Ip2LocationIo::map_connection_type(Some("DIAL")).as_deref(),
            Some("dialup")
        );
        assert_eq!(
            Ip2LocationIo::map_connection_type(Some("SAT")).as_deref(),
            Some("satellite")
        );
        assert_eq!(
            Ip2LocationIo::map_connection_type(Some("XYZ")).as_deref(),
            Some("xyz")
        );
        assert_eq!(Ip2LocationIo::map_connection_type(None), None);
    }

    #[test]
    fn mobile_detection() {
        assert_eq!(
            Ip2LocationIo::detect_mobile(&json!({"mcc":"-","mnc":"-","mobile_brand":"-"})),
            Some(false)
        );
        assert_eq!(
            Ip2LocationIo::detect_mobile(&json!({"mcc":"520","mnc":"05","mobile_brand":"dtac"})),
            Some(true)
        );
        assert_eq!(Ip2LocationIo::detect_mobile(&json!({})), None);
    }

    #[test]
    fn detects_translation_errors() {
        assert!(Ip2LocationIo::is_translation_error(&json!({
            "error": { "error_code": 10004, "error_message": "Translation is not available" }
        })));
        assert!(!Ip2LocationIo::is_translation_error(
            &json!({ "ip": "1.1.1.1" })
        ));
    }

    #[test]
    fn rejects_api_error() {
        let data = json!({ "error": { "error_message": "Invalid API key" } });
        assert!(Ip2LocationIo::parse_response(&data, "8.8.8.8").is_err());
    }
}
