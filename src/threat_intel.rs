//! Threat intelligence — mirrors the PHP `ThreatIntelligenceService`.
//!
//! Queries AbuseIPDB for an IP's abuse confidence score, with positive and
//! negative caching.

use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use serde_json::Value;

use crate::cache::CacheStore;

/// Threat intelligence settings.
#[derive(Debug, Clone)]
pub struct ThreatIntelligenceConfig {
    pub api_key: Option<String>,
    pub cache_ttl: u64,
    pub failure_ttl: u64,
    pub min_confidence_score: u32,
}

impl Default for ThreatIntelligenceConfig {
    fn default() -> Self {
        Self {
            api_key: None,
            cache_ttl: 3600,
            failure_ttl: 300,
            min_confidence_score: 50,
        }
    }
}

/// Looks up IP reputation in AbuseIPDB.
pub struct ThreatIntelligenceService {
    client: Client,
    config: ThreatIntelligenceConfig,
    cache: Option<Arc<dyn CacheStore>>,
}

impl ThreatIntelligenceService {
    pub fn new(config: ThreatIntelligenceConfig) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            client,
            config,
            cache: None,
        }
    }

    pub fn with_cache(mut self, cache: Arc<dyn CacheStore>) -> Self {
        self.cache = Some(cache);
        self
    }

    fn cache_key(ip: &str) -> String {
        format!("threat:abuseipdb:{ip}")
    }

    /// Fetch the AbuseIPDB `data` object for an IP, or `None` on failure or
    /// when no API key is configured.
    pub async fn check_ip(&self, ip: &str) -> Option<Value> {
        let api_key = self.config.api_key.as_ref()?;
        let cache_key = Self::cache_key(ip);

        if let Some(cache) = &self.cache
            && let Some(cached) = cache.get(&cache_key).await
        {
            if cached == "false" {
                return None;
            }
            if let Ok(value) = serde_json::from_str::<Value>(&cached) {
                return Some(value);
            }
        }

        let response = self
            .client
            .get("https://api.abuseipdb.com/api/v2/check")
            .header("Key", api_key)
            .header("Accept", "application/json")
            .query(&[("ipAddress", ip), ("maxAgeInDays", "90")])
            .send()
            .await;

        let data = match response {
            Ok(response) if response.status().is_success() => response
                .json::<Value>()
                .await
                .ok()
                .and_then(|body| body.get("data").cloned()),
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(ip = %ip, error = %error, "AbuseIPDB request failed");
                None
            }
        };

        if let Some(cache) = &self.cache {
            match &data {
                Some(value) => {
                    if let Ok(encoded) = serde_json::to_string(value) {
                        cache.set(&cache_key, &encoded, self.config.cache_ttl).await;
                    }
                }
                None => {
                    cache
                        .set(&cache_key, "false", self.config.failure_ttl)
                        .await;
                }
            }
        }

        data
    }

    /// Whether the IP is considered a threat at the configured threshold.
    pub async fn is_threat(&self, ip: &str) -> bool {
        match self.check_ip(ip).await {
            Some(data) => Self::score_from_data(&data) >= self.config.min_confidence_score,
            None => false,
        }
    }

    /// Raw AbuseIPDB details for an IP.
    pub async fn get_threat_details(&self, ip: &str) -> Option<Value> {
        self.check_ip(ip).await
    }

    /// Forget the cached reputation for an IP.
    pub async fn forget(&self, ip: &str) {
        if let Some(cache) = &self.cache {
            cache.remove(&Self::cache_key(ip)).await;
        }
    }

    /// Read `abuseConfidenceScore` (0-100) from an AbuseIPDB `data` object.
    pub fn score_from_data(data: &Value) -> u32 {
        match data.get("abuseConfidenceScore") {
            Some(Value::Number(number)) => number.as_u64().unwrap_or(0) as u32,
            Some(Value::String(text)) => text.parse().unwrap_or(0),
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MemoryCache;
    use serde_json::json;

    #[test]
    fn reads_confidence_score() {
        assert_eq!(
            ThreatIntelligenceService::score_from_data(&json!({ "abuseConfidenceScore": 80 })),
            80
        );
        assert_eq!(
            ThreatIntelligenceService::score_from_data(&json!({ "abuseConfidenceScore": "42" })),
            42
        );
        assert_eq!(ThreatIntelligenceService::score_from_data(&json!({})), 0);
    }

    #[tokio::test]
    async fn no_api_key_means_not_a_threat() {
        let service = ThreatIntelligenceService::new(ThreatIntelligenceConfig::default());
        assert!(!service.is_threat("8.8.8.8").await);
        assert!(service.check_ip("8.8.8.8").await.is_none());
    }

    #[tokio::test]
    async fn negative_cache_short_circuits() {
        let cache = Arc::new(MemoryCache::new());
        cache
            .set(
                &ThreatIntelligenceService::cache_key("8.8.8.8"),
                "false",
                60,
            )
            .await;
        let service = ThreatIntelligenceService::new(ThreatIntelligenceConfig {
            api_key: Some("key".into()),
            ..Default::default()
        })
        .with_cache(cache);

        // The negative marker is returned before any network call.
        assert!(service.check_ip("8.8.8.8").await.is_none());
    }
}
