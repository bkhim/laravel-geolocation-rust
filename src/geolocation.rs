//! Configurable geolocation service with fallback and caching.
//!
//! Mirrors the PHP `GeolocationManager`: it resolves a default provider, can
//! fall back through an ordered list when a provider fails, and caches results
//! per provider/IP.

use std::sync::Arc;

use crate::cache::CacheStore;
use crate::details::GeolocationDetails;
use crate::provider::{GeolocationProvider, ProviderError};

/// A geolocation service holding an ordered list of providers.
pub struct Geolocation {
    providers: Vec<Box<dyn GeolocationProvider>>,
    cache: Option<Arc<dyn CacheStore>>,
    cache_ttl: u64,
    cache_prefix: String,
    /// Number of fallback providers to try after the primary one.
    max_attempts: usize,
}

impl Geolocation {
    /// Create a service with a primary provider.
    pub fn new(primary: impl GeolocationProvider + 'static) -> Self {
        Self {
            providers: vec![Box::new(primary)],
            cache: None,
            cache_ttl: 86_400,
            cache_prefix: "geolocation".to_string(),
            max_attempts: 2,
        }
    }

    /// Append a fallback provider.
    pub fn with_fallback(mut self, provider: impl GeolocationProvider + 'static) -> Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// Enable caching with the given store and TTL (seconds).
    pub fn with_cache(mut self, cache: Arc<dyn CacheStore>, ttl_seconds: u64) -> Self {
        self.cache = Some(cache);
        self.cache_ttl = ttl_seconds;
        self
    }

    /// Set the cache key prefix.
    pub fn with_cache_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.cache_prefix = prefix.into();
        self
    }

    /// Limit how many fallback providers are attempted after the primary.
    pub fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Names of the configured providers, in order.
    pub fn provider_names(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.name()).collect()
    }

    /// Look up an IP, trying providers in order and caching successes.
    pub async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
        let limit = (self.max_attempts + 1).min(self.providers.len());
        let mut last_error: Option<ProviderError> = None;

        for provider in self.providers.iter().take(limit) {
            let cache_key = self.cache_key(provider.name(), ip);

            if let Some(cache) = &self.cache
                && let Some(cached) = cache.get(&cache_key).await
                && let Ok(details) = serde_json::from_str::<GeolocationDetails>(&cached)
            {
                return Ok(details);
            }

            match provider.lookup(ip).await {
                Ok(details) => {
                    if let (Some(cache), Ok(encoded)) =
                        (&self.cache, serde_json::to_string(&details))
                    {
                        cache.set(&cache_key, &encoded, self.cache_ttl).await;
                    }
                    return Ok(details);
                }
                Err(error) => {
                    tracing::warn!(
                        provider = provider.name(),
                        ip = %ip,
                        error = %error,
                        "geolocation provider failed"
                    );
                    last_error = Some(error);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| ProviderError::NoData("all providers failed".into())))
    }

    /// Forget the cached result for one IP across all providers.
    pub async fn forget(&self, ip: &str) {
        if let Some(cache) = &self.cache {
            for provider in &self.providers {
                cache.remove(&self.cache_key(provider.name(), ip)).await;
            }
        }
    }

    fn cache_key(&self, provider: &str, ip: &str) -> String {
        let hash = md5::compute(ip);
        format!("{}:{}:{:x}", self.cache_prefix, provider, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::MemoryCache;
    use crate::provider::ProviderError;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fake {
        name: &'static str,
        country: &'static str,
        fail: bool,
        calls: Arc<AtomicUsize>,
    }

    impl Fake {
        fn ok(name: &'static str, country: &'static str, calls: Arc<AtomicUsize>) -> Self {
            Self {
                name,
                country,
                fail: false,
                calls,
            }
        }

        fn failing(name: &'static str, calls: Arc<AtomicUsize>) -> Self {
            Self {
                name,
                country: "",
                fail: true,
                calls,
            }
        }
    }

    #[async_trait]
    impl GeolocationProvider for Fake {
        async fn lookup(&self, ip: &str) -> Result<GeolocationDetails, ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err(ProviderError::NoData(self.name.into()));
            }
            let mut details = GeolocationDetails::new(ip);
            details.country_code = Some(self.country.into());
            Ok(details)
        }

        fn name(&self) -> &str {
            self.name
        }
    }

    #[tokio::test]
    async fn falls_back_when_primary_fails() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Geolocation::new(Fake::failing("broken", calls.clone()))
            .with_fallback(Fake::ok("working", "FR", calls.clone()));

        let details = service.lookup("8.8.8.8").await.unwrap();
        assert_eq!(details.country_code.as_deref(), Some("FR"));
    }

    #[tokio::test]
    async fn caches_successful_lookups() {
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = Arc::new(MemoryCache::new());
        let service = Geolocation::new(Fake::ok("fake", "US", calls.clone())).with_cache(cache, 60);

        service.lookup("8.8.8.8").await.unwrap();
        service.lookup("8.8.8.8").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn forget_clears_cache() {
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = Arc::new(MemoryCache::new());
        let service = Geolocation::new(Fake::ok("fake", "US", calls.clone())).with_cache(cache, 60);

        service.lookup("8.8.8.8").await.unwrap();
        service.forget("8.8.8.8").await;
        service.lookup("8.8.8.8").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn reports_last_error() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Geolocation::new(Fake::failing("a", calls.clone()))
            .with_fallback(Fake::failing("b", calls.clone()));
        assert!(service.lookup("8.8.8.8").await.is_err());
    }

    #[test]
    fn exposes_provider_names() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Geolocation::new(Fake::ok("a", "US", calls.clone()))
            .with_fallback(Fake::ok("b", "FR", calls));
        assert_eq!(service.provider_names(), vec!["a", "b"]);
    }
}
