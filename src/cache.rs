//! Cache store abstraction for geolocation results.

use async_trait::async_trait;
use dashmap::DashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Trait for caching geolocation lookup results.
///
/// Implement this trait to use a different cache backend (Redis, Memcached, etc.).
#[async_trait]
pub trait CacheStore: Send + Sync {
    /// Get a cached value by key.
    async fn get(&self, key: &str) -> Option<String>;
    /// Set a cached value by key with a TTL in seconds.
    async fn set(&self, key: &str, value: &str, ttl_seconds: u64);
    /// Remove a cached value by key.
    async fn remove(&self, key: &str);
    /// Clear all cached values.
    async fn clear(&self);
}

/// In-memory cache store using `DashMap` for concurrent access.
///
/// Each cache entry has an associated expiry time. Expired entries are
/// treated as missing on `get` and lazily removed.
pub struct MemoryCache {
    entries: DashMap<String, CacheEntry>,
}

/// A cached entry with its expiry time.
struct CacheEntry {
    value: String,
    expires_at: SystemTime,
}

impl MemoryCache {
    /// Create a new empty `MemoryCache`.
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    fn now() -> SystemTime {
        SystemTime::now()
    }
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CacheStore for MemoryCache {
    async fn get(&self, key: &str) -> Option<String> {
        let entry = self.entries.get(key)?;
        if entry.expires_at < Self::now() {
            // Expired — remove lazily
            self.entries.remove(key);
            return None;
        }
        Some(entry.value.clone())
    }

    async fn set(&self, key: &str, value: &str, ttl_seconds: u64) {
        let expires_at = Self::now() + Duration::from_secs(ttl_seconds);
        self.entries.insert(
            key.to_string(),
            CacheEntry {
                value: value.to_string(),
                expires_at,
            },
        );
    }

    async fn remove(&self, key: &str) {
        self.entries.remove(key);
    }

    async fn clear(&self) {
        self.entries.clear();
    }
}

/// Cache key builder for geolocation lookups.
///
/// Keys follow the format: `{prefix}:{provider}:{md5(ip)}`
pub struct CacheKey {
    prefix: String,
    provider: String,
}

impl CacheKey {
    /// Create a new `CacheKey` with the given prefix and provider.
    pub fn new(prefix: impl Into<String>, provider: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            provider: provider.into(),
        }
    }

    /// Build the cache key for an IP address.
    pub fn for_ip(&self, ip: &str) -> String {
        let hash = md5::compute(ip);
        format!("{}:{}:{:x}", self.prefix, self.provider, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cache_set_get() {
        let cache = MemoryCache::new();
        cache.set("key1", "value1", 3600).await;
        assert_eq!(cache.get("key1").await, Some("value1".to_string()));
    }

    #[tokio::test]
    async fn cache_missing() {
        let cache = MemoryCache::new();
        assert_eq!(cache.get("nonexistent").await, None);
    }

    #[tokio::test]
    async fn cache_remove() {
        let cache = MemoryCache::new();
        cache.set("key1", "value1", 3600).await;
        cache.remove("key1").await;
        assert_eq!(cache.get("key1").await, None);
    }

    #[tokio::test]
    async fn cache_clear() {
        let cache = MemoryCache::new();
        cache.set("key1", "value1", 3600).await;
        cache.set("key2", "value2", 3600).await;
        cache.clear().await;
        assert_eq!(cache.get("key1").await, None);
        assert_eq!(cache.get("key2").await, None);
    }

    #[test]
    fn cache_key_format() {
        let key = CacheKey::new("geolocation", "ipapi");
        let result = key.for_ip("8.8.8.8");
        assert!(result.starts_with("geolocation:ipapi:"));
    }
}
