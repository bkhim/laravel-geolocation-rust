//! Axum middleware for geo-blocking, rate limiting, and security.
//!
//! These middleware functions are used with Axum's `from_fn` and
//! `from_fn_with_state` constructors.

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use std::collections::HashSet;
use std::sync::Arc;
use tracing::warn;

use crate::cache::CacheStore;
use crate::provider::GeolocationProvider;
use crate::reputation::IpReputation;

/// Extractor for the client IP address.
pub struct ClientIp(pub Option<String>);

/// Middleware to allow only specific countries/continents.
///
/// Usage:
/// ```rust
/// use axum::middleware::from_fn_with_state;
/// use laravel_geolocation::middleware::GeoAllow;
///
/// let allow = GeoAllow::new(&["US", "CA"]);
/// // app.layer(from_fn_with_state(state, allow));
/// ```
pub struct GeoAllow {
    allowed: HashSet<String>,
}

impl GeoAllow {
    pub fn new(locations: &[&str]) -> Self {
        let allowed = locations.iter().map(|s| s.to_uppercase()).collect();
        Self { allowed }
    }

    /// Build the middleware state, wiring in a provider for country lookup.
    pub fn into_state(
        self,
        provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
    ) -> GeoAllowState {
        GeoAllowState {
            allowed: self.allowed,
            provider,
        }
    }

    pub async fn middleware(
        State(state): State<Arc<GeoAllowState>>,
        req: Request,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let ip = extract_ip(&req);
        let country = state.lookup_country(ip.as_deref()).await;

        if let Some(cc) = &country
            && (state.allowed.contains(cc) || state.allowed.contains(&continent_code(cc)))
        {
            return Ok(next.run(req).await);
        }

        warn!(ip = %ip.unwrap_or_default(), "GeoAllow: access denied");
        Err(StatusCode::FORBIDDEN)
    }
}

/// State for GeoAllow middleware.
pub struct GeoAllowState {
    pub allowed: HashSet<String>,
    pub provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
}

impl GeoAllowState {
    pub async fn lookup_country(&self, ip: Option<&str>) -> Option<String> {
        let ip = ip?;
        let provider = self.provider.as_ref()?;
        provider.lookup(ip).await.ok().and_then(|d| d.country_code)
    }
}

/// Middleware to deny specific countries/continents.
pub struct GeoDeny {
    denied: HashSet<String>,
}

impl GeoDeny {
    pub fn new(locations: &[&str]) -> Self {
        let denied = locations.iter().map(|s| s.to_uppercase()).collect();
        Self { denied }
    }

    /// Build the middleware state, wiring in a provider for country lookup.
    pub fn into_state(
        self,
        provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
    ) -> GeoDenyState {
        GeoDenyState {
            denied: self.denied,
            provider,
        }
    }

    pub async fn middleware(
        State(state): State<Arc<GeoDenyState>>,
        req: Request,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let ip = extract_ip(&req);
        let country = state.lookup_country(ip.as_deref()).await;

        if let Some(cc) = &country
            && (state.denied.contains(cc) || state.denied.contains(&continent_code(cc)))
        {
            warn!(ip = %ip.unwrap_or_default(), "GeoDeny: access denied");
            return Err(StatusCode::FORBIDDEN);
        }

        Ok(next.run(req).await)
    }
}

/// State for GeoDeny middleware.
pub struct GeoDenyState {
    pub denied: HashSet<String>,
    pub provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
}

impl GeoDenyState {
    pub async fn lookup_country(&self, ip: Option<&str>) -> Option<String> {
        let ip = ip?;
        let provider = self.provider.as_ref()?;
        provider.lookup(ip).await.ok().and_then(|d| d.country_code)
    }
}

/// Middleware for per-country rate limiting.
pub struct GeoRateLimit {
    max_attempts: u32,
    decay_minutes: u64,
}

impl GeoRateLimit {
    pub fn new(max_attempts: u32, decay_minutes: u64) -> Self {
        Self {
            max_attempts,
            decay_minutes,
        }
    }

    /// Build the middleware state, wiring in a cache and optional provider.
    pub fn into_state(
        self,
        cache: Arc<dyn CacheStore + Send + Sync>,
        provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
    ) -> GeoRateLimitState {
        GeoRateLimitState {
            max_attempts: self.max_attempts,
            decay_minutes: self.decay_minutes,
            cache,
            provider,
        }
    }

    pub async fn middleware(
        State(state): State<Arc<GeoRateLimitState>>,
        req: Request,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let ip = extract_ip(&req);
        let country = state.lookup_country(ip.as_deref()).await;
        let key = format!("ratelimit:{}", country.unwrap_or_else(|| "*".into()));

        let current = state.cache.get(&key).await.unwrap_or_default();
        let count: u32 = current.parse().unwrap_or(0);

        if count >= state.max_attempts {
            warn!(ip = %ip.unwrap_or_default(), "GeoRateLimit: rate limit exceeded");
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }

        state
            .cache
            .set(&key, &(count + 1).to_string(), state.decay_minutes * 60)
            .await;

        Ok(next.run(req).await)
    }
}

/// State for GeoRateLimit middleware.
pub struct GeoRateLimitState {
    pub max_attempts: u32,
    pub decay_minutes: u64,
    pub cache: Arc<dyn CacheStore + Send + Sync>,
    pub provider: Option<Arc<dyn GeolocationProvider + Send + Sync>>,
}

impl GeoRateLimitState {
    pub async fn lookup_country(&self, ip: Option<&str>) -> Option<String> {
        let ip = ip?;
        let provider = self.provider.as_ref()?;
        provider.lookup(ip).await.ok().and_then(|d| d.country_code)
    }
}

/// Middleware for security checks (blocklist + threat intelligence).
pub struct GeoSecurity {
    blocklist: Arc<std::sync::RwLock<HashSet<String>>>,
    reputation: Option<Arc<dyn IpReputation + Send + Sync>>,
    auto_block: bool,
}

impl GeoSecurity {
    pub fn new() -> Self {
        Self {
            blocklist: Arc::new(std::sync::RwLock::new(HashSet::new())),
            reputation: None,
            auto_block: false,
        }
    }
    pub fn with_reputation(mut self, reputation: Arc<dyn IpReputation + Send + Sync>) -> Self {
        self.reputation = Some(reputation);
        self
    }

    pub fn with_auto_block(mut self, auto_block: bool) -> Self {
        self.auto_block = auto_block;
        self
    }

    pub fn block_ip(&self, ip: &str) {
        self.blocklist.write().unwrap().insert(ip.to_string());
    }

    pub fn unblock_ip(&self, ip: &str) {
        self.blocklist.write().unwrap().remove(ip);
    }

    pub fn is_blocked(&self, ip: &str) -> bool {
        self.blocklist.read().unwrap().contains(ip)
    }

    pub async fn middleware(
        State(state): State<Arc<GeoSecurityState>>,
        req: Request,
        next: Next,
    ) -> Result<Response, StatusCode> {
        let ip = extract_ip(&req);

        if let Some(ip) = ip.as_ref() {
            if state.is_blocked(ip) {
                warn!(ip = %ip, "GeoSecurity: blocked IP");
                return Err(StatusCode::FORBIDDEN);
            }

            if let Some(reputation) = &state.reputation
                && reputation.is_threat(ip)
            {
                warn!(ip = %ip, "GeoSecurity: threat detected");
                if state.auto_block {
                    state.blocklist.write().unwrap().insert(ip.to_string());
                }
                return Err(StatusCode::FORBIDDEN);
            }
        }

        Ok(next.run(req).await)
    }
}

impl Default for GeoSecurity {
    fn default() -> Self {
        Self::new()
    }
}

/// State for GeoSecurity middleware.
pub struct GeoSecurityState {
    pub blocklist: Arc<std::sync::RwLock<HashSet<String>>>,
    pub reputation: Option<Arc<dyn IpReputation + Send + Sync>>,
    pub auto_block: bool,
}

impl GeoSecurityState {
    pub fn is_blocked(&self, ip: &str) -> bool {
        self.blocklist.read().unwrap().contains(ip)
    }
}

/// Extract the client IP from a request.
fn extract_ip(req: &Request) -> Option<String> {
    // Check forwarded headers first
    if let Some(forwarded) = req.headers().get("x-forwarded-for")
        && let Ok(val) = forwarded.to_str()
    {
        return Some(val.split(',').next().unwrap_or("").trim().to_string());
    }
    if let Some(real_ip) = req.headers().get("x-real-ip")
        && let Ok(val) = real_ip.to_str()
    {
        return Some(val.to_string());
    }

    None
}

/// Get continent code from country code.
pub fn continent_code(country: &str) -> String {
    match country {
        "US" | "CA" | "MX" => "NA".into(),
        "BR" | "AR" | "CO" | "PE" | "CL" => "SA".into(),
        "GB" | "DE" | "FR" | "IT" | "ES" | "NL" | "BE" => "EU".into(),
        "CN" | "JP" | "KR" | "IN" => "AS".into(),
        "EG" | "ZA" | "NG" | "KE" => "AF".into(),
        "AU" | "NZ" => "OC".into(),
        _ => "".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geo_allow_new() {
        let allow = GeoAllow::new(&["US", "CA"]);
        assert!(allow.allowed.contains("US"));
        assert!(allow.allowed.contains("CA"));
        assert!(!allow.allowed.contains("DE"));
    }

    #[test]
    fn geo_deny_new() {
        let deny = GeoDeny::new(&["CN", "RU"]);
        assert!(deny.denied.contains("CN"));
        assert!(deny.denied.contains("RU"));
        assert!(!deny.denied.contains("US"));
    }

    #[test]
    fn geo_security_block_unblock() {
        let security = GeoSecurity::new();
        assert!(!security.is_blocked("1.2.3.4"));

        security.block_ip("1.2.3.4");
        assert!(security.is_blocked("1.2.3.4"));

        security.unblock_ip("1.2.3.4");
        assert!(!security.is_blocked("1.2.3.4"));
    }

    #[test]
    fn geo_security_with_reputation() {
        let security = GeoSecurity::new()
            .with_reputation(Arc::new(crate::reputation::NullReputation))
            .with_auto_block(true);
        assert!(!security.is_blocked("8.8.8.8"));
    }

    #[test]
    fn continent_code_mapping() {
        assert_eq!(continent_code("US"), "NA");
        assert_eq!(continent_code("DE"), "EU");
        assert_eq!(continent_code("BR"), "SA");
        assert_eq!(continent_code("JP"), "AS");
        assert_eq!(continent_code("EG"), "AF");
        assert_eq!(continent_code("XX"), "");
    }

    #[test]
    fn rate_limit_new() {
        let cache = std::sync::Arc::new(crate::cache::MemoryCache::new());
        let limit = GeoRateLimit::new(100, 1);
        assert_eq!(limit.max_attempts, 100);
        assert_eq!(limit.decay_minutes, 1);
        let _ = cache; // suppress unused warning
    }

    #[test]
    fn extract_ip_from_forwarded() {
        use axum::http::HeaderMap;
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.5")
            .body(axum::body::Body::empty())
            .unwrap();
        let ip = extract_ip(&req);
        assert_eq!(ip, Some("203.0.113.5".to_string()));
    }
}
