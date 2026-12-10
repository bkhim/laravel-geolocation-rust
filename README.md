# bkhim-laravel-geolocation

Rust port of [`bkhim/laravel-geolocation`](https://github.com/bkhim/laravel-geolocation) for
[Laravel Rust](https://laravel.com/rust): IP geolocation, suspicious-login detection,
device fingerprints, risk scoring, and Axum middleware.

> **Status: pre-1.0 (0.2.0).** The API is not yet stable. This release ports the
> provider, service, addon, and event layers of the PHP package. Framework-bound pieces
> (Eloquent models, Blade views, Artisan commands) are documented in
> [Not ported](#not-ported) rather than shipped half-working.

## Installation

```toml
[dependencies]
bkhim-laravel-geolocation = "0.2"
```

The crate name is `bkhim-laravel-geolocation`; the library name is `laravel_geolocation`,
so imports look like:

```rust
use laravel_geolocation::{GeolocationProvider, IpInfo};
```

## Quick start

### Look up an IP

```rust
use laravel_geolocation::{GeolocationProvider, IpInfo};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let provider = IpInfo::new(Some("your-token".to_string()));
let details = provider.lookup("8.8.8.8").await?;

println!("{:?} {:?} {:?}", details.country_code, details.city, details.isp);
# Ok(())
# }
```

### Fallback + caching

```rust
use std::sync::Arc;
use laravel_geolocation::{Geolocation, IpApi, IpInfo};
use laravel_geolocation::cache::MemoryCache;

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let service = Geolocation::new(IpInfo::new(Some("token".into())))
    .with_fallback(IpApi::new())
    .with_cache(Arc::new(MemoryCache::new()), 86_400);

let details = service.lookup("8.8.8.8").await?;
# Ok(())
# }
```

### Score a login

```rust
use laravel_geolocation::{
    attempt::LoginAttempt, cache::MemoryCache, fingerprint::UserAgentFingerprinter,
    manager::{LoginSecurity, LoginSecurityConfig}, provider::MaxMindProvider,
    reputation::NullReputation,
};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let mut manager = LoginSecurity::new(LoginSecurityConfig::default())
    .with_provider(MaxMindProvider::new("storage/app/geoip/GeoLite2-City.mmdb")?)
    .with_cache(MemoryCache::new())
    .with_fingerprinter(UserAgentFingerprinter)
    .with_reputation(NullReputation);
manager.set_table_ready(true);

let mut attempt = LoginAttempt::new();
attempt.authenticatable_id = Some("user-1".into());
attempt.ip = Some("8.8.8.8".into());
attempt.user_agent = Some("Mozilla/5.0 ...".into());
attempt.successful = true;

if let Some(result) = manager.record_successful_login(&mut attempt).await {
    println!("risk: {:?} ({:?})", result.risk_level, result.risk_score);
}
# Ok(())
# }
```

## Providers

| Provider | Requires | Notes |
|----------|----------|-------|
| `MaxMindProvider` | local `.mmdb` file | No network; recommended default |
| `IpInfo` | access token (optional) | City-level data with a token |
| `IpApi` | none | Free tier, heavily rate-limited |
| `IpStack` | access key | |
| `IpGeolocation` | API key | |
| `Ip2LocationIo` | API key (optional) | Works on the free tier without a key |
| `Cloudflare` | request headers | Reads `CF-*` headers; no network |
| `NullProvider` | none | Returns only the IP |

All providers implement `GeolocationProvider` and normalize into
`GeolocationDetails`.

## Feature status

| Area | Status |
|------|--------|
| Providers (`IpApi`, `IpInfo`, `MaxMind`, `IpStack`, `IpGeolocation`, `Ip2LocationIo`, `Cloudflare`, `Null`) | Ported |
| `Geolocation` service (fallback, per-provider caching, forget) | Ported |
| Login risk scoring, presets, actions | Ported |
| Device fingerprinters (`UserAgent`, `Cookie`) | Ported |
| Attempt history (`AttemptHistory`, `MemoryHistory`) | Ported (in-memory default) |
| Anomaly detection (`AnomalyDetector`) | Ported |
| IP anonymization (`IpAnonymizer`) | Ported |
| GDPR consent (`ConsentManager`) | Ported (pure decisions + cookie descriptor) |
| Audit logging (`AuditLogger`) | Ported (memory + tracing) |
| Threat intelligence (AbuseIPDB) | Ported (async, cached) |
| IP reputation (`Null`, `Tor`, `IpReputationManager`) | Ported |
| Security events (`Event`, `EventDispatcher`) | Ported (memory dispatcher) |
| Suspicious-login mail (`SuspiciousLoginMail`, `Mailer`) | Ported (log + memory mailers) |
| IP blocklist (`IpBlocklist`) | Ported (in-memory) |
| Timezone/currency helpers | Ported |
| Axum middleware (`GeoAllow`, `GeoDeny`, `GeoRateLimit`, `GeoSecurity`) | Ported |

## Not ported

These pieces are tied to Laravel/Eloquent/Blade and are intentionally left out.
Use the traits and in-memory implementations above to plug in your own storage
and transport.

- **Eloquent models and migrations** (`LoginAttempt`, `LoginHistory`, `IpBlocklist`
  tables). Implement `AttemptHistory` over your database for durable history; an
  in-memory default (`MemoryHistory`) is provided.
- **Artisan commands** (`geolocation:audit`, `geolocation:cache`, `geolocation:install`,
  `geolocation:prune`, `geolocation:update-maxmind`). The operations they wrap are
  available as library methods (`Geolocation::forget`, `IpBlocklist::prune_expired`,
  `MemoryHistory::clear`, etc.), so a Rust command can call them.
- **Blade views, mail templates, and widgets.** `SuspiciousLoginMail` is a
  transport-agnostic mailable; render it with your own mailer.
- **Service provider, facades, and Laravel validation rules.**
- **Eloquent model traits** (`HasGeolocation`, `HasGeolocationPreferences`,
  `HasGeolocationSecurity`). These attach behavior to Eloquent models; compose the
  crate's helpers in your own model types instead.
- **Automatic event/listener wiring.** Event types and an `EventDispatcher` trait are
  provided; dispatch them from your handlers.

## Known limitations

- History defaults to the in-process `MemoryHistory` and does not survive a
  restart. Implement `AttemptHistory` on top of your database for production.
- History-based checks read flags that the manager computes. If an attempt has
  no identity (`authenticatable_id`, `identifier_hash`, or `guard`) all such
  attempts share the `anonymous` key.
- `AbuseIpdbReputation` (the synchronous `IpReputation` driver) cannot perform
  HTTP; use `ThreatIntelligenceService` for async AbuseIPDB checks.
- `NotifyUserAction` only sends when a `Mailer` is configured; without one it
  logs and skips.

## License

MIT. See [LICENSE](LICENSE).
