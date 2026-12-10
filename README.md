# bkhim-laravel-geolocation

Rust port of [`bkhim/laravel-geolocation`](https://github.com/bkhim/laravel-geolocation) for
[Laravel Rust](https://laravel.com/rust): IP geolocation, suspicious-login detection,
device fingerprints, risk scoring, and Axum middleware.

> **Status: pre-1.0 (0.1.0).** The API is not yet stable. This release focuses on the
> geolocation providers and the login-security pipeline; some PHP features are not ported
> yet. See [Feature status](#feature-status) and [Known limitations](#known-limitations).

## Installation

```toml
[dependencies]
bkhim-laravel-geolocation = "0.1"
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

### Score a login

```rust
use laravel_geolocation::{
    attempt::LoginAttempt, cache::MemoryCache, fingerprint::UserAgentFingerprinter,
    manager::{LoginSecurity, LoginSecurityConfig}, provider::MaxMindProvider,
    reputation::NullReputation,
};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let config = LoginSecurityConfig::default();
let mut manager = LoginSecurity::new(config)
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

The first successful login for a user is recorded but never flagged as a new
device/country. Subsequent logins are compared against history.

## Providers

| Provider | Requires | Notes |
|----------|----------|-------|
| `MaxMindProvider` | local `.mmdb` file | No network; recommended default |
| `IpInfo` | access token (optional) | City-level data with a token |
| `IpApi` | none | Free tier, heavily rate-limited |
| `NullProvider` | none | Returns only the IP |

```rust
use laravel_geolocation::{GeolocationProvider, IpApi, IpInfo, MaxMindProvider, NullProvider};
```

## Feature status

| Area | Status |
|------|--------|
| Geolocation providers (`IpApi`, `IpInfo`, `MaxMind`, `Null`) | Done |
| Login risk scoring, presets, actions | Done |
| Device fingerprinters (`UserAgent`, `Cookie`) | Done |
| Attempt history (`AttemptHistory`, `MemoryHistory`) | Done (in-memory) |
| Axum middleware (`GeoAllow`, `GeoDeny`, `GeoRateLimit`, `GeoSecurity`) | Done |
| IP reputation (`Null`, `Tor`) | Done |
| `AbuseIpdbReputation` | Stub (sync trait; async lookup pending) |
| Email notification (`NotifyUserAction`) | Log-only stub |
| Persistence (DB models, migrations) | Not ported |
| Events, listeners, console commands, addons | Not ported |
| Cloudflare, IpStack, IpGeolocation, Ip2Location providers | Not ported |

## Known limitations

- History defaults to the in-process `MemoryHistory` and does not survive a
  restart. Implement `AttemptHistory` on top of your database for production.
- History-based checks read flags that the manager computes. If an attempt has
  no identity (`authenticatable_id`, `identifier_hash`, or `guard`) all such
  attempts share the `anonymous` key.
- `NotifyUserAction` only logs; wire it to your mailer yourself.
- `AbuseIpdbReputation` cannot perform HTTP from the synchronous `IpReputation`
  trait and currently always returns `None`.

## License

MIT. See [LICENSE](LICENSE).
