//! Laravel Geolocation for Laravel Rust.
//!
//! Port of `bkhim/laravel-geolocation` (PHP Composer package) to Rust.
//! Provides IP geolocation, suspicious-login detection, device fingerprints,
//! risk scoring, and Axum middleware for Laravel Rust applications.

pub mod action;
pub mod attempt;
pub mod cache;
pub mod check;
pub mod details;
pub mod fingerprint;
pub mod history;
pub mod manager;
pub mod middleware;
pub mod preset;
pub mod provider;
pub mod reputation;

pub use action::{LogAction, NotifyUserAction, SecurityAction};
pub use attempt::LoginAttempt;
pub use cache::CacheStore;
pub use check::{CheckResult, SecurityCheck};
pub use details::GeolocationDetails;
pub use fingerprint::{CookieFingerprinter, DeviceFingerprinter, UserAgentFingerprinter};
pub use history::{AttemptHistory, HistoryEntry, MemoryHistory};
pub use manager::LoginSecurity;
pub use middleware::{GeoAllow, GeoDeny, GeoRateLimit, GeoSecurity};
pub use preset::{DefaultPreset, MonitorOnlyPreset, NonePreset, SecurityPreset};
pub use provider::{GeolocationProvider, IpApi, IpInfo, MaxMindProvider, NullProvider};
pub use reputation::{IpReputation, NullReputation, TorReputation};
