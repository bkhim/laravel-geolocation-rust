//! Laravel Geolocation for Laravel Rust.
//!
//! Port of `bkhim/laravel-geolocation` (PHP Composer package) to Rust.
//! Provides IP geolocation, suspicious-login detection, device fingerprints,
//! risk scoring, and Axum middleware for Laravel Rust applications.

pub mod action;
pub mod anomaly;
pub mod anonymize;
pub mod attempt;
pub mod audit;
pub mod blocklist;
pub mod cache;
pub mod check;
pub mod consent;
pub mod details;
pub mod events;
pub mod fingerprint;
pub mod geolocation;
pub mod history;
pub mod mail;
pub mod manager;
pub mod middleware;
pub mod preset;
pub mod provider;
pub mod providers;
pub mod reputation;
pub mod threat_intel;
pub mod timezone;

pub use action::{LogAction, NotifyUserAction, SecurityAction};
pub use anomaly::{AnomalyConfig, AnomalyDetector, AnomalyReport};
pub use anonymize::{AnonymizationConfig, AnonymizationScope, IpAnonymizer};
pub use attempt::LoginAttempt;
pub use audit::{AuditEntry, AuditLogger, MemoryAuditLogger, TracingAuditLogger};
pub use blocklist::{BlocklistEntry, IpBlocklist};
pub use cache::CacheStore;
pub use check::{CheckResult, SecurityCheck};
pub use consent::{ConsentConfig, ConsentManager, ConsentRegion};
pub use details::GeolocationDetails;
pub use events::{Event, EventDispatcher, MemoryDispatcher};
pub use fingerprint::{CookieFingerprinter, DeviceFingerprinter, UserAgentFingerprinter};
pub use geolocation::Geolocation;
pub use history::{AttemptHistory, HistoryEntry, MemoryHistory};
pub use mail::{LogMailer, Mailer, MemoryMailer, SuspiciousLoginMail};
pub use manager::LoginSecurity;
pub use middleware::{GeoAllow, GeoDeny, GeoRateLimit, GeoSecurity};
pub use preset::{DefaultPreset, MonitorOnlyPreset, NonePreset, SecurityPreset};
pub use provider::{GeolocationProvider, IpApi, IpInfo, MaxMindProvider, NullProvider};
pub use providers::{Cloudflare, Ip2LocationIo, IpGeolocation, IpStack};
pub use reputation::{IpReputation, IpReputationManager, NullReputation, TorReputation};
pub use threat_intel::{ThreatIntelligenceConfig, ThreatIntelligenceService};
