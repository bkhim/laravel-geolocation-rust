# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-10

Full parity pass over the PHP package's provider, service, addon, and event layers.

### Added

- Providers: `IpStack`, `IpGeolocation`, `Ip2LocationIo`, and `Cloudflare`.
- `Geolocation` service with ordered fallback and per-provider caching.
- `AnomalyDetector` with impossible-travel and too-many-countries detection.
- `IpAnonymizer` (IPv4/IPv6 masking, GDPR country scope, local-IP preservation).
- `ConsentManager` (EU/EEA/GDPR regions and cookie descriptor).
- `AuditLogger` trait with `MemoryAuditLogger` and `TracingAuditLogger`.
- `ThreatIntelligenceService` (async AbuseIPDB with positive/negative caching).
- `IpReputationManager` (cached reputation over a synchronous driver).
- `Event`/`EventDispatcher` and `MemoryDispatcher`.
- `SuspiciousLoginMail`, `Mailer`, `LogMailer`, and `MemoryMailer`; wired into
  `NotifyUserAction`.
- `IpBlocklist` with reasons and expiry.
- Timezone helpers (`offset_hours_for_timezone`, `offset_hours_from_string`).
- Extra `GeolocationDetails` fields: `region_code`, `timezone_offset`, `currency`,
  `currency_symbol`.

### Changed

- `AttemptHistory` gained `recent_entries` (default: empty) for anomaly detection.
- `IpReputation` gained a `name` method (default `"unknown"`).
- `HistoryEntry` gained `city`.

## [0.1.0] - 2026-12-10

First pre-1.0 release of the Rust port.

### Added

- Geolocation providers: `MaxMindProvider` (local MMDB), `IpInfo` (token),
  `IpApi` (free), and `NullProvider`.
- `GeolocationDetails` with a normalised, serde-serialisable field set.
- Login risk scoring with `DefaultPreset`, `MonitorOnlyPreset`, and `NonePreset`.
- Eleven security checks: new device/IP/country, multiple countries,
  impossible travel, country allow/deny, failed attempts, credential stuffing,
  unusual time, suspicious user agent, and IP reputation.
- `AttemptHistory` trait with an in-memory `MemoryHistory` implementation, and
  manager-computed history flags so the "new X" checks no longer fire on every
  login.
- Device fingerprinters: `UserAgentFingerprinter` and `CookieFingerprinter`.
- Axum middleware: `GeoAllow`, `GeoDeny`, `GeoRateLimit`, and `GeoSecurity`.
- IP reputation: `NullReputation` and `TorReputation`.
- Per-check options via `LoginSecurity::with_check_options`.

### Known limitations

- `AbuseIpdbReputation` is a synchronous stub and always returns `None`.
- `NotifyUserAction` logs instead of sending email.
- Persistence, events, listeners, console commands, and addons are not ported.
- Only four of the eight PHP providers are ported.
