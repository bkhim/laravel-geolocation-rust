# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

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
