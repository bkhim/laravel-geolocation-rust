//! Security checks — trait and implementations for login risk signals.

use crate::attempt::LoginAttempt;
use chrono::Timelike;

/// Immutable result returned by a [`SecurityCheck`].
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Human-readable reason message.
    pub reason: String,
    /// Optional score override (defaults to the check's configured weight).
    pub score_override: Option<u32>,
    /// Additional context data.
    pub context: serde_json::Value,
}

impl CheckResult {
    /// Create a new `CheckResult`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            score_override: None,
            context: serde_json::Value::Null,
        }
    }

    /// Create a new `CheckResult` with a score override.
    pub fn with_score(reason: impl Into<String>, score: u32) -> Self {
        Self {
            reason: reason.into(),
            score_override: Some(score),
            context: serde_json::Value::Null,
        }
    }

    /// Add context data.
    pub fn with_context(mut self, context: serde_json::Value) -> Self {
        self.context = context;
        self
    }
}

/// A single suspicious-login signal.
///
/// A check inspects a login attempt and either returns a `CheckResult`
/// (flagging the login) or `None` (nothing suspicious).
pub trait SecurityCheck: Send + Sync {
    /// Check the attempt and return a result if suspicious.
    ///
    /// # Arguments
    /// * `attempt` - The login attempt to check.
    /// * `options` - Per-check options from configuration.
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult>;
}

/// Read a boolean flag the manager stored on the attempt's properties.
///
/// History-based checks are decided by the manager (which has access to
/// [`AttemptHistory`](crate::history::AttemptHistory)) and expose their verdict
/// as a property. Reading a property keeps the checks stateless and testable,
/// and means they never fire when no history is available.
fn property_bool(attempt: &LoginAttempt, key: &str) -> bool {
    attempt
        .properties
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn property_str<'a>(attempt: &'a LoginAttempt, key: &str) -> Option<&'a str> {
    attempt
        .properties
        .as_ref()
        .and_then(|p| p.get(key))
        .and_then(|v| v.as_str())
}

/// `NewDeviceCheck` — flags when the device fingerprint is new for the user.
///
/// The comparison against history is performed by the manager, which sets the
/// `new_device` property.
pub struct NewDeviceCheck;

impl SecurityCheck for NewDeviceCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        attempt.device_fingerprint.as_ref()?;
        if !property_bool(attempt, "new_device") {
            return None;
        }
        Some(CheckResult::new("Login from a new device"))
    }
}

/// `NewIpCheck` — flags when the IP is new for the user.
pub struct NewIpCheck;

impl SecurityCheck for NewIpCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        attempt.ip_hash.as_ref()?;
        if !property_bool(attempt, "new_ip") {
            return None;
        }
        Some(CheckResult::new(format!(
            "Login from a new IP address ({})",
            attempt.ip.as_deref().unwrap_or("?")
        )))
    }
}

/// `NewCountryCheck` — flags when the country is new for the user.
pub struct NewCountryCheck;

impl SecurityCheck for NewCountryCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        let country = attempt.country_code.as_deref()?;
        if !property_bool(attempt, "new_country") {
            return None;
        }
        Some(CheckResult::new(format!(
            "Login from a new country ({country})"
        )))
    }
}

/// `MultipleCountriesCheck` — flags when another country was seen recently.
pub struct MultipleCountriesCheck;

impl SecurityCheck for MultipleCountriesCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        let country = attempt.country_code.as_deref()?;
        if !property_bool(attempt, "multiple_countries") {
            return None;
        }
        let others = property_str(attempt, "recent_countries").unwrap_or("");
        let message = if others.is_empty() {
            format!("Login from {country} shortly after another country")
        } else {
            format!("Login from {country} shortly after {others}")
        };
        Some(CheckResult::with_score(message, 40))
    }
}

/// `ImpossibleTravelCheck` — flags when travel speed exceeds max speed.
pub struct ImpossibleTravelCheck;

impl SecurityCheck for ImpossibleTravelCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        attempt.latitude?;
        attempt.longitude?;
        if !property_bool(attempt, "impossible_travel") {
            return None;
        }
        let distance = property_str(attempt, "travel_distance_km").unwrap_or("?");
        let hours = property_str(attempt, "travel_minutes").unwrap_or("?");
        Some(CheckResult::with_score(
            format!("Impossible travel: {distance} km in {hours} minutes"),
            60,
        ))
    }
}

/// `CountryCheck` — flags blocked countries or countries outside the allow list.
pub struct CountryCheck;

impl SecurityCheck for CountryCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        let country = attempt.country_code.as_deref()?;
        let country = country.to_uppercase();

        let blocked: Vec<String> = options
            .get("block")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_uppercase()))
                    .collect()
            })
            .unwrap_or_default();

        let allow: Vec<String> = options
            .get("allow")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_uppercase()))
                    .collect()
            })
            .unwrap_or_default();

        if blocked.contains(&country) {
            return Some(CheckResult::new(format!(
                "Login from blocked country ({country})"
            )));
        }

        if !allow.is_empty() && !allow.contains(&country) {
            return Some(CheckResult::new(format!(
                "Login from country outside the allow list ({country})"
            )));
        }

        None
    }
}

/// `FailedAttemptsCheck` — flags when there are too many failed attempts.
pub struct FailedAttemptsCheck;

impl SecurityCheck for FailedAttemptsCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        let max_failures = options
            .get("max_failures")
            .and_then(|v| v.as_u64())
            .unwrap_or(5) as u32;
        let window = options
            .get("window_minutes")
            .and_then(|v| v.as_u64())
            .unwrap_or(15);

        // The actual failure count is computed by the manager via AttemptHistory.
        // Here we return a result if the attempt has a failure context indicating
        // the threshold was met.
        if let Some(count) = attempt
            .properties
            .as_ref()
            .and_then(|p| p.get("failure_count"))
            .and_then(|v| v.as_u64())
            && count >= max_failures.into()
        {
            return Some(CheckResult::with_score(
                format!("{} failed logins in the last {window} minutes", count),
                30,
            ));
        }

        None
    }
}

/// `CredentialStuffingCheck` — flags when one IP failed for many accounts.
pub struct CredentialStuffingCheck;

impl SecurityCheck for CredentialStuffingCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        let max_accounts = options
            .get("max_accounts")
            .and_then(|v| v.as_u64())
            .unwrap_or(5) as u32;
        let window = options
            .get("window_minutes")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);

        if let Some(count) = attempt
            .properties
            .as_ref()
            .and_then(|p| p.get("distinct_accounts"))
            .and_then(|v| v.as_u64())
            && count >= max_accounts.into()
        {
            return Some(CheckResult::with_score(
                format!(
                    "Failed logins for {} accounts in the last {window} minutes",
                    count
                ),
                40,
            ));
        }

        None
    }
}

/// `UnusualTimeCheck` — flags logins at unusual hours.
pub struct UnusualTimeCheck;

impl SecurityCheck for UnusualTimeCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        // The manager decides whether the hour is unusual using AttemptHistory
        // and records the verdict as the `unusual_time` property.
        if property_bool(attempt, "unusual_time") {
            let hour = attempt.created_at.map(|dt| dt.hour()).unwrap_or(0);
            return Some(CheckResult::with_score(
                format!("Login at an unusual time ({hour:02}:00)"),
                15,
            ));
        }

        None
    }
}

/// `SuspiciousUserAgentCheck` — flags empty or scripted/headless user agents.
pub struct SuspiciousUserAgentCheck;

const SUSPICIOUS_UA_PATTERN: &str = r"(?i)curl|wget|python-requests|python-urllib|go-http-client|java/|okhttp|libwww-perl|headlesschrome|phantomjs|selenium|puppeteer|playwright|scrapy|httpclient|postmanruntime";

impl SecurityCheck for SuspiciousUserAgentCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        let ua = attempt.user_agent.as_deref().unwrap_or("");

        if ua.trim().is_empty() {
            return Some(CheckResult::new("Login without a user agent"));
        }

        let re = regex::Regex::new(SUSPICIOUS_UA_PATTERN).ok()?;
        if re.is_match(ua) {
            return Some(CheckResult::new("Login from a script or headless browser"));
        }

        None
    }
}

/// `IpReputationCheck` — flags IPs with bad reputation.
pub struct IpReputationCheck;

impl SecurityCheck for IpReputationCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        attempt.ip.as_ref()?;

        // The reputation check is performed by the manager via IpReputation.
        // Here we check if the attempt has a reputation flag.
        if attempt
            .properties
            .as_ref()
            .and_then(|p| p.get("reputation_threat"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Some(CheckResult::with_score(
                "IP address has a bad reputation",
                50,
            ));
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attempt::LoginAttempt;

    #[test]
    fn country_check_blocks() {
        let check = CountryCheck;
        let mut attempt = LoginAttempt::new();
        attempt.country_code = Some("KP".into());

        let options = serde_json::json!({
            "block": ["KP", "IR"]
        });

        let result = check.check(&attempt, &options);
        assert!(result.is_some());
        assert_eq!(result.unwrap().reason, "Login from blocked country (KP)");
    }

    #[test]
    fn country_check_allows() {
        let check = CountryCheck;
        let mut attempt = LoginAttempt::new();
        attempt.country_code = Some("US".into());

        let options = serde_json::json!({
            "allow": ["US", "CA"]
        });

        let result = check.check(&attempt, &options);
        assert!(result.is_none());
    }

    #[test]
    fn country_check_outside_allow() {
        let check = CountryCheck;
        let mut attempt = LoginAttempt::new();
        attempt.country_code = Some("DE".into());

        let options = serde_json::json!({
            "allow": ["US", "CA"]
        });

        let result = check.check(&attempt, &options);
        assert!(result.is_some());
    }

    #[test]
    fn suspicious_user_agent_empty() {
        let check = SuspiciousUserAgentCheck;
        let attempt = LoginAttempt {
            user_agent: Some("".into()),
            ..Default::default()
        };
        let result = check.check(&attempt, &serde_json::Value::Null);
        assert!(result.is_some());
        assert_eq!(result.unwrap().reason, "Login without a user agent");
    }

    #[test]
    fn suspicious_user_agent_curl() {
        let check = SuspiciousUserAgentCheck;
        let attempt = LoginAttempt {
            user_agent: Some("curl/7.88.1".into()),
            ..Default::default()
        };
        let result = check.check(&attempt, &serde_json::Value::Null);
        assert!(result.is_some());
    }

    #[test]
    fn suspicious_user_agent_normal() {
        let check = SuspiciousUserAgentCheck;
        let attempt = LoginAttempt {
            user_agent: Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".into(),
            ),
            ..Default::default()
        };
        let result = check.check(&attempt, &serde_json::Value::Null);
        assert!(result.is_none());
    }

    #[test]
    fn check_result_new() {
        let result = CheckResult::new("Test reason");
        assert_eq!(result.reason, "Test reason");
        assert_eq!(result.score_override, None);

        let result = CheckResult::with_score("Test reason", 50);
        assert_eq!(result.score_override, Some(50));
    }

    #[test]
    fn history_checks_stay_quiet_without_flags() {
        let mut attempt = LoginAttempt::new();
        attempt.device_fingerprint = Some("fp".into());
        attempt.ip = Some("8.8.8.8".into());
        attempt.ip_hash = Some("hash".into());
        attempt.country_code = Some("US".into());
        attempt.latitude = Some(37.0);
        attempt.longitude = Some(-122.0);

        // No manager-computed flags: every history check must stay quiet.
        assert!(
            NewDeviceCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
        assert!(
            NewIpCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
        assert!(
            NewCountryCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
        assert!(
            MultipleCountriesCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
        assert!(
            ImpossibleTravelCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
    }

    #[test]
    fn history_checks_fire_when_flags_set() {
        let mut attempt = LoginAttempt::new();
        attempt.device_fingerprint = Some("fp".into());
        attempt.ip = Some("8.8.8.8".into());
        attempt.ip_hash = Some("hash".into());
        attempt.country_code = Some("US".into());
        attempt.latitude = Some(37.0);
        attempt.longitude = Some(-122.0);
        attempt.properties = Some(serde_json::json!({
            "new_device": true,
            "new_ip": true,
            "new_country": true,
            "multiple_countries": true,
            "recent_countries": "DE",
            "impossible_travel": true,
            "travel_distance_km": "8000",
            "travel_minutes": "60",
        }));

        assert!(
            NewDeviceCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_some()
        );
        assert!(
            NewIpCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_some()
        );
        assert!(
            NewCountryCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_some()
        );
        assert!(
            MultipleCountriesCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_some()
        );
        assert!(
            ImpossibleTravelCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_some()
        );
    }

    #[test]
    fn new_device_requires_fingerprint() {
        let mut attempt = LoginAttempt::new();
        attempt.properties = Some(serde_json::json!({ "new_device": true }));
        assert!(
            NewDeviceCheck
                .check(&attempt, &serde_json::Value::Null)
                .is_none()
        );
    }
}
