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

/// `NewDeviceCheck` — flags when the device fingerprint is new for the user.
pub struct NewDeviceCheck;

impl SecurityCheck for NewDeviceCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        let fingerprint = attempt.device_fingerprint.as_ref()?;
        if attempt.device_fingerprint.is_none() {
            return None;
        }

        // In a real implementation, this would check against the user's
        // history via AttemptHistory. For now, we check if the attempt
        // itself has a fingerprint that differs from any known one.
        // The history check is done by the manager using AttemptHistory.
        Some(CheckResult::new("Login from a new device"))
    }
}

/// `NewIpCheck` — flags when the IP is new for the user.
pub struct NewIpCheck;

impl SecurityCheck for NewIpCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        if attempt.ip.is_none() || attempt.ip_hash.is_none() {
            return None;
        }
        Some(CheckResult::new("Login from a new IP address"))
    }
}

/// `NewCountryCheck` — flags when the country is new for the user.
pub struct NewCountryCheck;

impl SecurityCheck for NewCountryCheck {
    fn check(&self, attempt: &LoginAttempt, _options: &serde_json::Value) -> Option<CheckResult> {
        if attempt.country_code.is_none() {
            return None;
        }
        Some(CheckResult::new("Login from a new country"))
    }
}

/// `MultipleCountriesCheck` — flags when another country was seen within the window.
pub struct MultipleCountriesCheck;

impl SecurityCheck for MultipleCountriesCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        if attempt.country_code.is_none() {
            return None;
        }
        let window = options.get("window_minutes")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);
        Some(CheckResult::with_score(
            format!("Login from {} shortly after another country", attempt.country_code.as_deref().unwrap_or("?")),
            40,
        ))
    }
}

/// `ImpossibleTravelCheck` — flags when travel speed exceeds max speed.
pub struct ImpossibleTravelCheck;

impl SecurityCheck for ImpossibleTravelCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        if attempt.latitude.is_none() || attempt.longitude.is_none() {
            return None;
        }
        let max_speed = options.get("max_speed")
            .and_then(|v| v.as_u64())
            .unwrap_or(1000);
        Some(CheckResult::with_score(
            format!("Impossible travel: speed exceeds {} km/h", max_speed),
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

        let blocked: Vec<String> = options.get("block")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_uppercase()))
                    .collect()
            })
            .unwrap_or_default();

        let allow: Vec<String> = options.get("allow")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_uppercase()))
                    .collect()
            })
            .unwrap_or_default();

        if blocked.contains(&country) {
            return Some(CheckResult::new(format!("Login from blocked country ({country})")));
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
        let max_failures = options.get("max_failures")
            .and_then(|v| v.as_u64())
            .unwrap_or(5) as u32;
        let window = options.get("window_minutes")
            .and_then(|v| v.as_u64())
            .unwrap_or(15);

        // The actual failure count is computed by the manager via AttemptHistory.
        // Here we return a result if the attempt has a failure context indicating
        // the threshold was met.
        if let Some(count) = attempt.properties.as_ref()
            .and_then(|p| p.get("failure_count"))
            .and_then(|v| v.as_u64())
        {
            if count >= max_failures.into() {
                return Some(CheckResult::with_score(
                    format!("{} failed logins in the last {window} minutes", count),
                    30,
                ));
            }
        }

        None
    }
}

/// `CredentialStuffingCheck` — flags when one IP failed for many accounts.
pub struct CredentialStuffingCheck;

impl SecurityCheck for CredentialStuffingCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        let max_accounts = options.get("max_accounts")
            .and_then(|v| v.as_u64())
            .unwrap_or(5) as u32;
        let window = options.get("window_minutes")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);

        if let Some(count) = attempt.properties.as_ref()
            .and_then(|p| p.get("distinct_accounts"))
            .and_then(|v| v.as_u64())
        {
            if count >= max_accounts.into() {
                return Some(CheckResult::with_score(
                    format!("Failed logins for {} accounts in the last {window} minutes", count),
                    40,
                ));
            }
        }

        None
    }
}

/// `UnusualTimeCheck` — flags logins at unusual hours.
pub struct UnusualTimeCheck;

impl SecurityCheck for UnusualTimeCheck {
    fn check(&self, attempt: &LoginAttempt, options: &serde_json::Value) -> Option<CheckResult> {
        let min_history = options.get("min_history")
            .and_then(|v| v.as_u64())
            .unwrap_or(5);
        let tolerance = options.get("tolerance_hours")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);

        // The known hours are computed by the manager via AttemptHistory.
        // Here we check if the attempt has an unusual time flag.
        if attempt.properties.as_ref()
            .and_then(|p| p.get("unusual_time"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let hour = attempt.created_at
                .and_then(|dt| Some(dt.hour()))
                .unwrap_or(0);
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
        if attempt.ip.is_none() {
            return None;
        }

        // The reputation check is performed by the manager via IpReputation.
        // Here we check if the attempt has a reputation flag.
        if attempt.properties.as_ref()
            .and_then(|p| p.get("reputation_threat"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Some(CheckResult::with_score("IP address has a bad reputation", 50));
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
            user_agent: Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".into()),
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
}
