//! Login attempt model — represents a single authentication attempt.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Risk level for a login attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskLevel::Low => write!(f, "low"),
            RiskLevel::Medium => write!(f, "medium"),
            RiskLevel::High => write!(f, "high"),
        }
    }
}

impl RiskLevel {
    /// Returns the numeric threshold for this level.
    pub fn threshold(&self) -> u32 {
        match self {
            RiskLevel::Low => 0,
            RiskLevel::Medium => 40,
            RiskLevel::High => 70,
        }
    }
}

impl Default for RiskLevel {
    fn default() -> Self {
        RiskLevel::Low
    }
}

/// A single login attempt (successful or failed), with its risk assessment.
///
/// This is the Rust equivalent of the PHP `LoginAttempt` model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginAttempt {
    /// Polymorphic authenticatable type (e.g. "App\Models\User").
    pub authenticatable_type: Option<String>,
    /// Polymorphic authenticatable ID.
    pub authenticatable_id: Option<String>,
    /// Authentication guard name (e.g. "web", "api").
    pub guard: Option<String>,
    /// Whether the login was successful.
    pub successful: bool,
    /// Whether the login was blocked.
    pub blocked: bool,
    /// SHA-256 hash of the attempted identifier (email, username, etc.).
    pub identifier_hash: Option<String>,
    /// Stored IP address (may be anonymized per policy).
    pub ip: Option<String>,
    /// SHA-256 hash of the exact IP for history matching.
    pub ip_hash: Option<String>,
    /// ISO country code.
    pub country_code: Option<String>,
    /// Continent code.
    pub continent_code: Option<String>,
    /// City name.
    pub city: Option<String>,
    /// Region / state name.
    pub region: Option<String>,
    /// Latitude coordinate.
    pub latitude: Option<f64>,
    /// Longitude coordinate.
    pub longitude: Option<f64>,
    /// Device fingerprint (SHA-256 hash).
    pub device_fingerprint: Option<String>,
    /// User agent string.
    pub user_agent: Option<String>,
    /// Risk score (0-100).
    pub risk_score: Option<u32>,
    /// Risk level.
    pub risk_level: Option<RiskLevel>,
    /// Human-readable reasons from flagged checks.
    pub reasons: Option<Vec<Reason>>,
    /// Custom properties (application-defined JSON).
    pub properties: Option<serde_json::Value>,
    /// Creation timestamp.
    pub created_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Update timestamp.
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// A human-readable reason from a flagged check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    /// The check class name that flagged this.
    pub check: String,
    /// Points added by this check.
    pub score: u32,
    /// Human-readable reason message.
    pub reason: String,
}

impl LoginAttempt {
    /// Create a new empty `LoginAttempt`.
    pub fn new() -> Self {
        Self {
            authenticatable_type: None,
            authenticatable_id: None,
            guard: None,
            successful: false,
            blocked: false,
            identifier_hash: None,
            ip: None,
            ip_hash: None,
            country_code: None,
            continent_code: None,
            city: None,
            region: None,
            latitude: None,
            longitude: None,
            device_fingerprint: None,
            user_agent: None,
            risk_score: None,
            risk_level: None,
            reasons: None,
            properties: None,
            created_at: Some(chrono::Utc::now()),
            updated_at: Some(chrono::Utc::now()),
        }
    }

    /// Returns `true` if the attempt is suspicious (medium or high risk).
    pub fn is_suspicious(&self) -> bool {
        matches!(
            self.risk_level,
            Some(RiskLevel::Medium) | Some(RiskLevel::High)
        )
    }

    /// Returns `true` if the attempt is high risk.
    pub fn is_high_risk(&self) -> bool {
        self.risk_level == Some(RiskLevel::High)
    }

    /// Returns `true` if the attempt was successful.
    pub fn is_successful(&self) -> bool {
        self.successful
    }

    /// Returns `true` if the attempt was blocked.
    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    /// Returns the human-readable reason messages.
    pub fn reason_messages(&self) -> Vec<String> {
        self.reasons
            .as_ref()
            .map(|r| r.iter().map(|r| r.reason.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns the exact IP for the current attempt (raw in-memory value
    /// when present, otherwise the stored possibly-masked IP).
    pub fn ip_address(&self) -> Option<&str> {
        self.ip.as_deref()
    }
}

impl Default for LoginAttempt {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_suspicious_medium() {
        let attempt = LoginAttempt {
            risk_level: Some(RiskLevel::Medium),
            ..Default::default()
        };
        assert!(attempt.is_suspicious());
    }

    #[test]
    fn is_suspicious_high() {
        let attempt = LoginAttempt {
            risk_level: Some(RiskLevel::High),
            ..Default::default()
        };
        assert!(attempt.is_suspicious());
    }

    #[test]
    fn is_not_suspicious_low() {
        let attempt = LoginAttempt {
            risk_level: Some(RiskLevel::Low),
            ..Default::default()
        };
        assert!(!attempt.is_suspicious());
    }

    #[test]
    fn reason_messages_works() {
        let attempt = LoginAttempt {
            reasons: Some(vec![
                Reason {
                    check: "NewDeviceCheck".into(),
                    score: 25,
                    reason: "Login from a new device".into(),
                },
                Reason {
                    check: "NewCountryCheck".into(),
                    score: 30,
                    reason: "Login from a new country (DE)".into(),
                },
            ]),
            ..Default::default()
        };
        let messages = attempt.reason_messages();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0], "Login from a new device");
        assert_eq!(messages[1], "Login from a new country (DE)");
    }
}
