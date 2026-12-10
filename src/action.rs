//! Security actions — trait and implementations for responding to suspicious logins.

use crate::attempt::LoginAttempt;
use crate::mail::{Mailer, SuspiciousLoginMail};
use std::sync::Arc;
use tracing::{debug, warn};

/// Something that happens in response to a suspicious login.
///
/// Actions run during the login request. Do slow work (mail, webhooks) on a
/// queue; blocking must happen last.
pub trait SecurityAction: Send + Sync {
    /// Handle the action for a suspicious login attempt.
    fn handle(&self, attempt: &LoginAttempt);
}

/// `NotifyUserAction` — notifies the account owner about a suspicious login.
pub struct NotifyUserAction {
    enabled: bool,
    mailable: Option<String>,
    mailer: Option<Arc<dyn Mailer>>,
}

impl NotifyUserAction {
    pub fn new() -> Self {
        Self {
            enabled: true,
            mailable: None,
            mailer: None,
        }
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_mailable(mut self, mailable: impl Into<String>) -> Self {
        self.mailable = Some(mailable.into());
        self
    }

    /// Deliver notifications through the given mailer.
    pub fn with_mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }
}

impl Default for NotifyUserAction {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityAction for NotifyUserAction {
    fn handle(&self, attempt: &LoginAttempt) {
        if !self.enabled {
            debug!("NotifyUserAction: notifications disabled, skipping");
            return;
        }

        if let Some(mailable) = &self.mailable {
            debug!("NotifyUserAction: using mailable {}", mailable);
        }

        if let Some(mailer) = &self.mailer {
            let mail = SuspiciousLoginMail::new(attempt.clone());
            debug!(
                "NotifyUserAction: dispatching '{}' to user {:?}",
                mail.subject, attempt.authenticatable_id
            );
            mailer.send(&mail);
            return;
        }

        // No mailer configured: keep the legacy debug-only behaviour.
        let email = attempt.authenticatable_id.as_deref().and_then(|id| {
            // In a real implementation, this would look up the user's email
            // from the authenticatable. For now, we use the ID as a placeholder.
            if id.contains('@') {
                Some(id.to_string())
            } else {
                None
            }
        });

        match email {
            Some(email) => {
                debug!(
                    "NotifyUserAction: sending suspicious login email to {}",
                    email
                );
            }
            None => {
                debug!("NotifyUserAction: no email address found, skipping");
            }
        }
    }
}

/// `LogAction` — writes a suspicious login to the audit log.
pub struct LogAction;

impl LogAction {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LogAction {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityAction for LogAction {
    fn handle(&self, attempt: &LoginAttempt) {
        warn!(
            target: "geolocation::audit",
            "Suspicious login: ip={:?} user_id={:?} guard={:?} risk_score={:?} risk_level={:?} reasons={:?}",
            attempt.ip,
            attempt.authenticatable_id,
            attempt.guard,
            attempt.risk_score,
            attempt.risk_level.map(|r| r.to_string()),
            attempt.reason_messages()
        );
    }
}

/// `BlockLoginAction` — blocks the login attempt.
///
/// In a Rust/Axum context, blocking means returning a rejection response
/// rather than logging out (there's no session in the same sense as PHP).
/// This action marks the attempt and signals that the request should be
/// rejected.
pub struct BlockLoginAction {
    error_key: String,
    message: String,
}

impl BlockLoginAction {
    pub fn new() -> Self {
        Self {
            error_key: "email".into(),
            message: "This sign-in was blocked for security reasons.".into(),
        }
    }

    pub fn with_error_key(mut self, key: impl Into<String>) -> Self {
        self.error_key = key.into();
        self
    }

    pub fn with_message(mut self, msg: impl Into<String>) -> Self {
        self.message = msg.into();
        self
    }

    /// Returns the error response that should be sent to the client.
    pub fn error_response(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        let mut inner = serde_json::Map::new();
        inner.insert(
            self.error_key.clone(),
            serde_json::Value::String(self.message.clone()),
        );
        map.insert("error".to_string(), serde_json::Value::Object(inner));
        serde_json::Value::Object(map)
    }
}

impl Default for BlockLoginAction {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityAction for BlockLoginAction {
    fn handle(&self, attempt: &LoginAttempt) {
        warn!(
            target: "geolocation::audit",
            "BlockLoginAction: blocking login ip={:?} user_id={:?} guard={:?}",
            attempt.ip,
            attempt.authenticatable_id,
            attempt.guard
        );
        // In Axum, the middleware/handler would check attempt.blocked and
        // return the error_response(). Here we just mark it (already done
        // by the manager).
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_user_action_disabled() {
        let action = NotifyUserAction::new().with_enabled(false);
        let attempt = LoginAttempt::new();
        // Should not panic
        action.handle(&attempt);
    }

    #[test]
    fn log_action_works() {
        let action = LogAction;
        let attempt = LoginAttempt::new();
        action.handle(&attempt);
    }

    #[test]
    fn block_login_action_error_response() {
        let action = BlockLoginAction::new();
        let response = action.error_response();
        assert!(response.get("error").is_some());
        let error = response.get("error").unwrap();
        assert!(error.get("email").is_some());
    }

    #[test]
    fn block_login_action_custom_config() {
        let action = BlockLoginAction::new()
            .with_error_key("custom_field")
            .with_message("Custom block message");
        let response = action.error_response();
        let error = response.get("error").unwrap();
        assert!(error.get("custom_field").is_some());
        assert_eq!(
            error.get("custom_field").unwrap().as_str(),
            Some("Custom block message")
        );
    }
}
