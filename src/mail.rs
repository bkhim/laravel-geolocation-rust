//! Mail — Rust equivalent of the PHP `SuspiciousLoginMail`.
//!
//! Sending is delegated to a [`Mailer`] implementation so the crate stays
//! transport-agnostic.

use std::sync::{Mutex, PoisonError};

use crate::attempt::LoginAttempt;

/// The mailable sent when a suspicious login is detected.
#[derive(Debug, Clone)]
pub struct SuspiciousLoginMail {
    pub attempt: LoginAttempt,
    pub subject: String,
}

impl SuspiciousLoginMail {
    pub const DEFAULT_SUBJECT: &'static str = "New sign-in to your account";

    pub fn new(attempt: LoginAttempt) -> Self {
        Self {
            attempt,
            subject: Self::DEFAULT_SUBJECT.to_string(),
        }
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }
}

/// Sends mailables.
pub trait Mailer: Send + Sync {
    fn send(&self, mail: &SuspiciousLoginMail);
}

/// Logs mails instead of sending them.
pub struct LogMailer;

impl Mailer for LogMailer {
    fn send(&self, mail: &SuspiciousLoginMail) {
        tracing::info!(
            target: "geolocation::mail",
            subject = %mail.subject,
            user_id = ?mail.attempt.authenticatable_id,
            "suspicious login mail"
        );
    }
}

/// Captures sent mails in memory (useful for tests).
#[derive(Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<SuspiciousLoginMail>>,
}

impl MemoryMailer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent(&self) -> Vec<SuspiciousLoginMail> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Mailer for MemoryMailer {
    fn send(&self, mail: &SuspiciousLoginMail) {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mail.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_mailer_captures_messages() {
        let mailer = MemoryMailer::new();
        let mail = SuspiciousLoginMail::new(LoginAttempt::new());
        mailer.send(&mail);
        assert_eq!(mailer.sent().len(), 1);
        assert_eq!(mailer.sent()[0].subject, "New sign-in to your account");
    }

    #[test]
    fn custom_subject() {
        let mail = SuspiciousLoginMail::new(LoginAttempt::new()).with_subject("Custom");
        assert_eq!(mail.subject, "Custom");
    }
}
