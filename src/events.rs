//! Security events — Rust equivalents of the PHP event classes.
//!
//! Laravel dispatches events through its container; in Rust we expose an
//! [`EventDispatcher`] trait so applications can plug in their own bus.

use std::sync::{Mutex, PoisonError};

use crate::attempt::LoginAttempt;
use crate::details::GeolocationDetails;

/// A security event.
#[derive(Debug, Clone)]
pub enum Event {
    /// A login attempt was recorded and scored.
    LoginAttemptRecorded { attempt: LoginAttempt },
    /// A login was deemed suspicious.
    SuspiciousLoginDetected { attempt: LoginAttempt },
    /// A login was blocked by a security action.
    LoginBlocked { attempt: LoginAttempt },
    /// A login location was recorded.
    LoginLocationRecorded {
        attempt: LoginAttempt,
        location: GeolocationDetails,
    },
    /// A login came from a suspicious location.
    SuspiciousLocationDetected {
        attempt: LoginAttempt,
        location: GeolocationDetails,
    },
    /// An IP exceeded the configured risk threshold.
    HighRiskIpDetected { ip: String, score: u32 },
    /// A request was geo-blocked.
    GeoBlockedRequest { ip: String, reason: String },
}

/// Receives security events.
pub trait EventDispatcher: Send + Sync {
    fn dispatch(&self, event: Event);
}

/// Collects dispatched events in memory (useful for tests and demos).
#[derive(Default)]
pub struct MemoryDispatcher {
    events: Mutex<Vec<Event>>,
}

impl MemoryDispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl EventDispatcher for MemoryDispatcher {
    fn dispatch(&self, event: Event) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_events() {
        let dispatcher = MemoryDispatcher::new();
        let attempt = LoginAttempt::new();
        dispatcher.dispatch(Event::LoginAttemptRecorded {
            attempt: attempt.clone(),
        });
        dispatcher.dispatch(Event::LoginBlocked { attempt });

        let events = dispatcher.events();
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], Event::LoginAttemptRecorded { .. }));
        assert!(matches!(events[1], Event::LoginBlocked { .. }));
        dispatcher.clear();
        assert!(dispatcher.events().is_empty());
    }
}
