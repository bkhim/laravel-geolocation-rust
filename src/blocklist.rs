//! IP blocklist — in-memory equivalent of the PHP `IpBlocklist` model.

use std::collections::HashMap;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use chrono::{DateTime, Utc};

/// A blocklist entry with an optional reason and expiry.
#[derive(Debug, Clone)]
pub struct BlocklistEntry {
    pub reason: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl BlocklistEntry {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at
            .map(|expires| expires <= now)
            .unwrap_or(false)
    }
}

/// An in-memory IP blocklist.
#[derive(Default)]
pub struct IpBlocklist {
    entries: RwLock<HashMap<String, BlocklistEntry>>,
}

impl IpBlocklist {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, HashMap<String, BlocklistEntry>> {
        self.entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<String, BlocklistEntry>> {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Block an IP with an optional reason and expiry.
    pub fn add(&self, ip: &str, reason: Option<String>, expires_at: Option<DateTime<Utc>>) {
        self.write()
            .insert(ip.to_string(), BlocklistEntry { reason, expires_at });
    }

    /// Remove an IP from the blocklist.
    pub fn remove(&self, ip: &str) -> bool {
        self.write().remove(ip).is_some()
    }

    /// Whether an IP is currently blocked (expired entries do not block).
    pub fn contains(&self, ip: &str) -> bool {
        let now = Utc::now();
        match self.read().get(ip) {
            Some(entry) => !entry.is_expired(now),
            None => false,
        }
    }

    /// Remove expired entries.
    pub fn prune_expired(&self) -> usize {
        let now = Utc::now();
        let mut entries = self.write();
        let before = entries.len();
        entries.retain(|_, entry| !entry.is_expired(now));
        before - entries.len()
    }

    pub fn len(&self) -> usize {
        self.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    pub fn clear(&self) {
        self.write().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn add_contains_remove() {
        let blocklist = IpBlocklist::new();
        assert!(!blocklist.contains("1.2.3.4"));
        blocklist.add("1.2.3.4", Some("abuse".into()), None);
        assert!(blocklist.contains("1.2.3.4"));
        assert!(blocklist.remove("1.2.3.4"));
        assert!(!blocklist.contains("1.2.3.4"));
    }

    #[test]
    fn expired_entries_stop_blocking() {
        let blocklist = IpBlocklist::new();
        blocklist.add("1.2.3.4", None, Some(Utc::now() - Duration::minutes(1)));
        assert!(!blocklist.contains("1.2.3.4"));
        assert_eq!(blocklist.prune_expired(), 1);
    }

    #[test]
    fn future_entries_still_block() {
        let blocklist = IpBlocklist::new();
        blocklist.add("1.2.3.4", None, Some(Utc::now() + Duration::hours(1)));
        assert!(blocklist.contains("1.2.3.4"));
    }

    #[test]
    fn clear_empties_blocklist() {
        let blocklist = IpBlocklist::new();
        blocklist.add("1.2.3.4", None, None);
        blocklist.clear();
        assert!(blocklist.is_empty());
    }
}
