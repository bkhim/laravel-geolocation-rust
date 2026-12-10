//! Audit logging — mirrors the PHP `AuditLogger`.
//!
//! Context IPs are masked (IPv4 last octet, IPv6 last 80 bits) so audit logs
//! never store a full address.

use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Utc};
use serde_json::Value;

/// Receives security audit events.
pub trait AuditLogger: Send + Sync {
    fn log(&self, event: &str, context: Value);
}

/// A recorded audit event.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub event: String,
    pub context: Value,
    pub logged_at: DateTime<Utc>,
}

/// Keeps audit entries in memory (useful for tests and small demos).
#[derive(Default)]
pub struct MemoryAuditLogger {
    entries: Mutex<Vec<AuditEntry>>,
}

impl MemoryAuditLogger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> Vec<AuditEntry> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

impl AuditLogger for MemoryAuditLogger {
    fn log(&self, event: &str, mut context: Value) {
        mask_context(&mut context);
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(AuditEntry {
                event: event.to_string(),
                context,
                logged_at: Utc::now(),
            });
    }
}

/// Emits audit events through `tracing` with the `geolocation::audit` target.
pub struct TracingAuditLogger;

impl AuditLogger for TracingAuditLogger {
    fn log(&self, event: &str, mut context: Value) {
        mask_context(&mut context);
        tracing::info!(target: "geolocation::audit", event = %event, context = %context, "Geolocation Audit");
    }
}

/// Mask any `ip` / `ip_address` string entries in a JSON object.
pub fn mask_context(context: &mut Value) {
    let Some(map) = context.as_object_mut() else {
        return;
    };
    for key in ["ip", "ip_address"] {
        if let Some(Value::String(ip)) = map.get_mut(key) {
            *ip = mask_ip(ip);
        }
    }
}

/// Mask an IP for logs: IPv4 keeps the first three octets, IPv6 keeps the
/// first 48 bits. Invalid input becomes `[invalid-ip]`.
pub fn mask_ip(ip: &str) -> String {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => {
            let masked = u32::from(addr) & 0xffff_ff00;
            Ipv4Addr::from(masked).to_string()
        }
        Ok(IpAddr::V6(addr)) => {
            const KEEP_TOP_48: u128 = 0xffff_ffff_ffff_0000_0000_0000_0000_0000;
            Ipv6Addr::from(u128::from(addr) & KEEP_TOP_48).to_string()
        }
        Err(_) => "[invalid-ip]".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_ipv4_last_octet() {
        assert_eq!(mask_ip("192.168.1.123"), "192.168.1.0");
        assert_eq!(mask_ip("8.8.8.8"), "8.8.8.0");
    }

    #[test]
    fn masks_ipv6_after_48_bits() {
        assert_eq!(mask_ip("2001:4860:4860::8888"), "2001:4860:4860::");
    }

    #[test]
    fn rejects_invalid_ip() {
        assert_eq!(mask_ip("nope"), "[invalid-ip]");
    }

    #[test]
    fn memory_logger_masks_context() {
        let logger = MemoryAuditLogger::new();
        logger.log(
            "suspicious_login",
            json!({ "ip": "8.8.8.8", "ip_address": "2001:4860:4860::1", "user": "42" }),
        );
        let entries = logger.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].context["ip"], "8.8.8.0");
        assert_eq!(entries[0].context["ip_address"], "2001:4860:4860::");
        assert_eq!(entries[0].context["user"], "42");
    }

    #[test]
    fn tracing_logger_does_not_panic() {
        TracingAuditLogger.log("event", json!({ "ip": "8.8.8.8" }));
    }
}
