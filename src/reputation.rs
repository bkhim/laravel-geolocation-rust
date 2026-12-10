//! IP reputation — trait and implementations for threat detection.

use std::collections::HashSet;
use tracing::{debug, warn};

/// Result of an IP reputation check.
#[derive(Debug, Clone)]
pub struct IpReputationResult {
    /// Whether the IP is a Tor exit node.
    pub is_tor: bool,
    /// Abuse confidence score (0-100).
    pub abuse_score: u32,
}

impl IpReputationResult {
    pub fn new(is_tor: bool, abuse_score: u32) -> Self {
        Self {
            is_tor,
            abuse_score,
        }
    }

    /// Returns `true` if the IP is considered a threat.
    pub fn is_threat(&self) -> bool {
        self.is_tor || self.abuse_score >= 50
    }
}

/// Trait for IP reputation checking.
pub trait IpReputation: Send + Sync {
    /// Check if an IP is a threat.
    fn is_threat(&self, ip: &str) -> bool;

    /// Get detailed reputation information.
    fn details(&self, ip: &str) -> Option<IpReputationResult>;
}

/// `NullReputation` — no reputation data, always returns false.
pub struct NullReputation;

impl NullReputation {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NullReputation {
    fn default() -> Self {
        Self::new()
    }
}

impl IpReputation for NullReputation {
    fn is_threat(&self, _ip: &str) -> bool {
        false
    }

    fn details(&self, _ip: &str) -> Option<IpReputationResult> {
        None
    }
}

/// `TorReputation` — checks IPs against the Tor bulk exit list.
pub struct TorReputation {
    exit_nodes: std::sync::RwLock<HashSet<String>>,
    list_url: String,
}

impl TorReputation {
    pub fn new(list_url: impl Into<String>) -> Self {
        Self {
            exit_nodes: std::sync::RwLock::new(HashSet::new()),
            list_url: list_url.into(),
        }
    }

    pub fn default_url() -> Self {
        Self::new("https://check.torproject.org/torbulkexitlist")
    }

    /// Load exit nodes from the Tor bulk exit list.
    pub async fn load_exit_nodes(&self) -> Result<(), reqwest::Error> {
        let client = reqwest::Client::new();
        let text = client.get(&self.list_url).send().await?.text().await?;

        let nodes: HashSet<String> = text
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();

        *self.exit_nodes.write().unwrap() = nodes;
        debug!(
            "Loaded {} Tor exit nodes from {}",
            self.exit_nodes.read().unwrap().len(),
            self.list_url
        );
        Ok(())
    }

    /// Check if an IP is in the loaded exit nodes.
    pub fn is_exit_node(&self, ip: &str) -> bool {
        self.exit_nodes.read().unwrap().contains(ip)
    }
}

impl Default for TorReputation {
    fn default() -> Self {
        Self::default_url()
    }
}

impl IpReputation for TorReputation {
    fn is_threat(&self, ip: &str) -> bool {
        self.is_exit_node(ip)
    }

    fn details(&self, ip: &str) -> Option<IpReputationResult> {
        if self.is_exit_node(ip) {
            Some(IpReputationResult::new(true, 100))
        } else {
            None
        }
    }
}

/// `AbuseIpdbReputation` — uses AbuseIPDB through a threat intelligence service.
#[allow(dead_code)] // Fields are retained for a future async implementation.
pub struct AbuseIpdbReputation {
    api_key: String,
    min_confidence: u32,
    client: reqwest::Client,
}

impl AbuseIpdbReputation {
    pub fn new(api_key: impl Into<String>, min_confidence: u32) -> Self {
        Self {
            api_key: api_key.into(),
            min_confidence,
            client: reqwest::Client::new(),
        }
    }
}

impl IpReputation for AbuseIpdbReputation {
    fn is_threat(&self, ip: &str) -> bool {
        match self.details(ip) {
            Some(rep) => rep.is_threat(),
            None => false,
        }
    }

    fn details(&self, _ip: &str) -> Option<IpReputationResult> {
        // This would make an HTTP request to AbuseIPDB in a real implementation.
        // For now, return None (no data) since we can't make sync HTTP requests.
        warn!("AbuseIpdbReputation details() called - async HTTP not supported in sync context");
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_reputation_never_threat() {
        let rep = NullReputation;
        assert!(!rep.is_threat("8.8.8.8"));
        assert!(rep.details("8.8.8.8").is_none());
    }

    #[test]
    fn ip_reputation_is_threat() {
        let rep = IpReputationResult::new(true, 0);
        assert!(rep.is_threat());

        let rep = IpReputationResult::new(false, 90);
        assert!(rep.is_threat());

        let rep = IpReputationResult::new(false, 30);
        assert!(!rep.is_threat());
    }

    #[test]
    fn tor_reputation_default() {
        let rep = TorReputation::default();
        assert!(!rep.is_threat("8.8.8.8"));
        assert!(rep.details("8.8.8.8").is_none());
    }
}
