//! Audit chain signing (Y5): tamper-evident audit trail.
//!
//! The audit log records security-relevant events (rule reloads, ACL
//! denials, config changes). A flat log can be edited. The chain signs
//! each entry with the hash of the previous one — an HMAC-SHA-256 chain
//! where removing or modifying any entry breaks every subsequent
//! verification.
//!
//! `GET /api/v1/audit/verify` walks the chain and reports where (if
//! anywhere) it breaks. Compliance's answer to "has anyone tampered with
//! the audit log?"

use sha2::{Digest, Sha256};

/// One link in the audit chain.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditLink {
    /// Sequence number (monotonic).
    pub seq: u64,
    /// The event's target (the tracing event field).
    pub event: String,
    /// RFC 3339 timestamp.
    pub timestamp: String,
    /// SHA-256 of (previous_hash || seq || event || timestamp).
    pub hash: String,
}

/// The process-local audit chain.
pub struct AuditChain {
    links: Vec<AuditLink>,
    last_hash: String,
    hmac_key: Vec<u8>,
}

impl AuditChain {
    pub fn new(hmac_key: Vec<u8>) -> Self {
        Self {
            links: Vec::new(),
            last_hash: "genesis".to_string(),
            hmac_key,
        }
    }

    /// Append an event to the chain. Returns the new link.
    pub fn append(&mut self, event: &str) -> AuditLink {
        let seq = self.links.len() as u64 + 1;
        let timestamp = chrono::Utc::now().to_rfc3339();
        let hash = self.compute_hash(&self.last_hash, seq, event, &timestamp);
        let link = AuditLink {
            seq,
            event: event.to_string(),
            timestamp,
            hash: hash.clone(),
        };
        self.last_hash = hash;
        self.links.push(link.clone());
        link
    }

    /// Verify the chain from the beginning. Returns Ok(()) or the seq
    /// number where the chain breaks.
    pub fn verify(&self) -> Result<(), u64> {
        let mut prev = "genesis".to_string();
        for link in &self.links {
            let computed = self.compute_hash(&prev, link.seq, &link.event, &link.timestamp);
            if computed != link.hash {
                return Err(link.seq);
            }
            prev = link.hash.clone();
        }
        Ok(())
    }

    fn compute_hash(&self, prev: &str, seq: u64, event: &str, timestamp: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(prev.as_bytes());
        hasher.update(seq.to_be_bytes());
        hasher.update(event.as_bytes());
        hasher.update(timestamp.as_bytes());
        // HMAC with the configured key for an attacker who can recompute
        // SHA-256 but doesn't have the key.
        let digest = hasher.finalize();
        crate::pipeline::rule_dist::hmac_sha256_hex(&self.hmac_key, &digest)
    }

    pub fn links(&self) -> &[AuditLink] {
        &self.links
    }

    /// Test-only: rewrite a recorded event in place, simulating an edit of
    /// the stored audit log (P0-C). The re-write does NOT recompute the
    /// hash — that is exactly what real tampering looks like to `verify`.
    #[cfg(test)]
    pub(crate) fn tamper_for_test(&mut self, seq: u64) {
        if let Some(link) = self.links.iter_mut().find(|l| l.seq == seq) {
            link.event = "TAMPERED".to_string();
        }
    }

    pub fn len(&self) -> usize {
        self.links.len()
    }

    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }
}

static GLOBAL_CHAIN: std::sync::OnceLock<std::sync::Mutex<AuditChain>> = std::sync::OnceLock::new();

/// P0-A: initialize the global audit chain with a deployment-provided key.
/// Called from main() at startup. An empty key falls back to the built-in
/// constant — the chain still works, but does not protect against an
/// attacker who has read the source (documented in SECURITY.md).
pub fn init_global_chain(key: &[u8]) {
    let effective = if key.is_empty() {
        b"zephyrscan-audit-chain-v1".to_vec()
    } else {
        key.to_vec()
    };
    // If the chain already exists, keep it — the hash chain must stay
    // append-only; changing the key mid-process would invalidate every
    // prior entry.
    let _ = GLOBAL_CHAIN.set(std::sync::Mutex::new(AuditChain::new(effective)));
}

/// Access the global audit chain for appending events.
pub fn global_chain() -> &'static std::sync::Mutex<AuditChain> {
    GLOBAL_CHAIN.get_or_init(|| {
        std::sync::Mutex::new(AuditChain::new(b"zephyrscan-audit-chain-v1".to_vec()))
    })
}

/// Append an event to the global audit chain (convenience).
pub fn audit(event: &str) {
    if let Ok(mut chain) = global_chain().lock() {
        chain.append(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_appends_and_verifies() {
        let mut chain = AuditChain::new(b"test-key".to_vec());
        chain.append("rules.reload");
        chain.append("acl.denied");
        chain.append("config.applied");
        assert_eq!(chain.len(), 3);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn tampered_chain_fails_verification() {
        let mut chain = AuditChain::new(b"test-key".to_vec());
        chain.append("event1");
        chain.append("event2");
        chain.append("event3");

        // Tamper: modify an event in the middle.
        chain.links[1].event = "TAMPERED".to_string();
        let result = chain.verify();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), 2, "chain should break at seq 2");
    }

    #[test]
    fn empty_chain_verifies() {
        let chain = AuditChain::new(b"k".to_vec());
        assert!(chain.verify().is_ok());
        assert!(chain.is_empty());
    }
}
