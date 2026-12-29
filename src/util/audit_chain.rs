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

/// How many links the chain retains.
///
/// # Why this bound exists
///
/// The chain used to grow without limit: `append` pushed to a `Vec` forever and
/// `verify` walked the whole thing from genesis. That was survivable while only
/// rule reloads and key denials were recorded — a handful of events per day.
///
/// It stopped being survivable when the most frequent audit event in the system
/// started being recorded too. Every scan emits an audit event, so at 1000
/// scans/second an unbounded chain allocates one link per scan indefinitely: an
/// out-of-memory vector in a gateway that must stay up, and a
/// `GET /api/v1/audit/verify` that walks ever more links on every call.
///
/// Bounding it is therefore a prerequisite for the fix, not a separate
/// improvement.
pub const DEFAULT_MAX_LINKS: usize = 10_000;

/// The process-local audit chain.
///
/// Retains at most [`DEFAULT_MAX_LINKS`] links. Older links are pruned, but
/// their hash is kept as an anchor, so the retained window is still verifiable
/// end to end — see [`AuditChain::verify`].
pub struct AuditChain {
    /// A `VecDeque` rather than a `Vec` so pruning the oldest link is O(1).
    links: std::collections::VecDeque<AuditLink>,
    last_hash: String,
    hmac_key: Vec<u8>,
    /// Maximum retained links.
    max_links: usize,
    /// Hash of the most recently PRUNED link. `verify` starts from here rather
    /// than from "genesis", which is what keeps the retained window verifiable
    /// after older links have been dropped.
    anchor_hash: String,
    /// How many links have been pruned so far.
    pruned: u64,
}

impl AuditChain {
    pub fn new(hmac_key: Vec<u8>) -> Self {
        Self::with_capacity(hmac_key, DEFAULT_MAX_LINKS)
    }

    /// A chain retaining at most `max_links` links.
    ///
    /// `max_links` of 0 is treated as 1 — a chain that retains nothing can
    /// never verify anything, which would make the whole mechanism decorative.
    pub fn with_capacity(hmac_key: Vec<u8>, max_links: usize) -> Self {
        Self {
            links: std::collections::VecDeque::new(),
            last_hash: "genesis".to_string(),
            hmac_key,
            max_links: max_links.max(1),
            anchor_hash: "genesis".to_string(),
            pruned: 0,
        }
    }

    /// Append an event to the chain. Returns the new link.
    pub fn append(&mut self, event: &str) -> AuditLink {
        // The sequence number is monotonic for the life of the process, NOT
        // reset when links are pruned — otherwise pruning would let a tampered
        // chain be renumbered into a consistent-looking one.
        let seq = self.pruned + self.links.len() as u64 + 1;
        let timestamp = chrono::Utc::now().to_rfc3339();
        let hash = self.compute_hash(&self.last_hash, seq, event, &timestamp);
        let link = AuditLink {
            seq,
            event: event.to_string(),
            timestamp,
            hash: hash.clone(),
        };
        self.last_hash = hash;
        self.links.push_back(link.clone());

        // Prune the oldest link once the bound is reached, keeping its hash as
        // the verification anchor.
        while self.links.len() > self.max_links {
            if let Some(old) = self.links.pop_front() {
                self.anchor_hash = old.hash;
                self.pruned += 1;
            }
        }
        link
    }

    /// Verify the chain from the beginning. Returns Ok(()) or the seq
    /// number where the chain breaks.
    pub fn verify(&self) -> Result<(), u64> {
        // Start from the anchor, which is "genesis" until links have been
        // pruned and then the hash of the most recently pruned link. Each
        // retained link's hash covers its predecessor's, so the window is
        // verifiable end to end even though older links are gone.
        //
        // NOTE: entries older than the retained window cannot be verified —
        // they are gone. That is the honest consequence of bounding memory, and
        // it is why `pruned_count` is exposed: an operator can see that the
        // chain covers a window rather than all history.
        let mut prev = self.anchor_hash.clone();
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

    /// The retained links, oldest first.
    ///
    /// Returns the concrete `VecDeque` iterator rather than `impl Iterator` so
    /// callers can `.rev()` it — the audit endpoint wants the most recent links,
    /// and an opaque iterator hides `DoubleEndedIterator`.
    pub fn links(&self) -> std::collections::vec_deque::Iter<'_, AuditLink> {
        self.links.iter()
    }

    /// How many links have been pruned to stay within the bound.
    ///
    /// Exposed so an operator can tell "the chain covers the last N events"
    /// from "the chain covers everything since startup".
    pub fn pruned_count(&self) -> u64 {
        self.pruned
    }

    /// The maximum number of links retained.
    pub fn max_links(&self) -> usize {
        self.max_links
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

// ─── bounded chain (prerequisite for chaining every scan) ───────────

/// Positive: the chain retains at most its bound, however many events are
/// appended.
///
/// This is what makes it safe to record the most frequent audit event in
/// the system. Before the bound, every scan would have added a link to an
/// unbounded `Vec` — an out-of-memory vector in a gateway that must stay up,
/// and a `verify` that walked more links on every call.
#[test]
fn the_chain_retains_at_most_its_bound() {
    let mut chain = AuditChain::with_capacity(b"k".to_vec(), 8);
    for i in 0..1000 {
        chain.append(&format!("scan.{i}"));
    }
    assert_eq!(
        chain.len(),
        8,
        "the chain must not grow past its bound, however many events arrive"
    );
    assert_eq!(chain.pruned_count(), 992);
}

/// Positive: the retained window still verifies after pruning, because each
/// link's hash covers its predecessor's and the anchor preserves the last
/// pruned hash.
#[test]
fn the_retained_window_still_verifies_after_pruning() {
    let mut chain = AuditChain::with_capacity(b"k".to_vec(), 4);
    for i in 0..100 {
        chain.append(&format!("event.{i}"));
    }
    assert_eq!(chain.len(), 4);
    assert_eq!(
        chain.verify(),
        Ok(()),
        "the retained window must still verify end to end after pruning"
    );
}

/// Negative: tampering INSIDE the retained window is still detected, even
/// after pruning has occurred. Bounding the chain must not have made it
/// decorative.
#[test]
fn tampering_inside_the_window_is_still_detected_after_pruning() {
    let mut chain = AuditChain::with_capacity(b"k".to_vec(), 4);
    for i in 0..50 {
        chain.append(&format!("event.{i}"));
    }
    let target = chain.links().next().unwrap().seq;
    chain.tamper_for_test(target);
    assert_eq!(
        chain.verify(),
        Err(target),
        "a tampered link inside the retained window must still be detected"
    );
}

/// Positive: sequence numbers stay monotonic across pruning, so a tampered
/// chain cannot be renumbered into a consistent-looking one.
#[test]
fn sequence_numbers_stay_monotonic_across_pruning() {
    let mut chain = AuditChain::with_capacity(b"k".to_vec(), 3);
    let mut last = 0u64;
    for i in 0..20 {
        let link = chain.append(&format!("e{i}"));
        assert!(
            link.seq > last,
            "sequence numbers must increase monotonically; got {} after {last}",
            link.seq
        );
        last = link.seq;
    }
    // The oldest retained link carries the seq it was given, not 1.
    let first = chain.links().next().unwrap().seq;
    assert!(
        first > 1,
        "after pruning, the oldest retained link must not be renumbered to 1; got {first}"
    );
}

/// Boundary: a bound of 0 is treated as 1, because a chain that retains
/// nothing can never verify anything.
#[test]
fn a_zero_bound_is_treated_as_one() {
    let mut chain = AuditChain::with_capacity(b"k".to_vec(), 0);
    assert_eq!(chain.max_links(), 1);
    chain.append("a");
    chain.append("b");
    assert_eq!(chain.len(), 1);
    assert_eq!(chain.verify(), Ok(()));
}

/// Boundary: the default bound is finite and non-zero.
#[test]
fn the_default_bound_is_finite() {
    // A const assertion, so a zero bound fails at COMPILE time rather than
    // at test time — a chain that retains nothing can never verify anything.
    const _: () = assert!(DEFAULT_MAX_LINKS > 0);
    let chain = AuditChain::new(b"k".to_vec());
    assert_eq!(chain.max_links(), DEFAULT_MAX_LINKS);
    assert_eq!(chain.pruned_count(), 0);
}

/// Positive: an unbounded chain's behaviour is unchanged for small inputs —
/// nothing is pruned and nothing is renumbered, so the existing tests and
/// the recorded sequence numbers are unaffected.
#[test]
fn small_chains_are_unaffected_by_the_bound() {
    let mut chain = AuditChain::new(b"k".to_vec());
    let a = chain.append("rules.reload");
    let b = chain.append("acl.denied");
    assert_eq!(a.seq, 1);
    assert_eq!(b.seq, 2);
    assert_eq!(chain.pruned_count(), 0);
    assert_eq!(chain.verify(), Ok(()));
}
