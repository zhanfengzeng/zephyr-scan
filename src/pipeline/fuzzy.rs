//! Fuzzy hashing / payload similarity (Y2): ssdeep-style similarity for
//! variant clustering.
//!
//! Exact hash matching (SHA-256) identifies identical payloads. But
//! attackers produce VARIANTS — the same malware with a changed timestamp
//! or a polymorphic packer. Fuzzy hashing identifies payloads that are
//! SIMILAR, not just identical.
//!
//! Implementation: a rolling-hash n-gram similarity (simplified ssdeep).
//! The payload is hashed in fixed-size windows; the set of window hashes
//! forms a fingerprint; Jaccard similarity between fingerprints gives a
//! 0.0–1.0 similarity score.

use std::collections::HashSet;

/// The window size for n-gram extraction (7 bytes: enough to capture
/// distinguishing features without being dominated by common patterns).
const WINDOW_SIZE: usize = 7;

/// Compute the fuzzy fingerprint of a payload: the set of hashed n-grams.
pub fn fingerprint(body: &[u8]) -> HashSet<u64> {
    if body.len() < WINDOW_SIZE {
        return HashSet::new();
    }
    let mut fp = HashSet::new();
    for window in body.windows(WINDOW_SIZE) {
        let mut h: u64 = 5381;
        for &b in window {
            h = h.wrapping_mul(33).wrapping_add(b as u64);
        }
        fp.insert(h);
    }
    // Cap the fingerprint size to bound comparison cost.
    if fp.len() > 4096 {
        let sorted: Vec<u64> = {
            let mut v: Vec<u64> = fp.iter().copied().collect();
            v.sort_unstable();
            v
        };
        sorted.into_iter().step_by(fp.len() / 4096).collect()
    } else {
        fp
    }
}

/// Jaccard similarity between two fingerprints: |A ∩ B| / |A ∪ B|.
/// Returns 0.0–1.0 (1.0 = identical, 0.0 = no overlap).
pub fn similarity(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count();
    let union = a.union(b).count();
    intersection as f64 / union as f64
}

/// Compare two payloads directly (convenience wrapper).
pub fn payload_similarity(a: &[u8], b: &[u8]) -> f64 {
    similarity(&fingerprint(a), &fingerprint(b))
}

/// A stored fingerprint for comparison against future payloads.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StoredFingerprint {
    /// The payload's SHA-256 (exact identity).
    pub sha256: String,
    /// The fingerprint set (for Jaccard comparison).
    pub ngrams: Vec<u64>,
    /// The similarity threshold for "same variant" clustering.
    pub threshold: f64,
}

impl StoredFingerprint {
    pub fn from_payload(body: &[u8], threshold: f64) -> Self {
        Self {
            sha256: crate::cache::hash_payload(body),
            ngrams: fingerprint(body).into_iter().collect(),
            threshold,
        }
    }

    /// Compare against another fingerprint. Returns the similarity score.
    pub fn similarity_to(&self, other: &HashSet<u64>) -> f64 {
        let my_set: HashSet<u64> = self.ngrams.iter().copied().collect();
        similarity(&my_set, other)
    }

    /// Whether another payload is a "variant" of this one.
    pub fn is_variant(&self, other: &HashSet<u64>) -> bool {
        self.similarity_to(other) >= self.threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_payloads_have_similarity_one() {
        let a = b"SELECT * FROM users WHERE id = 1; DROP TABLE users;--";
        assert!((payload_similarity(a, a) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn different_payloads_have_low_similarity() {
        let a = b"SELECT * FROM users WHERE id = 1";
        let b = b"<html><body><h1>Hello World</h1></body></html>";
        assert!(payload_similarity(a, b) < 0.1);
    }

    #[test]
    fn slight_variant_has_high_similarity() {
        let base = b"SELECT * FROM users WHERE id = 1; DROP TABLE users;--";
        // A variant with a minor change (appended comment).
        let variant = b"SELECT * FROM users WHERE id = 1; DROP TABLE users;-- /* v2 */";
        let sim = payload_similarity(base, variant);
        assert!(sim > 0.5, "variant similarity: {sim}");
    }

    #[test]
    fn stored_fingerprint_detects_variant() {
        let fp = StoredFingerprint::from_payload(
            b"malicious payload with distinctive content here",
            0.4,
        );
        let variant = b"malicious payload with distinctive content here modified";
        let variant_fp = fingerprint(variant);
        assert!(fp.is_variant(&variant_fp), "variant detected");
    }

    #[test]
    fn empty_and_short_payloads_return_zero() {
        assert_eq!(payload_similarity(b"", b""), 0.0);
        // Payloads shorter than WINDOW_SIZE (7 bytes) cannot form a
        // fingerprint, so even identical short payloads return 0.
        assert_eq!(payload_similarity(b"short", b"short"), 0.0);
        // Long enough identical payloads return 1.0.
        assert!(
            (payload_similarity(b"this is long enough", b"this is long enough") - 1.0).abs() < 1e-9
        );
    }
}
