//! Access Control List (ACL) — IP filtering and API key authentication.
//!
//! Controls who can access the HTTP API and ICAP listener. When disabled
//! (default), all connections are allowed.
//!
//! # Features
//!
//! | Feature | Description |
//! |---|---|
//! | IP allowlist | Only specified IPs/CIDR can connect |
//! | IP denylist | Specified IPs/CIDR are blocked (overrides allowlist) |
//! | API key | HTTP requests must include `Authorization: Bearer <key>` |
//! | Health check | `/health` is always accessible by default |
//!
//! # CIDR notation
//!
//! | Example | Meaning |
//! |---|---|
//! | `127.0.0.1/32` | Single IP (localhost) |
//! | `10.0.0.0/8` | Private network (10.x.x.x) |
//! | `192.168.1.0/24` | Subnet (192.168.1.x) |
//! | `0.0.0.0/0` | All IPv4 addresses |
//! | `::1/128` | IPv6 localhost |
//!
//! # Precedence
//!
//! 1. Denylist (highest — if matched, always rejected)
//! 2. Allowlist (if non-empty and not matched, rejected)
//! 3. Default: allow (when allowlist is empty)

use std::net::IpAddr;

use crate::config::AclConfig;

/// ACL decision for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclDecision {
    /// Connection is allowed.
    Allow,
    /// Connection is rejected.
    Deny,
}

/// Resolve the client IP that the ACL should evaluate (P0-2).
///
/// The socket peer address is authoritative — EXCEPT when it belongs to a
/// configured `trusted_proxies` CIDR, in which case the client is recovered
/// from `X-Forwarded-For`: every proxy appends the address it received the
/// request from, so the chain is walked from the RIGHT and the first address
/// outside the trusted circle is the real client. If every hop is trusted
/// the left-most entry is used (a chain fully inside the operator's own
/// perimeter); a chain with no parseable addresses falls back to the peer.
///
/// With the default empty `trusted_proxies` the header is never consulted:
/// a spoofed `X-Forwarded-For` cannot enter an allowlist or leave a
/// denylist, and a missing header cannot skip the IP check.
pub fn resolve_client_ip(peer: IpAddr, xff: Option<&str>, cfg: &AclConfig) -> IpAddr {
    if cfg.trusted_proxies.is_empty() || !ip_in_list(peer, &cfg.trusted_proxies) {
        return peer;
    }

    let Some(xff) = xff else {
        return peer;
    };

    let hops: Vec<Option<IpAddr>> = xff.split(',').map(extract_ip).collect();
    // Right-most address outside the trusted circle, else the left-most hop.
    hops.iter()
        .rev()
        .find(|h| match h {
            Some(ip) => !ip_in_list(*ip, &cfg.trusted_proxies),
            None => false,
        })
        .copied()
        .flatten()
        .or_else(|| hops.first().copied().flatten())
        .unwrap_or(peer)
}

/// Check if an IP address is allowed by the ACL.
///
/// Returns `Allow` when:
/// - ACL is disabled
/// - IP is in the allowlist (and not in the denylist)
/// - Allowlist is empty (and IP is not in the denylist)
///
/// Returns `Deny` when:
/// - IP is in the denylist
/// - Allowlist is non-empty and IP is not in it
pub fn check_ip(ip: IpAddr, cfg: &AclConfig) -> AclDecision {
    if !cfg.enabled {
        return AclDecision::Allow;
    }

    // Denylist takes precedence.
    if !cfg.deny_ips.is_empty() && ip_in_list(ip, &cfg.deny_ips) {
        return AclDecision::Deny;
    }

    // If allowlist is non-empty, IP must be in it.
    if !cfg.allow_ips.is_empty() && !ip_in_list(ip, &cfg.allow_ips) {
        return AclDecision::Deny;
    }

    AclDecision::Allow
}

/// Check if an API key is valid.
///
/// Returns `Allow` when:
/// - ACL is disabled
/// - API key is empty (no key required)
/// - Key matches the configured value
///
/// Returns `Deny` when key is required but missing or wrong.
pub fn check_api_key(provided: Option<&str>, cfg: &AclConfig) -> AclDecision {
    if !cfg.enabled {
        return AclDecision::Allow;
    }

    if cfg.api_key.is_empty() {
        return AclDecision::Allow;
    }

    match provided {
        Some(key) if constant_time_eq(key.as_bytes(), cfg.api_key.as_bytes()) => AclDecision::Allow,
        _ => AclDecision::Deny,
    }
}

/// Compare two byte strings without leaking their contents through timing.
///
/// A plain `==` on strings short-circuits at the first differing byte, so a
/// caller can recover a secret one byte at a time by measuring how long the
/// comparison takes. This walks the longer input in full and accumulates the
/// difference, so the time depends only on the length, never on the content.
///
/// The length difference itself is folded in, so `"ab"` never compares equal
/// to `"abc"` and mismatched lengths are still rejected in constant time.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // Lengths differing is already a difference, but we still walk the full
    // span so the comparison time does not depend on where they diverge.
    let mut diff = (a.len() ^ b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Check if an IP is in a CIDR list.
fn ip_in_list(ip: IpAddr, list: &[String]) -> bool {
    list.iter().any(|cidr| ip_matches_cidr(ip, cidr))
}

/// Check if an IP matches a CIDR notation.
///
/// Supports both single IPs (`127.0.0.1`) and CIDR (`10.0.0.0/8`).
fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (addr_str, prefix_len) = match cidr.split_once('/') {
        Some((addr, prefix)) => {
            let prefix_len: u8 = match prefix.parse() {
                Ok(p) => p,
                Err(_) => return false,
            };
            (addr, Some(prefix_len))
        }
        None => (cidr, None),
    };

    let target_ip: IpAddr = match addr_str.parse() {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    match (ip, target_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let prefix = prefix_len.unwrap_or(32);
            if prefix > 32 {
                return false;
            }
            let a = u32::from(a);
            let b = u32::from(b);
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (a & mask) == (b & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let prefix = prefix_len.unwrap_or(128);
            if prefix > 128 {
                return false;
            }
            let a = u128::from(a);
            let b = u128::from(b);
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (a & mask) == (b & mask)
        }
        _ => false, // IPv4 vs IPv6 mismatch
    }
}

/// Extract IP address from a peer address string.
///
/// Handles formats like "127.0.0.1:8080", "[::1]:8080", "192.168.1.1".
pub fn extract_ip(peer: &str) -> Option<IpAddr> {
    // Try direct parse first (no port).
    if let Ok(ip) = peer.parse::<IpAddr>() {
        return Some(ip);
    }

    // Try with port (IPv4: "ip:port").
    if let Some((ip_str, _)) = peer.rsplit_once(':') {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            return Some(ip);
        }
    }

    // Try IPv6 with brackets ("[::1]:8080").
    if let Some(inner) = peer.strip_prefix('[') {
        if let Some((ip_str, _)) = inner.rsplit_once(']') {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }

    None
}

/// Extract bearer token from Authorization header.
///
/// Handles formats like "Bearer <token>" and just "<token>".
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let trimmed = auth_header.trim();
    if let Some(token) = trimmed.strip_prefix("Bearer ") {
        Some(token.trim())
    } else if let Some(token) = trimmed.strip_prefix("bearer ") {
        Some(token.trim())
    } else {
        // Try direct token.
        Some(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // ── P0-2: client-IP resolution for the HTTP ACL ─────────────────────

    fn acl_cfg(trusted: &[&str]) -> AclConfig {
        AclConfig {
            enabled: true,
            trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// Negative (P0-2): with no trusted proxies (the default), a spoofed
    /// X-Forwarded-For is never consulted — the peer wins.
    #[test]
    fn resolve_client_ip_ignores_xff_without_trusted_proxies() {
        let cfg = acl_cfg(&[]);
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("10.0.0.1, 10.0.0.2"), &cfg),
            ip("203.0.113.9")
        );
    }

    /// Switch (P0-2): the header is honoured only when the PEER is a
    /// trusted proxy — a random client claiming to be behind one is not.
    #[test]
    fn resolve_client_ip_ignores_xff_from_untrusted_peer() {
        let cfg = acl_cfg(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("10.0.0.1"), &cfg),
            ip("203.0.113.9")
        );
    }

    /// Positive (P0-2): behind a trusted proxy, the right-most hop outside
    /// the trusted circle is the client.
    #[test]
    fn resolve_client_ip_uses_xff_when_peer_is_trusted() {
        let cfg = acl_cfg(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.254"), Some("203.0.113.9, 10.0.0.7"), &cfg),
            ip("203.0.113.9")
        );
    }

    /// Boundary (P0-2): a chain that never leaves the trusted circle falls
    /// back to the left-most (first) hop — the operator's own perimeter.
    #[test]
    fn resolve_client_ip_all_trusted_chain_uses_first_hop() {
        let cfg = acl_cfg(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.254"), Some("10.0.0.1, 10.0.0.2"), &cfg),
            ip("10.0.0.1")
        );
    }

    /// Boundary (P0-2): a garbage or empty chain falls back to the peer —
    /// resolution never fails into "no IP to check".
    #[test]
    fn resolve_client_ip_falls_back_to_peer_on_garbage_xff() {
        let cfg = acl_cfg(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.254"), Some("not-an-ip, ,,"), &cfg),
            ip("10.0.0.254")
        );
        assert_eq!(
            resolve_client_ip(ip("10.0.0.254"), None, &cfg),
            ip("10.0.0.254")
        );
    }

    #[test]
    fn disabled_allows_all() {
        let cfg = AclConfig::default();
        assert_eq!(check_ip(ip("1.2.3.4"), &cfg), AclDecision::Allow);
    }

    #[test]
    fn allowlist_allows_matching() {
        let cfg = AclConfig {
            enabled: true,
            allow_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        assert_eq!(check_ip(ip("10.1.2.3"), &cfg), AclDecision::Allow);
    }

    #[test]
    fn allowlist_denies_non_matching() {
        let cfg = AclConfig {
            enabled: true,
            allow_ips: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        assert_eq!(check_ip(ip("192.168.1.1"), &cfg), AclDecision::Deny);
    }

    #[test]
    fn denylist_blocks_matching() {
        let cfg = AclConfig {
            enabled: true,
            deny_ips: vec!["10.0.0.1/32".into()],
            ..Default::default()
        };
        assert_eq!(check_ip(ip("10.0.0.1"), &cfg), AclDecision::Deny);
    }

    #[test]
    fn denylist_overrides_allowlist() {
        let cfg = AclConfig {
            enabled: true,
            allow_ips: vec!["10.0.0.0/8".into()],
            deny_ips: vec!["10.0.0.1/32".into()],
            ..Default::default()
        };
        assert_eq!(check_ip(ip("10.0.0.1"), &cfg), AclDecision::Deny);
        assert_eq!(check_ip(ip("10.0.0.2"), &cfg), AclDecision::Allow);
    }

    #[test]
    fn empty_allowlist_allows_all() {
        let cfg = AclConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(check_ip(ip("1.2.3.4"), &cfg), AclDecision::Allow);
    }

    #[test]
    fn api_key_disabled_allows_all() {
        let cfg = AclConfig::default();
        assert_eq!(check_api_key(None, &cfg), AclDecision::Allow);
    }

    #[test]
    fn api_key_empty_allows_all() {
        let cfg = AclConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(check_api_key(None, &cfg), AclDecision::Allow);
    }

    #[test]
    fn api_key_valid_allows() {
        let cfg = AclConfig {
            enabled: true,
            api_key: "secret123".into(),
            ..Default::default()
        };
        assert_eq!(check_api_key(Some("secret123"), &cfg), AclDecision::Allow);
    }

    #[test]
    fn api_key_invalid_denies() {
        let cfg = AclConfig {
            enabled: true,
            api_key: "secret123".into(),
            ..Default::default()
        };
        assert_eq!(check_api_key(Some("wrong"), &cfg), AclDecision::Deny);
    }

    #[test]
    fn api_key_missing_denies() {
        let cfg = AclConfig {
            enabled: true,
            api_key: "secret123".into(),
            ..Default::default()
        };
        assert_eq!(check_api_key(None, &cfg), AclDecision::Deny);
    }

    #[test]
    fn extract_ip_with_port() {
        assert_eq!(extract_ip("127.0.0.1:8080"), Some(ip("127.0.0.1")));
    }

    #[test]
    fn extract_ip_without_port() {
        assert_eq!(extract_ip("127.0.0.1"), Some(ip("127.0.0.1")));
    }

    #[test]
    fn extract_ip_ipv6_with_port() {
        assert_eq!(extract_ip("[::1]:8080"), Some(ip("::1")));
    }

    #[test]
    fn extract_bearer_token_with_prefix() {
        assert_eq!(extract_bearer_token("Bearer secret123"), Some("secret123"));
    }

    #[test]
    fn extract_bearer_token_without_prefix() {
        assert_eq!(extract_bearer_token("secret123"), Some("secret123"));
    }

    #[test]
    fn cidr_single_ip() {
        assert!(ip_matches_cidr(ip("127.0.0.1"), "127.0.0.1/32"));
        assert!(ip_matches_cidr(ip("127.0.0.1"), "127.0.0.1"));
        assert!(!ip_matches_cidr(ip("127.0.0.2"), "127.0.0.1/32"));
    }

    #[test]
    fn cidr_subnet() {
        assert!(ip_matches_cidr(ip("10.1.2.3"), "10.0.0.0/8"));
        assert!(!ip_matches_cidr(ip("192.168.1.1"), "10.0.0.0/8"));
    }

    // ── Constant-time comparison (P2-5) ─────────────────────────────────

    /// Positive: equal inputs compare equal.
    #[test]
    fn constant_time_eq_matches_equal_inputs() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(&[0u8, 255, 128], &[0u8, 255, 128]));
    }

    /// Negative: any difference is rejected, including a differing length and
    /// a shared prefix — the cases a short-circuiting compare would leak.
    #[test]
    fn constant_time_eq_rejects_differences() {
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"secre", b"secret"));
        assert!(!constant_time_eq(b"", b"a"));
        // Difference only in the final byte — a naive compare does the most
        // work here, which is exactly what timing analysis exploits.
        assert!(!constant_time_eq(b"aaaaaaaab", b"aaaaaaaaa"));
    }
}
