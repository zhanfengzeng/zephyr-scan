//! Per-IP request rate limiting (P1-1).
//!
//! The HTTP API had no rate limit at all: a single client could drive
//! unbounded scan work (each request is CPU-bound and holds a concurrency
//! permit for its duration). This is a process-local token bucket per peer
//! address — intentionally simple, sized for abuse stopping, not for fair
//! sharing (that would need a shared store across replicas and is
//! deliberately out of scope).
//!
//! Off by default (`server.rate_limit_per_min = 0`); read from the LIVE
//! settings on every request, so it hot-reloads like the rest of the ACL.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Token bucket per peer IP. Capacity equals one minute of allowance, so a
/// client can burst the full minute's budget and then settles at
/// `limit / 60` requests per second.
struct Bucket {
    allowance: f64,
    updated: Instant,
}

/// Process-wide rate limiter state.
pub struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl IpRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a request from `ip` is admissible under `limit_per_min`.
    /// `limit_per_min == 0` disables the limiter (always admissible).
    ///
    /// Lock poisoning disables the limit rather than the service: a stuck
    /// mutex must not turn into a self-inflicted outage. The worst case is
    /// that limiting stops until the process restarts.
    pub fn allow(&self, ip: IpAddr, limit_per_min: u32) -> bool {
        if limit_per_min == 0 {
            return true;
        }
        let Ok(mut buckets) = self.buckets.lock() else {
            return true;
        };
        let now = Instant::now();
        let capacity = f64::from(limit_per_min);
        let refill_per_sec = capacity / 60.0;

        // Amortised cleanup: when the map grows past this, drop buckets
        // idle for over two minutes so a rotating-source flood cannot make
        // the map itself a memory problem.
        if buckets.len() > MAX_TRACKED_IPS {
            buckets.retain(|_, b| now.duration_since(b.updated).as_secs() < 120);
        }

        let bucket = buckets.entry(ip).or_insert(Bucket {
            allowance: capacity,
            updated: now,
        });
        let elapsed = now.duration_since(bucket.updated).as_secs_f64();
        bucket.allowance = (bucket.allowance + elapsed * refill_per_sec).min(capacity);
        bucket.updated = now;

        if bucket.allowance >= 1.0 {
            bucket.allowance -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Cleanup threshold for the bucket map (see [`IpRateLimiter::allow`]).
const MAX_TRACKED_IPS: usize = 65_536;

/// Y4: per-tenant rate limiter — same token-bucket mechanism as the
/// per-IP limiter, keyed on the resolved tenant instead of the peer
/// address. Deployments with shared egress IPs get per-tenant fairness.
pub struct TenantRateLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TenantRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a request from `tenant` is admissible under `limit_per_min`.
    /// `0` disables (always admissible). Works identically to the IP
    /// limiter's semantics, including lazy cleanup.
    pub fn allow(&self, tenant: &str, limit_per_min: u32) -> bool {
        if limit_per_min == 0 {
            return true;
        }
        let Ok(mut buckets) = self.buckets.lock() else {
            return true; // lock poisoning disables the limit, not the service
        };
        let now = Instant::now();
        let capacity = f64::from(limit_per_min);
        let refill_per_sec = capacity / 60.0;

        if buckets.len() > MAX_TRACKED_IPS {
            buckets.retain(|_, b| now.duration_since(b.updated).as_secs() < 120);
        }

        let bucket = buckets.entry(tenant.to_string()).or_insert(Bucket {
            allowance: capacity,
            updated: now,
        });
        let elapsed = now.duration_since(bucket.updated).as_secs_f64();
        bucket.allowance = (bucket.allowance + elapsed * refill_per_sec).min(capacity);
        bucket.updated = now;

        if bucket.allowance >= 1.0 {
            bucket.allowance -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Default for TenantRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// The process-wide tenant limiter (Y4).
static TENANT_LIMITER: std::sync::OnceLock<TenantRateLimiter> = std::sync::OnceLock::new();

/// The shared tenant limiter instance.
pub fn tenant_global() -> &'static TenantRateLimiter {
    TENANT_LIMITER.get_or_init(TenantRateLimiter::new)
}

/// The process-wide limiter shared by every HTTP request.
static LIMITER: std::sync::OnceLock<IpRateLimiter> = std::sync::OnceLock::new();

/// The shared limiter instance.
pub fn global() -> &'static IpRateLimiter {
    LIMITER.get_or_init(IpRateLimiter::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        format!("192.0.2.{n}:0")
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .ip()
    }

    /// Positive: within the limit every request passes.
    #[test]
    fn within_limit_allows() {
        let rl = IpRateLimiter::new();
        for _ in 0..10 {
            assert!(rl.allow(ip(1), 10));
        }
    }

    /// Negative: past the burst budget the next request is refused until
    /// the bucket refills.
    #[test]
    fn over_limit_refuses() {
        let rl = IpRateLimiter::new();
        for _ in 0..5 {
            assert!(rl.allow(ip(2), 5));
        }
        assert!(!rl.allow(ip(2), 5), "burst exhausted");
    }

    /// Switch: limit 0 disables the limiter entirely.
    #[test]
    fn zero_disables() {
        let rl = IpRateLimiter::new();
        for _ in 0..1000 {
            assert!(rl.allow(ip(3), 0));
        }
    }

    /// Boundary: different IPs have independent buckets.
    #[test]
    fn buckets_are_per_ip() {
        let rl = IpRateLimiter::new();
        for _ in 0..5 {
            assert!(rl.allow(ip(4), 5));
        }
        assert!(!rl.allow(ip(4), 5));
        assert!(rl.allow(ip(5), 5), "another IP is unaffected");
    }

    /// Boundary: the bucket refills over time (simulated by backdating the
    /// updated stamp).
    #[test]
    fn bucket_refills_over_time() {
        let rl = IpRateLimiter::new();
        for _ in 0..5 {
            assert!(rl.allow(ip(6), 5));
        }
        assert!(!rl.allow(ip(6), 5));
        // Backdate one minute: the bucket is full again.
        {
            let mut buckets = rl.buckets.lock().unwrap();
            let b = buckets.get_mut(&ip(6)).unwrap();
            b.updated = Instant::now() - std::time::Duration::from_secs(61);
        }
        assert!(rl.allow(ip(6), 5));
    }
}
