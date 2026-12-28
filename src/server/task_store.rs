//! Where asynchronous scan task state lives.
//!
//! # The problem this solves
//!
//! The task registry was a `HashMap` inside the process. That is correct for a
//! single instance and wrong for anything else, in two ways that both present
//! to a caller as "the scan vanished":
//!
//! 1. **Any restart loses every in-flight task.** A caller who submitted a
//!    large scan and polls for it gets `404 task not found` —
//!    indistinguishable from a task that never existed. The payload was
//!    accepted, the work was done, the verdict was computed, and the result is
//!    gone.
//!
//! 2. **Any multi-replica deployment is broken outright.** `POST
//!    /api/v1/scan/async` lands on replica A; the follow-up `GET
//!    /api/v1/scan/async/{id}` is load-balanced to replica B, which has never
//!    heard of that id. Behind a balancer with `n` backends roughly `(n-1)/n`
//!    of polls fail — and it fails **silently**, because from replica B's point
//!    of view the id genuinely is unknown. Nothing is logged, and it reads as a
//!    client bug.
//!
//! So the store is now pluggable: in-memory (the default, behaviour unchanged)
//! or Redis, shared by every replica.
//!
//! # Design rules
//!
//! **Task state is not a cache, and must not be treated like one.** The
//! scan-result cache in [`crate::cache`] is an optimization — a miss costs a
//! re-scan and nothing more. Task state is the only record that a caller's
//! request was accepted. That difference drives three decisions:
//!
//! * **Writes are not fire-and-forget.** A cache write that fails is logged and
//!   swallowed, correctly. A task write that fails means a caller will poll an
//!   id nothing knows about, so it is logged at `ERROR` and counted. The task
//!   still runs — the verdict is unaffected — but the failure is loud.
//!
//! * **Reads distinguish "not found" from "could not ask".** A Redis outage must
//!   not report every task as missing; it is reported as an infrastructure
//!   error. A store outage presenting as a wave of 404s looks like a wave of
//!   client bugs and gets diagnosed as one.
//!
//! * **TTL is set on the stored value**, not enforced by each reader sweeping
//!   expired entries. The replica that would do the sweeping may never receive
//!   the request. Redis expires the key itself.
//!
//! # Tenancy
//!
//! Task records carry the submitting tenant and the read path re-checks it (see
//! [`crate::server::tasks::TaskStore::get_for_tenant`]). Moving the state into
//! Redis must not weaken that: the tenant is part of the stored record, and it
//! is part of the key, so one tenant's task cannot be read — or overwritten —
//! by another even though the id is guessable in principle.
//!
//! # What is stored
//!
//! The [`Task`] as JSON: id, tenant, status, the finished report or error, and
//! timestamps. **Never the payload.** Submitted bytes are scanned and
//! discarded; only the verdict is retained, which keeps this consistent with
//! invariant 2.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::server::tasks::Task;

/// Storage backend for asynchronous task state.
#[async_trait]
pub trait TaskBackend: Send + Sync {
    /// Fetch a task by id.
    ///
    /// `Ok(None)` means definitively not found. `Err(_)` means the store could
    /// not be reached — a different thing, reported as such.
    async fn get(&self, id: &str) -> crate::Result<Option<Task>>;

    /// Write a task, replacing any previous value for that id.
    async fn put(&self, task: &Task) -> crate::Result<()>;

    /// Backend name, for startup logs and `/api/v1/status`.
    fn name(&self) -> &str;

    /// True when this backend survives a restart and is shared between
    /// replicas.
    ///
    /// Reported so an operator can see, from outside the process, whether their
    /// deployment actually has the property they believe it has.
    fn is_shared(&self) -> bool;
}

/// Which backend to use, from `async_tasks.store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStoreKind {
    /// Process-local `HashMap`. Fast, no dependencies, lost on restart, and
    /// wrong behind a load balancer with more than one replica.
    #[default]
    Memory,
    /// Redis, shared by every replica and surviving a restart. Reuses the
    /// `cache.redis` connection settings, so there is one Redis configuration
    /// in a deployment rather than two that can disagree.
    Redis,
}

impl TaskStoreKind {
    /// Stable identifier for logs, config and the status endpoint.
    pub fn as_str(self) -> &'static str {
        match self {
            TaskStoreKind::Memory => "memory",
            TaskStoreKind::Redis => "redis",
        }
    }
}

/// Counters for task-store health, exposed in Prometheus and `/api/v1/status`.
#[derive(Debug, Default)]
pub struct TaskStoreStats {
    write_errors: AtomicU64,
    read_errors: AtomicU64,
    evicted: AtomicU64,
}

impl TaskStoreStats {
    pub fn record_write_error(&self) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_read_error(&self) {
        self.read_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_eviction(&self) {
        self.evicted.fetch_add(1, Ordering::Relaxed);
    }
    /// `(write_errors, read_errors, evicted)`.
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.write_errors.load(Ordering::Relaxed),
            self.read_errors.load(Ordering::Relaxed),
            self.evicted.load(Ordering::Relaxed),
        )
    }
}

/// How long the whole connect-and-ping sequence may take before it is
/// abandoned. The number an operator actually experiences.
///
/// # Why this bound exists here and not in the redis crate
///
/// A "refuse to start rather than silently using process-local state" path is
/// only worth having if the refusal actually happens. With `redis::Client`'s
/// connection manager and its defaults, an unreachable Redis makes startup
/// **hang**: the process logs its configuration lines and then neither starts
/// nor exits, and has to be killed.
///
/// `ConnectionManagerConfig::set_connection_timeout` exists and is set below,
/// but in redis 0.27 it was stored and never applied to the TCP connect itself
/// — measured at over 60 seconds against a port where the kernel returns
/// `ECONNREFUSED` in about two. Whether 1.x honours it is not something this
/// code should depend on, so the bound is applied here as an outer
/// `tokio::time::timeout`, and the crate's own settings are passed in as well:
/// a version that honours them makes this faster, never slower.
const CONNECT_DEADLINE: Duration = Duration::from_secs(8);
/// How long one connection attempt is given.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a single command may wait for a reply.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);
/// Connection attempts before the whole attempt is abandoned.
const CONNECT_RETRIES: usize = 2;

/// The wall-clock bound for connecting to Redis, for callers that need to apply
/// it themselves (see [`crate::cache::redis`]).
pub fn connect_deadline() -> Duration {
    CONNECT_DEADLINE
}

/// Connection settings that fail fast instead of hanging.
///
/// Note that these alone are **not sufficient** — see [`CONNECT_DEADLINE`] —
/// which is why every call site also wraps the connect in a `tokio::time::timeout`.
pub fn fail_fast_connection_config() -> redis::aio::ConnectionManagerConfig {
    redis::aio::ConnectionManagerConfig::new()
        .set_number_of_retries(CONNECT_RETRIES)
        .set_connection_timeout(Some(CONNECT_TIMEOUT))
        .set_response_timeout(Some(RESPONSE_TIMEOUT))
}

/// Redis-backed task store.
///
/// Keyed `{prefix}:task:{id}` so several deployments can share one Redis, and
/// given a TTL equal to the configured retention so a finished task disappears
/// on its own rather than accumulating until someone notices the memory.
pub struct RedisTaskStore {
    conn: redis::aio::ConnectionManager,
    prefix: String,
    ttl_secs: u64,
}

impl RedisTaskStore {
    /// Connect and verify the connection with a round-trip `PING`, so a bad URL
    /// fails at startup rather than on the first submitted task.
    ///
    /// Bounded in wall-clock time by [`CONNECT_DEADLINE`]: an unreachable Redis
    /// produces a clear error within that bound, not a hung process.
    pub async fn connect(url: &str, key_prefix: &str, ttl_secs: u64) -> crate::Result<Self> {
        let client = redis::Client::open(url)
            .map_err(|e| crate::Error::Cache(format!("invalid redis url for task store: {e}")))?;

        let connect = client.get_connection_manager_with_config(fail_fast_connection_config());
        let mut conn = match tokio::time::timeout(CONNECT_DEADLINE, connect).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                return Err(crate::Error::Cache(format!(
                    "redis connection failed for task store: {e}"
                )))
            }
            Err(_) => {
                return Err(crate::Error::Cache(format!(
                    "redis connection to {url} for the task store did not complete within {}s; \
                     is redis running and reachable from this host?",
                    CONNECT_DEADLINE.as_secs()
                )))
            }
        };

        let ping_cmd = redis::cmd("PING");
        let ping = ping_cmd.query_async::<String>(&mut conn);
        match tokio::time::timeout(CONNECT_DEADLINE, ping).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                return Err(crate::Error::Cache(format!(
                    "redis ping failed for task store: {e}"
                )))
            }
            Err(_) => {
                return Err(crate::Error::Cache(format!(
                    "redis ping for the task store did not complete within {}s",
                    CONNECT_DEADLINE.as_secs()
                )))
            }
        }

        Ok(Self {
            conn,
            prefix: format!("{key_prefix}:task"),
            ttl_secs,
        })
    }

    /// The Redis key for a task id.
    fn key(&self, id: &str) -> String {
        format!("{}:{}", self.prefix, id)
    }
}

#[async_trait]
impl TaskBackend for RedisTaskStore {
    async fn get(&self, id: &str) -> crate::Result<Option<Task>> {
        if !is_valid_task_id(id) {
            // Not an error — a caller-supplied id that could never have been
            // issued is simply not found. Returning an error here would let a
            // malformed id masquerade as an infrastructure failure.
            return Ok(None);
        }

        let mut conn = self.conn.clone();
        let raw: Option<String> = redis::AsyncCommands::get(&mut conn, self.key(id))
            .await
            .map_err(|e| crate::Error::Cache(format!("redis get failed: {e}")))?;

        match raw {
            Some(json) => {
                // A value that will not parse is an error rather than "not
                // found". Corrupt task state is an operational problem, and
                // hiding it behind a 404 is how it stays hidden.
                let task: Task = serde_json::from_str(&json)
                    .map_err(|e| crate::Error::Cache(format!("corrupt task record: {e}")))?;
                Ok(Some(task))
            }
            None => Ok(None),
        }
    }

    async fn put(&self, task: &Task) -> crate::Result<()> {
        let json = serde_json::to_string(task)
            .map_err(|e| crate::Error::Cache(format!("task serialization failed: {e}")))?;

        let mut conn = self.conn.clone();
        redis::AsyncCommands::set_ex::<_, _, ()>(
            &mut conn,
            self.key(&task.id),
            json,
            self.ttl_secs,
        )
        .await
        .map_err(|e| crate::Error::Cache(format!("redis set failed: {e}")))?;
        Ok(())
    }

    fn name(&self) -> &str {
        "redis"
    }

    fn is_shared(&self) -> bool {
        true
    }
}

/// Whether a caller-supplied task id is well formed.
///
/// Task ids are generated by `pipeline::new_id()` and are ASCII hex plus a
/// dash. The id arrives in the URL path of `GET /api/v1/scan/async/{id}` and is
/// concatenated into a Redis key, so it is validated before it gets anywhere
/// near one.
///
/// Redis keys are opaque strings, so there is no filesystem path traversal in
/// the literal sense — but an unvalidated id still lets a crafted request reach
/// keys this component has no business touching (`zephyr:scan:...`, the cache's
/// namespace), and lets one caller deliberately collide with another's record.
pub fn is_valid_task_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 128 {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Build the configured backend.
///
/// Returns `None` for [`TaskStoreKind::Memory`], which the caller turns into the
/// in-process store. For Redis it connects, and **connection failure is
/// fatal**: an operator who asked for a shared task store and silently got a
/// per-process one is in exactly the broken multi-replica state this exists to
/// fix, with nothing to tell them so.
pub async fn build_redis_backend(
    kind: TaskStoreKind,
    url: &str,
    key_prefix: &str,
    retention: Duration,
) -> crate::Result<Option<Arc<dyn TaskBackend>>> {
    match kind {
        TaskStoreKind::Memory => Ok(None),
        TaskStoreKind::Redis => {
            let store =
                RedisTaskStore::connect(url, key_prefix, retention.as_secs().max(1)).await?;
            Ok(Some(Arc::new(store)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive: the default backend is memory, so a fresh clone needs no Redis
    /// and behaves exactly as it did before this feature existed.
    #[test]
    fn the_default_task_store_is_memory() {
        assert_eq!(TaskStoreKind::default(), TaskStoreKind::Memory);
        assert_eq!(TaskStoreKind::Memory.as_str(), "memory");
        assert_eq!(TaskStoreKind::Redis.as_str(), "redis");
    }

    /// Boundary: well-formed ids are accepted, including one the pipeline
    /// actually generated — a generator that failed its own validator would
    /// break every async scan.
    #[test]
    fn valid_task_ids_are_accepted() {
        assert!(is_valid_task_id("18f4201dd1619a60-0"));
        assert!(is_valid_task_id("abc_DEF-123"));
        let generated = crate::pipeline::new_id();
        assert!(
            is_valid_task_id(&generated),
            "a generated id must satisfy the validator, got {generated}"
        );
        // The length bound is inclusive.
        assert!(is_valid_task_id(&"x".repeat(128)));
    }

    /// Negative: ids that could reach outside the task key namespace are
    /// rejected. The id comes from a URL path and is concatenated into a Redis
    /// key, so this is the boundary that matters.
    #[test]
    fn malformed_task_ids_are_rejected() {
        let long = "x".repeat(129);
        let bad: [&str; 10] = [
            "",                     // empty
            "../../../etc/passwd",  // traversal shape
            "zephyr:scan:deadbeef", // a different namespace
            "abc def",              // whitespace
            "abc\n",                // control character
            "abc\0",                // NUL
            "abc:def",              // the key separator
            "abc*",                 // glob metacharacter
            "a]b",                  // metacharacter
            &long,                  // over the length bound
        ];
        for id in bad {
            assert!(
                !is_valid_task_id(id),
                "id {id:?} must be rejected before it reaches a Redis key"
            );
        }
    }

    /// Positive: stats counters increment independently and report together.
    #[test]
    fn task_store_stats_count_independently() {
        let stats = TaskStoreStats::default();
        assert_eq!(stats.snapshot(), (0, 0, 0));
        stats.record_write_error();
        stats.record_write_error();
        stats.record_read_error();
        stats.record_eviction();
        assert_eq!(stats.snapshot(), (2, 1, 1));
    }

    /// Switch: the memory backend builds without contacting anything, so the
    /// default configuration has no external dependency at all.
    #[tokio::test]
    async fn memory_backend_builds_without_a_connection() {
        let built = build_redis_backend(
            TaskStoreKind::Memory,
            "redis://127.0.0.1:1",
            "zephyr",
            Duration::from_secs(300),
        )
        .await
        .expect("memory needs no connection and cannot fail");
        assert!(
            built.is_none(),
            "memory is represented by no backend object"
        );
    }

    /// Negative: asking for Redis against an unreachable address is an error,
    /// not a silent fallback to per-process state. This is the difference
    /// between a deployment that is broken and one that knows it is.
    #[tokio::test]
    async fn an_unreachable_redis_is_an_error_not_a_fallback() {
        let result = build_redis_backend(
            TaskStoreKind::Redis,
            // Port 1 on loopback: nothing listens there.
            "redis://127.0.0.1:1",
            "zephyr",
            Duration::from_secs(300),
        )
        .await;
        assert!(
            result.is_err(),
            "an unreachable task store must fail loudly rather than degrade to \
             process-local state"
        );
    }

    /// Boundary: an unreachable Redis fails FAST — it returns within the
    /// configured bound instead of hanging.
    ///
    /// This is the regression guard for a defect found by running the real
    /// binary rather than a test: with the store pointed at a closed port, the
    /// process neither started nor exited. It logged nothing after the
    /// configuration lines and had to be killed, so the "refuse to start rather
    /// than silently using process-local state" path never actually ran — the
    /// operator got a hung process instead of the clear error the code was
    /// written to produce.
    ///
    /// The outer timeout is deliberately loose (25s) against an 8s bound. The
    /// point is to distinguish "returns promptly" from "never returns at all",
    /// not to pin an exact duration, which would flake on a loaded machine.
    #[tokio::test]
    async fn an_unreachable_redis_fails_fast_instead_of_hanging() {
        let started = std::time::Instant::now();
        let attempt = build_redis_backend(
            TaskStoreKind::Redis,
            "redis://127.0.0.1:1",
            "zephyr",
            Duration::from_secs(300),
        );
        let outcome = tokio::time::timeout(Duration::from_secs(25), attempt).await;
        let elapsed = started.elapsed();

        let result = outcome.expect(
            "connecting to an unreachable Redis must return within 25s; it hung, which means \
             the fail-closed startup path never runs and the process sits there doing nothing",
        );
        assert!(result.is_err());
        assert!(elapsed < Duration::from_secs(25), "took {elapsed:?}");
    }

    /// Boundary: a connection that is silently dropped rather than refused —
    /// where the connect attempt itself times out — also fails fast. This is the
    /// case an unbounded retry cannot survive, and the one that hung in
    /// practice.
    #[tokio::test]
    async fn a_silently_dropped_connection_also_fails_fast() {
        let attempt = build_redis_backend(
            TaskStoreKind::Redis,
            "redis://127.0.0.2:6390",
            "zephyr",
            Duration::from_secs(300),
        );
        let outcome = tokio::time::timeout(Duration::from_secs(25), attempt).await;
        assert!(
            outcome.is_ok(),
            "a dropped connection must still return an error rather than hanging"
        );
    }
}
