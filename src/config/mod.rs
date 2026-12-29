//! Configuration loading.
//!
//! Layered, with precedence from low to high:
//!
//! 1. Built-in defaults ([`Settings::default`]).
//! 2. TOML file (default `conf/zephyrscan.toml`).
//! 3. Environment variables prefixed with `ZEPHYR_`, using `__` as the
//!    nesting separator — e.g. `ZEPHYR_SCAN__MAX_BODY_BYTES=1048576`.

pub mod reload;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;

/// Audit-chain settings (P0-A). The HMAC key binds the process-global
/// tamper-evident chain; see `src/util/audit_chain.rs`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AuditConfig {
    /// HMAC-SHA256 key for the audit chain. Empty (default) = the built-in
    /// constant: the chain still detects casual tampering, but does not
    /// protect against an attacker who has read the source (documented in
    /// SECURITY.md). Set via config or env `ZEPHYR_AUDIT__CHAIN_KEY`.
    #[serde(default)]
    pub chain_key: String,
}

/// Fully resolved runtime configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Settings {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub sandbox: crate::pipeline::sandbox::SandboxConfig,
    #[serde(default)]
    pub cdr: crate::pipeline::cdr::CdrConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub report: ReportConfig,
    #[serde(default)]
    pub quarantine: crate::server::quarantine::QuarantineConfig,
    /// Audit chain (P0-A). Whole section is startup-frozen: the chain
    /// key is bound once and re-keying mid-process would invalidate every
    /// prior entry.
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub acl: AclConfig,
    #[serde(default)]
    pub siem: crate::util::siem::SiemConfig,
    #[serde(default)]
    pub slo: crate::util::slo::SloConfig,
    #[serde(default)]
    pub rbac: crate::rbac::RbacConfig,
    #[serde(default)]
    pub tenancy: crate::tenant::TenantConfig,
    #[serde(default)]
    pub rules_dist: crate::pipeline::rule_dist::RuleDistConfig,
    #[serde(default)]
    pub model_dist: crate::pipeline::model_dist::ModelDistConfig,
    #[serde(default)]
    pub async_tasks: AsyncTasksConfig,
    #[serde(default)]
    pub tls: crate::server::tls::TlsConfig,
    #[serde(default)]
    pub reload: ReloadConfig,
}

/// Network listener settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address the HTTP management/scan API binds to.
    pub http_addr: String,
    /// Address the ICAP listener binds to.
    pub icap_addr: String,
    /// Maximum number of concurrent scans.
    pub max_concurrency: usize,
    /// Per-IP HTTP request rate limit, requests per minute (P1-1). 0 (the
    /// default) disables it. Applies to the HTTP API only (ICAP carries no
    /// client identity beyond the peer address and is gated by the ACL).
    /// Read from the live settings, so it hot-reloads.
    pub rate_limit_per_min: u32,
    /// Rolling upgrade: how long to keep serving after readiness is dropped,
    /// before the listener closes.
    ///
    /// Load-balancer and Kubernetes endpoint removal is asynchronous. Closing
    /// the listener the instant SIGTERM arrives means requests are still being
    /// routed at a socket nobody is accepting on, which surfaces as a burst of
    /// 502s on every deploy. Setting `/ready` to 503 and then waiting this
    /// long gives the balancer time to notice. 0 disables the wait.
    pub shutdown_drain_delay_ms: u64,
    /// Rolling upgrade: hard cap on how long in-flight requests are given to
    /// finish after the listener closes.
    ///
    /// Without a cap, one stuck scan holds the process open until the
    /// orchestrator sends SIGKILL, which then drops every other in-flight
    /// request too. When the grace period expires the process exits anyway and
    /// says so in the log. 0 waits indefinitely.
    pub shutdown_grace_ms: u64,
    /// Readiness: require the yara-x rule corpus to be loaded before `/ready`
    /// reports ready.
    ///
    /// Off by default, because running on the built-in rule set is a
    /// legitimate configuration. Turn it on when a deployment must never take
    /// traffic with a weaker rule set than the one it was configured for.
    pub readiness_require_rules: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            // Loopback by default: the engine ships without authentication
            // or TLS, and a scanner that silently binds all interfaces on a
            // fresh clone is an open relay for scans. Operators opt into
            // wider binds together with ACL + TLS.
            http_addr: "127.0.0.1:8080".into(),
            icap_addr: "127.0.0.1:1344".into(),
            max_concurrency: 256,
            rate_limit_per_min: 0,
            shutdown_drain_delay_ms: 5000,
            shutdown_grace_ms: 30_000,
            readiness_require_rules: false,
        }
    }
}

impl ServerConfig {
    /// Check the listener and concurrency settings.
    ///
    /// Moved out of `Settings::validate` so each section owns its own rules.
    /// The messages are byte-for-byte what they were, so nothing that matches on
    /// them changes.
    pub fn validate(&self) -> Result<()> {
        // M6: both listeners binding the same address is a deployment mistake
        // that used to surface as a background "ICAP server exited" log while
        // the process kept serving HTTP only.
        if self.http_addr == self.icap_addr {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "server.http_addr and server.icap_addr must differ (both are {})",
                self.icap_addr
            )));
        }
        if self.max_concurrency == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "server.max_concurrency must be greater than 0"
            )));
        }
        Ok(())
    }
}

/// Live configuration reload, read from the `[reload]` table.
///
/// # Why this is conservative by default
///
/// A config file is how an operator changes policy. Applying an edited file to
/// a running gateway without restarting is genuinely useful — and it is also a
/// way to disable detection fleet-wide with one typo, at runtime, with no
/// deploy to roll back.
///
/// So three rules hold, and each is a deliberate narrowing rather than a
/// missing feature:
///
/// 1. **Off by default.** An edit to a config file on disk changes nothing
///    until an operator turns this on. Enabling it is a decision about who is
///    allowed to change this gateway's policy, not a convenience toggle.
///
/// 2. **A configuration that fails to load or validate is refused, and the
///    running one is kept.** Never a partial apply, never a revert to defaults.
///    The failure is logged at `ERROR` and counted, so "your edit was rejected"
///    is distinguishable from "nothing changed".
///
/// 3. **Only policy is reloaded.** Listener addresses, TLS material and log
///    destinations need a restart and are reported as ignored if they differ.
///    Silently half-applying an address change is how you end up with a process
///    whose config file and actual behaviour disagree.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ReloadConfig {
    /// Master switch. When false, config is read once at startup and SIGHUP is
    /// ignored (rules still hot-reload on their own schedule).
    pub enabled: bool,

    /// Re-read the config file when it changes on disk.
    ///
    /// Covers the case where the config comes from a mounted ConfigMap or a
    /// config-management tool, where nobody is going to send a signal.
    pub watch: bool,

    /// How often to stat the config files when `watch` is on.
    ///
    /// Stat polling rather than an inotify-style watch: config directories are
    /// small and change rarely, and polling behaves identically on every
    /// platform and on every kind of mount — including the network and
    /// container-overlay filesystems where inotify events famously do not fire.
    pub interval_secs: u64,
}

impl Default for ReloadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            watch: true,
            interval_secs: 5,
        }
    }
}

impl ReloadConfig {
    /// Check the settings that can be judged without touching the filesystem.
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.watch && self.interval_secs == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "reload.interval_secs must be greater than 0 when reload.enabled and reload.watch are true"
            )));
        }
        Ok(())
    }
}

impl ScanConfig {
    /// Check the detection thresholds and the payload limits.
    ///
    /// Moved out of `Settings::validate`; messages unchanged.
    pub fn validate(&self) -> Result<()> {
        // M4: thresholds are probabilities — an out-of-range value compiles,
        // validates, and then silently disarms the verdict (a block threshold
        // above 1.0 can never be reached). Tenant policies already validated
        // this; the global config did not.
        for (name, v) in [
            ("scan.suspect_threshold", self.suspect_threshold),
            ("scan.block_threshold", self.block_threshold),
            ("scan.ai_threshold", self.ai_threshold),
        ] {
            if !(0.0..=1.0).contains(&v) || v == 0.0 {
                return Err(crate::Error::Other(anyhow::anyhow!(
                    "{name} must be within (0.0, 1.0], got {v}"
                )));
            }
        }
        // M6: the rules hot-reload watcher defaults ON; a zero interval panics
        // inside the spawned task and the watcher silently dies.
        if self.rules_hot_reload && self.rules_reload_interval_secs == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.rules_reload_interval_secs must be > 0 when scan.rules_hot_reload is enabled"
            )));
        }
        if self.suspect_threshold > self.block_threshold {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.suspect_threshold ({}) must not exceed scan.block_threshold ({})",
                self.suspect_threshold,
                self.block_threshold
            )));
        }
        if self.max_body_bytes == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "scan.max_body_bytes must be greater than 0"
            )));
        }
        Ok(())
    }
}

/// Access control list (ACL) settings.
///
/// Controls who can access the HTTP API and ICAP listener. When disabled
/// (default), all connections are allowed — suitable for development.
/// Enable in production to restrict access.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AclConfig {
    /// Master switch. When disabled, all connections are allowed.
    pub enabled: bool,
    /// IP allowlist (CIDR notation). Empty = allow all IPs (when enabled).
    /// Examples: `["127.0.0.1/32", "10.0.0.0/8", "192.168.1.0/24"]`.
    pub allow_ips: Vec<String>,
    /// IP denylist (CIDR notation). Takes precedence over allowlist.
    /// Examples: `["0.0.0.0/32"]` (block all), `["10.0.0.1/32"]`.
    pub deny_ips: Vec<String>,
    /// API key for HTTP authentication. Empty = no key required.
    /// When set, HTTP requests must include `Authorization: Bearer <key>`.
    pub api_key: String,
    /// Require API key for all endpoints (including /health).
    /// When false (default), /health is always accessible.
    pub require_key_for_health: bool,
    /// Reverse proxies whose connections may be trusted to have prepended
    /// the real client address to `X-Forwarded-For` (CIDR notation, same
    /// form as `allow_ips`). Empty (the default) means the header is NEVER
    /// trusted: the socket peer address is the client, and a spoofed
    /// X-Forwarded-For cannot enter an allowlist or leave a denylist (P0-2).
    /// Deploy behind a proxy? Add its address here and the ACL evaluates the
    /// right-most untrusted hop in the chain.
    pub trusted_proxies: Vec<String>,
}

// `Default` is derived rather than hand-written: every field defaults to false
// or empty, so the derived impl is identical. Hand-writing it meant a new field
// would silently keep its old value here instead of its own default — which for
// an access-control struct is the wrong direction to drift.

/// Policy when the precheck stage itself encounters an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PrecheckErrorPolicy {
    /// Skip the precheck and let the engine decide. The engine still
    /// scans the payload. This is the default: a precheck that cannot reach a
    /// decision is not itself evidence of a threat, and the payload is still
    /// scanned by every later stage.
    #[default]
    Skip,
    /// Reject the payload outright. For deployments requiring strict
    /// fail-closed semantics.
    Reject,
}

/// Action taken when a payload is judged [`Verdict::Malicious`].
///
/// [`Verdict::Malicious`]: crate::pipeline::Verdict::Malicious
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ActionOnMalicious {
    /// Block the payload (default — fail-closed).
    #[default]
    Block,
    /// Quarantine the payload (record as malicious but allow routing to a
    /// quarantine sink rather than a hard block).
    Quarantine,
}

/// Scan pipeline behavior.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Hard payload size limit. Payloads exceeding it are rejected.
    pub max_body_bytes: usize,
    /// Run the precheck stage. When disabled, payloads go straight to parsing.
    pub precheck_enabled: bool,
    /// Precheck: reject payloads whose sniffed type contradicts the
    /// declared Content-Type.
    pub precheck_type_sniff: bool,
    /// Precheck: reject XML documents that declare DTD entities.
    pub precheck_bomb_guard: bool,
    /// Precheck: format allowlist. Empty means no restriction.
    /// Valid values: `xml`, `hl7`, `json`.
    pub precheck_allowed_types: Vec<String>,
    /// Precheck: per-precheck timeout budget (milliseconds). On timeout,
    /// remaining checks are skipped and the payload proceeds to the engine
    /// (not blocked). 0 means no timeout.
    pub precheck_timeout_ms: u64,
    /// Precheck: policy when the precheck itself errors.
    /// `skip` lets the engine decide; `reject` blocks outright.
    pub precheck_on_error: PrecheckErrorPolicy,
    /// Run the L1 rule engine.
    pub rules_enabled: bool,
    /// Compile the `imported/` third-party rule library alongside the
    /// curated rules (V1). ~6,000 community rules (APT/crime/exploit
    /// families) at a measurable scan-cost; incompatible files are SKIPPED
    /// individually (counted in the load log) — one broken upstream rule
    /// can never take the engine down. Off by default: deployments opt in
    /// after measuring the latency budget on their own traffic.
    pub rules_imported_enabled: bool,
    /// Whether imported/unknown-provenance rules run in OBSERVE mode
    /// (E4): their Critical severity is capped to Warn and the fusion
    /// contract prevents them from driving a block verdict. Setting
    /// this to `false` gives imported rules full blocking authority —
    /// a deliberate trust escalation that should be audited.
    pub imported_rules_observe: bool,
    /// Directory containing `*.yar` rule files, loaded by the yara-x backend.
    pub rules_dir: PathBuf,
    /// Enable IOC (hash) matching. When on, the payload's MD5/SHA-1/SHA-256 is
    /// checked against the loaded hash blocklist and a hit produces an
    /// `ioc.hash_match` finding.
    ///
    /// On by default. The hash corpus ships in the repository
    /// (`zephyr-scan-signatures/hashes`, ~3,000 digests) and `ioc_dir` already
    /// points at it, so leaving this off meant the default configuration
    /// carried a blocklist it never consulted. An exact digest match cannot
    /// false-positive, so enabling it costs nothing but the hash.
    pub ioc_enabled: bool,
    /// Directory containing IOC hash files (`md5.txt`, `sha1.txt`,
    /// `sha256.txt`), one hex digest per line.
    pub ioc_dir: PathBuf,
    /// Enable automatic hot-reload of YARA rules when files change.
    pub rules_hot_reload: bool,
    /// Polling interval for hot-reload check (seconds).
    pub rules_reload_interval_secs: u64,
    /// Per-scan time budget for the YARA engine (milliseconds). On expiry the
    /// scan is aborted and a `rules.scan_timeout` finding is raised — never a
    /// silent pass. 0 disables the timeout.
    pub rules_scan_timeout_ms: u64,
    /// Hard per-request deadline for the HTTP API (milliseconds). Requests
    /// exceeding it are aborted with 408. 0 disables the deadline.
    pub request_deadline_ms: u64,
    /// ICAP: maximum `Preview` size (bytes) advertised by OPTIONS and accepted
    /// from clients. A larger client-declared preview is clamped to this value.
    pub icap_preview_bytes: usize,
    /// Decode/normalization layer: enable multi-view re-scanning. When on, the
    /// payload is decoded (base64, hex, URL/percent) up to `decode_max_layers`
    /// deep and each decoded view is scanned independently, so an encoded
    /// threat is still matched.
    ///
    /// On by default. A single base64 pass hides a payload from every raw-byte
    /// rule, so leaving this off meant the default configuration was bypassable
    /// by encoding. Measured before changing it: against the committed corpus
    /// and a battery of realistic benign payloads — base64 of plain text,
    /// base64 of JSON, URL-encoded queries, hex digests, a long base64
    /// attachment, clinical XML and an HL7 message — enabling this produced
    /// zero new false positives, with detection unchanged at 7/7 and clean
    /// samples unchanged at 0/4 flagged. `decode_min_run` is what keeps ordinary
    /// short tokens from being decoded at all.
    pub decode_enabled: bool,
    /// MIME multipart expansion (stage 1.7): decode base64/quoted-printable
    /// email parts and scan them as first-class payloads (P2-2).
    pub mime_enabled: bool,
    /// Decode layer: maximum nesting depth of recursive decoding. A payload
    /// nested deeper than this is not decoded further (budget, not failure).
    pub decode_max_layers: usize,
    /// Decode layer: maximum cumulative decoded bytes across all layers and
    /// views. Bounds worst-case CPU/memory on decode bombs. The layer stops
    /// adding views once the budget is exhausted.
    pub decode_max_total_bytes: usize,
    /// Decode layer: minimum length of an encoded run (base64/hex) worth
    /// attempting to decode. Short runs are skipped to avoid false positives
    /// on ordinary content.
    pub decode_min_run: usize,
    /// Run the L2 AI analyzer. Requires a loaded model.
    pub ai_enabled: bool,
    /// The AI layer flags a payload when its malicious probability
    /// reaches or exceeds this value.
    pub ai_threshold: f32,
    /// Enable AI fast mode: statistical analysis instead of model inference.
    /// Useful for high-throughput or low-latency scenarios. Fast mode shares
    /// `heuristic_entropy_threshold` with L1.5 heuristic analysis, so both
    /// layers judge obfuscation by one consistent standard.
    pub ai_fast_mode: bool,
    /// Per-scan AI inference time budget (milliseconds). On expiry the remaining
    /// windows are skipped and an `ai.inference_timeout` Warn finding is raised
    /// — the AI layer degrades instead of hanging. 0 disables the budget.
    pub ai_inference_timeout_ms: u64,
    /// Drift monitoring: warn when the observed malicious-probability mean
    /// shifts more than this absolute delta from the configured
    /// `ai_threshold` reference. 0 disables drift monitoring.
    pub ai_drift_threshold_delta: f32,
    /// Accept operator feedback on scan outcomes (`POST /api/v1/feedback`).
    /// When false, submissions are rejected with `403` and nothing is stored,
    /// so a deployment can run without an in-memory feedback ring. Reading
    /// the summary endpoint stays available but reports an empty store.
    /// Default: true (the store is bounded to 1000 records and holds no
    /// payload bytes, so it is safe to leave on).
    pub feedback_enabled: bool,
    /// Persist feedback records to the report database (`feedback_records`
    /// table, reusing `cache.persistence`). When true, submissions are written
    /// through to durable storage and survive a restart, and the summary
    /// endpoint reads from the database; a write failure is reported to the
    /// caller (`503`) rather than silently dropped. When false (default) the
    /// bounded in-memory ring from [`crate::pipeline::feedback`] is used.
    /// Requires `cache.persistence` to be configured.
    pub feedback_persistence: bool,
    /// A payload is [`Verdict::Malicious`] at or above this score.
    ///
    /// [`Verdict::Malicious`]: crate::pipeline::Verdict::Malicious
    pub block_threshold: f32,
    /// A payload is [`Verdict::Suspicious`] at or above this score.
    ///
    /// [`Verdict::Suspicious`]: crate::pipeline::Verdict::Suspicious
    pub suspect_threshold: f32,
    /// Shadow mode: compute the verdict and action but never block — the scan
    /// is recorded as monitor-only. Used to evaluate policy changes safely
    /// before enforcement. Off by default (fail-closed when a threat is found).
    pub shadow_mode: bool,
    /// Rule-id exceptions: findings whose rule_id starts with any of these
    /// prefixes are suppressed (downgraded to Info) so a known false positive
    /// does not block. Exact prefix match against `finding.rule_id`.
    pub exception_rule_prefixes: Vec<String>,
    /// Early-verdict scan cap: the streaming early attempt scans at most
    /// this many bytes of the arrived buffer (`scan.stream_early_max_bytes`).
    /// "Early" means the head of the stream — where malicious headers and
    /// fast threats live; scanning the whole arrived buffer made the
    /// attempt a second full scan. The final scan stays authoritative over
    /// every byte.
    pub stream_early_max_bytes: usize,
    /// Policy version label (U3): recorded in status output and folded into
    /// the ICAP ISTag so proxy-side caches invalidate when policy changes.
    /// Free-form (e.g. "2026.12-3"); paired with the internal generation
    /// counter that rotates server-side cache keys on every reload.
    pub policy_version: String,
    /// Windowed-inference cap: how many 512-byte windows the L2 model
    /// scores per scan (`scan.ai_max_windows`). Each window strides 256
    /// bytes, so the default 2048 covers the first ~1 MiB of extracted
    /// text; the parser allows 4 MiB. Whatever the cap, text beyond it
    /// raises an `ai.coverage_truncated` warning — a partial judgment is
    /// never mistaken for a complete one.
    pub ai_max_windows: usize,
    /// Request-level expansion ceiling (O1): the total decompressed /
    /// decoded bytes permitted across ONE scan, including every nested
    /// archive level and decode view. Per-layer budgets compound otherwise;
    /// this is the ceiling that actually bounds a bomb.
    pub max_request_bytes: usize,
    /// Fail-closed escalation for stage errors and timeouts (S0/D1).
    ///
    /// ON by default: a `rules.scan_timeout`, `ai.inference_timeout`,
    /// `ai.model_missing` or `llm.*`/`sandbox.*` degradation finding
    /// escalates the whole scan to `Verdict::Error` (Block) — the strict
    /// reading of invariant 1: an engine that could not finish judging must
    /// not deliver the payload. This is the README's contract; setting it to
    /// false degrades stage errors to Monitor (findings stay visible), which
    /// some operators prefer behind a trusted, redundant upstream — measure
    /// with shadow_mode before choosing that.
    pub fail_closed_on_stage_error: bool,
    /// Tiered action ladder. The verdict maps to an action:
    /// - `clean` → `allow`
    /// - `suspicious` → `monitor`
    /// - `malicious` → `quarantine` if `action_malicious` is `quarantine`,
    ///   else `block`.
    pub action_malicious: ActionOnMalicious,
    /// ONNX model path, used when `ai_enabled` is true.
    pub model_path: PathBuf,
    /// Run heuristic analysis (L1.5). When disabled, only rule matching
    /// and AI inference are used.
    pub heuristic_enabled: bool,
    /// Heuristic: maximum allowed nesting depth. Exceeding it raises a flag.
    pub heuristic_max_depth: usize,
    /// Heuristic: maximum allowed node count. Exceeding it raises a flag.
    pub heuristic_max_nodes: usize,
    /// Heuristic: field value entropy threshold. Exceeding it raises a flag
    /// (high entropy = potentially encoded/obfuscated).
    pub heuristic_entropy_threshold: f64,
    /// Heuristic: maximum allowed field value length (bytes). Exceeding it
    /// raises a flag.
    pub heuristic_max_field_len: usize,
    /// Streaming: window size (KB) for the first verdict attempt.
    /// A verdict is attempted once enough data has arrived, without
    /// waiting for the complete file.
    pub stream_window_kb: usize,
    /// Streaming: whether to allow early verdicts.
    /// `true` (default): decide once enough data is available; on a hit,
    /// return immediately without waiting for the full file.
    /// `false`: always wait for the complete file to avoid missing
    /// threats in the tail.
    pub stream_early_verdict: bool,
    /// Enable binary file detection and analysis (PE/ELF/archives).
    pub binary_enabled: bool,
    /// Binary: allowed binary types. Empty means all types allowed.
    /// Valid values: `pe`, `elf`, `macho`, `zip`, `tar`, `gzip`, `7z`, `rar`.
    pub binary_allowed_types: Vec<String>,
    /// Binary: enable archive unpacking (ZIP/TAR/GZIP).
    pub binary_unpack_enabled: bool,
    /// Binary unpack: maximum recursion depth for nested archives.
    pub binary_unpack_max_depth: usize,
    /// Binary unpack: maximum total decompressed bytes across all entries.
    pub binary_unpack_max_total_bytes: usize,
    /// Binary unpack: maximum single entry size in bytes.
    pub binary_unpack_max_entry_bytes: usize,
    /// Binary unpack: maximum number of entries to process.
    pub binary_unpack_max_entries: usize,
    /// Binary unpack: maximum compression ratio (decompressed/compressed).
    /// Exceeding this indicates a decompression bomb.
    pub binary_unpack_max_compression_ratio: f64,
    /// Unpack RAR archives instead of rejecting them.
    ///
    /// **Requires the `rar-support` cargo feature at build time** — without it
    /// there is no RAR unpacker compiled in, and this setting has no effect: a
    /// RAR archive is detected and rejected, fail-closed, exactly as before.
    ///
    /// # Why this is a separate switch and not implied by the feature
    ///
    /// libunrar's C API opens archives **by file path** — `RAROpenArchiveDataEx`
    /// has only an `ArcName` field and there is no memory-based open. So
    /// unpacking a RAR means writing the submitted bytes to a temporary file,
    /// which the rest of this pipeline never does: ZIP, TAR, GZIP and 7z are all
    /// unpacked entirely in memory.
    ///
    /// Enabling the build feature makes that *possible*; this switch makes it
    /// *happen*. Splitting them means an operator who builds with
    /// `--features rar-support` for evaluation can still keep the never-touches-
    /// disk property in production by leaving this false, and an operator who
    /// wants RAR support has made an explicit decision to let untrusted bytes
    /// reach a temp file. Both halves are off by default.
    pub rar_unpack_enabled: bool,
    /// Directory for the temporary file RAR unpacking writes.
    ///
    /// Empty means the system temp directory. Set this to a directory on
    /// `tmpfs`/`noexec` where the payload never reaches persistent storage —
    /// the file is created with owner-only permissions and deleted as soon as
    /// the archive has been read, but pointing this at volatile storage removes
    /// the question entirely.
    pub rar_temp_dir: PathBuf,
    /// Binary: enable PE/ELF structural heuristics.
    pub binary_heuristic_enabled: bool,
    /// Binary heuristic: section entropy threshold for packing detection.
    pub binary_heuristic_section_entropy_threshold: f64,
    /// Binary heuristic: detect packed executables (high entropy, UPX, etc.).
    pub binary_heuristic_detect_packing: bool,
    /// Binary heuristic: detect suspicious import combinations.
    pub binary_heuristic_detect_suspicious_imports: bool,
    /// Binary heuristic: detect writable+executable sections.
    pub binary_heuristic_detect_rwx_sections: bool,
    /// Binary heuristic: detect overlay/appended data.
    pub binary_heuristic_detect_overlay: bool,
    /// Binary heuristic: detect VBA macros in Office documents.
    ///
    /// **Deprecated alias for [`ScanConfig::vba_enabled`], and no longer gated
    /// by `binary_heuristic_enabled`.** Kept so an existing configuration that
    /// sets it to false still disables macro detection — see `vba_enabled` for
    /// the full explanation of why this moved.
    pub binary_heuristic_detect_vba: bool,
    /// Binary heuristic: detect threats in PDF documents.
    ///
    /// **Deprecated alias for [`ScanConfig::pdf_enabled`], and no longer gated
    /// by `binary_heuristic_enabled`.** See `pdf_enabled`.
    pub binary_heuristic_detect_pdf: bool,
    /// Detect VBA macros in Office documents. Independent of
    /// `binary_heuristic_enabled`.
    ///
    /// # Why this exists separately
    ///
    /// Macro detection used to be gated on `binary_heuristic_enabled` as well
    /// as on its own switch:
    ///
    /// ```ignore
    /// if !cfg.binary_heuristic_enabled || !cfg.binary_heuristic_detect_vba { return; }
    /// ```
    ///
    /// So an operator who turned off PE/ELF structural analysis — a sensible,
    /// narrow decision — silently lost Office macro detection too, and PDF
    /// threat detection with it, with nothing said. The two are not related
    /// capabilities: `vba.rs` and `pdf.rs` are called as independent analyzers
    /// in the pipeline, not as sub-features of `binary_heuristic`. The config
    /// taxonomy and the module taxonomy disagreed, and the config won.
    ///
    /// This switch is now the master switch for macro detection, and it stands
    /// alone. `binary_heuristic_detect_vba` still disables it when set to
    /// false, so existing configurations keep their behaviour; what has changed
    /// is that `binary_heuristic_enabled = false` no longer does.
    pub vba_enabled: bool,
    /// Detect threats in PDF documents. Independent of
    /// `binary_heuristic_enabled`.
    ///
    /// See [`ScanConfig::vba_enabled`] — the same coupling applied here, and the
    /// same fix. `binary_heuristic_detect_pdf` still disables it when false.
    pub pdf_enabled: bool,
    /// PDF deep parsing: decompress `/FlateDecode` object streams and re-scan
    /// their content, so JavaScript / embedded files hidden inside a compressed
    /// stream are still detected. Disable to scan only the raw bytes.
    pub pdf_decompress_streams: bool,
    /// PDF deep parsing: maximum cumulative decompressed stream bytes, bounding
    /// CPU/memory against decompression bombs. 0 disables decompression.
    pub pdf_max_decompressed_bytes: usize,
    /// VBA deep parsing: decompress MS-OVBA compressed containers inside
    /// `vbaProject.bin` so macro code hidden by the VBA compressor is still
    /// detected. Disable to scan only the raw bytes.
    pub vba_decompress: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 32 * 1024 * 1024,
            precheck_enabled: true,
            precheck_type_sniff: true,
            precheck_bomb_guard: true,
            precheck_allowed_types: vec![],
            precheck_timeout_ms: 5000,
            precheck_on_error: PrecheckErrorPolicy::Skip,
            rules_enabled: true,
            rules_imported_enabled: false,
            imported_rules_observe: true,
            rules_dir: PathBuf::from("./zephyr-scan-signatures/yara"),
            ioc_enabled: true,
            ioc_dir: PathBuf::from("./zephyr-scan-signatures/hashes"),
            rules_hot_reload: true,
            rules_reload_interval_secs: 60,
            rules_scan_timeout_ms: crate::pipeline::rules::DEFAULT_SCAN_TIMEOUT_MS,
            request_deadline_ms: 30_000,
            icap_preview_bytes: 1024,
            decode_enabled: true,
            mime_enabled: true,
            decode_max_layers: 3,
            decode_max_total_bytes: 8 * 1024 * 1024,
            decode_min_run: 16,
            ai_enabled: false,
            ai_threshold: 0.5,
            ai_fast_mode: false,
            ai_inference_timeout_ms: 2000,
            ai_drift_threshold_delta: 0.25,
            feedback_enabled: true,
            feedback_persistence: false,
            fail_closed_on_stage_error: true,
            max_request_bytes: 128 * 1024 * 1024,
            ai_max_windows: 2048,
            policy_version: "1".to_string(),
            stream_early_max_bytes: 1024 * 1024,
            block_threshold: 0.8,
            suspect_threshold: 0.3,
            shadow_mode: false,
            exception_rule_prefixes: Vec::new(),
            action_malicious: ActionOnMalicious::Block,
            model_path: PathBuf::from("models/zephyrscan-v1.onnx"),
            heuristic_enabled: true,
            heuristic_max_depth: 20,
            heuristic_max_nodes: 100_000,
            heuristic_entropy_threshold: 4.8,
            heuristic_max_field_len: 4096,
            stream_window_kb: 64,
            stream_early_verdict: true,
            binary_enabled: true,
            binary_allowed_types: vec![],
            binary_unpack_enabled: true,
            binary_unpack_max_depth: 3,
            binary_unpack_max_total_bytes: 64 * 1024 * 1024,
            binary_unpack_max_entry_bytes: 16 * 1024 * 1024,
            binary_unpack_max_entries: 1000,
            rar_unpack_enabled: false,
            rar_temp_dir: PathBuf::new(),
            binary_unpack_max_compression_ratio: 100.0,
            binary_heuristic_enabled: true,
            binary_heuristic_section_entropy_threshold: 7.0,
            binary_heuristic_detect_packing: true,
            binary_heuristic_detect_suspicious_imports: true,
            binary_heuristic_detect_rwx_sections: true,
            binary_heuristic_detect_overlay: true,
            binary_heuristic_detect_vba: true,
            binary_heuristic_detect_pdf: true,
            vba_enabled: true,
            pdf_enabled: true,
            pdf_decompress_streams: true,
            pdf_max_decompressed_bytes: 16 * 1024 * 1024,
            vba_decompress: true,
        }
    }
}

/// LLM (L3) deep semantic analysis settings.
///
/// L3 is optional and slow (seconds). Used for zero-day threats and
/// social-engineering content that rule matching cannot catch.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LlmConfig {
    /// Enable L3 analysis. Off by default.
    pub enabled: bool,
    /// L3 over non-structured payloads (P3-3): when true, binary and
    /// unknown-format payloads are reduced to an extracted printable-string
    /// view and sent for LLM analysis too. OFF by default — sending
    /// binary-derived content to an external service is an explicit
    /// operator decision, not a default.
    pub analyze_binary: bool,
    /// OpenAI-compatible chat-completions endpoint.
    pub endpoint: String,
    /// API key. Prefer reading from `ZEPHYR_LLM__API_KEY`.
    pub api_key: String,
    /// Model name passed to the endpoint.
    pub model: String,
    /// Request timeout (seconds).
    pub timeout_secs: u64,
    /// Maximum characters of extracted text sent to the model.
    pub max_input_chars: usize,
    /// Prompt mode: builtin | custom | hybrid.
    pub prompt_mode: PromptMode,
    /// Prompt template name: document | binary | code.
    pub prompt_template: String,
    /// Path to custom prompt file (when prompt_mode = custom or hybrid).
    pub prompt_file: String,
    /// Additional prompt content to append to the base prompt.
    pub prompt_additions: String,
}

/// Async scan task channel hardening.
///
/// The `callback_url` of an async submission is caller-controlled and would
/// otherwise be an SSRF + report-exfiltration channel; these switches keep
/// it closed by default and allowlisted when open.
///
/// This section also carries where task **state** is stored — an operational
/// concern about the same subsystem, rather than a reason to add a second
/// config file whose settings could disagree with these.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AsyncTasksConfig {
    /// Allow task callbacks at all. Default false: a POST to a
    /// caller-chosen URL is not something a scanner should do unless the
    /// operator decided to run that channel.
    pub callback_enabled: bool,
    /// Host suffixes permitted for callbacks. Empty (with callbacks
    /// disabled) is the safe default; enabling callbacks requires a
    /// non-empty list.
    pub callback_allow_hosts: Vec<String>,
    /// HMAC-SHA256 key signing callback bodies
    /// (`X-ZephyrScan-Signature: hmac-sha256=<hex>`). Optional; when set,
    /// receivers can authenticate deliveries.
    pub callback_hmac_key: String,
    /// Where task state is kept: `memory` (default) or `redis`.
    ///
    /// `memory` is a map inside this process. Correct for a single instance;
    /// **wrong behind a load balancer with more than one replica**, where the
    /// submit lands on one replica and the poll lands on another and answers
    /// `404` for a task that exists — silently, because from the serving
    /// replica's point of view the id really is unknown. Task ids also do not
    /// survive a restart with this setting.
    ///
    /// `redis` makes task ids valid across every replica and across a restart.
    /// It reuses the `cache.redis` connection, so a deployment has one Redis
    /// configuration rather than two that can disagree.
    ///
    /// The default stays `memory` because a fresh clone must start without a
    /// Redis. The choice is reported by `/api/v1/status` rather than left to be
    /// discovered through a wave of 404s.
    pub store: crate::server::task_store::TaskStoreKind,
    /// How long a finished task is retained, in seconds.
    ///
    /// 300 (five minutes), which was the hard-coded value before this was
    /// configurable. With `store = "redis"` this becomes the key TTL, so
    /// finished tasks expire on their own instead of accumulating in Redis. 0
    /// is rejected — a task that expires the instant it finishes is
    /// indistinguishable from one that was lost.
    pub retention_secs: u64,
    /// Key prefix for task records, so several deployments can share one Redis.
    ///
    /// Empty means derive it from `cache.key_prefix`, giving
    /// `<prefix>:task:<id>` — visibly distinct from the scan-result cache in
    /// the same instance.
    pub key_prefix: String,
}

impl Default for AsyncTasksConfig {
    fn default() -> Self {
        Self {
            callback_enabled: false,
            callback_allow_hosts: Vec::new(),
            callback_hmac_key: String::new(),
            store: crate::server::task_store::TaskStoreKind::Memory,
            retention_secs: 300,
            key_prefix: String::new(),
        }
    }
}

impl AsyncTasksConfig {
    /// Check the settings that can be judged without touching the network.
    pub fn validate(&self) -> Result<()> {
        if self.retention_secs == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "async_tasks.retention_secs must be greater than 0; a task that expires the \
                 moment it finishes cannot be polled"
            )));
        }
        if self.retention_secs > 7 * 24 * 3600 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "async_tasks.retention_secs ({}) exceeds 7 days; task records hold verdicts for \
                 payloads and retaining them that long is rarely intended",
                self.retention_secs
            )));
        }
        Ok(())
    }

    /// The Redis key prefix to use, resolving "empty means derive from the
    /// cache prefix" in one place rather than at each use site.
    pub fn resolved_key_prefix(&self, cache_prefix: &str) -> String {
        if self.key_prefix.trim().is_empty() {
            cache_prefix.to_string()
        } else {
            self.key_prefix.trim().to_string()
        }
    }

    /// Retention as a [`std::time::Duration`].
    pub fn retention(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.retention_secs)
    }
}

/// Prompt mode for LLM analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptMode {
    /// Use built-in prompt template.
    #[default]
    Builtin,
    /// Use custom prompt from file.
    Custom,
    /// Combine built-in prompt with custom additions.
    Hybrid,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "https://api.openai.com/v1/chat/completions".into(),
            api_key: String::new(),
            model: "gpt-4o-mini".into(),
            timeout_secs: 30,
            max_input_chars: 8000,
            prompt_mode: PromptMode::Builtin,
            prompt_template: "document".into(),
            prompt_file: String::new(),
            prompt_additions: String::new(),
            analyze_binary: false,
        }
    }
}

/// Cache settings.
///
/// Two tiers: Redis (L1) and persistence (L2). Reads go L1 → L2,
/// with L2 hits backfilling L1. Writes fan out to both tiers.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CacheConfig {
    /// Master switch. When disabled, nothing is cached.
    pub enabled: bool,
    /// Key prefix, so multiple deployments can share one Redis.
    pub key_prefix: String,
    /// L1 — Redis.
    pub redis: RedisConfig,
    /// L2 — persistence store. `None` disables this tier.
    pub persistence: Option<PersistenceConfig>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key_prefix: "zephyr".into(),
            redis: RedisConfig::default(),
            persistence: None,
        }
    }
}

/// Redis (L1) settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RedisConfig {
    /// Redis connection string, e.g. `redis://127.0.0.1:6379`.
    pub url: String,
    /// Time-to-live for cache entries (seconds).
    pub ttl_secs: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379".into(),
            ttl_secs: 3600,
        }
    }
}

/// Persistence (L2) settings.
///
/// Only one backend type is active — MongoDB or a relational database.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PersistenceConfig {
    /// Backend type: `postgres`, `mysql`, or `mongodb`.
    #[serde(rename = "type")]
    pub backend_type: PersistenceType,
    /// Connection string.
    pub url: String,
    /// Table name (relational) or collection name (MongoDB).
    pub table: String,
    /// Time-to-live for entries (seconds). 0 means never expire.
    pub ttl_secs: u64,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            backend_type: PersistenceType::Postgres,
            url: String::new(),
            table: "scan_cache".into(),
            ttl_secs: 0,
        }
    }
}

/// Which persistence backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PersistenceType {
    Postgres,
    Mysql,
    Mongodb,
}

/// Log output destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogOutput {
    /// Output to stdout only. Recommended for container deployments.
    #[default]
    Stdout,
    /// Output to file only. Recommended for traditional deployments.
    File,
    /// Output to both stdout and file.
    Both,
}

/// Log rotation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationPolicy {
    /// Rotate daily.
    #[default]
    Daily,
    /// Rotate hourly.
    Hourly,
    /// Rotate by file size.
    Size,
}

/// Log file output settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LogFileConfig {
    /// Log file path. The directory is created automatically if missing.
    pub path: PathBuf,
    /// Enable log rotation. When disabled, logs append to a single file
    /// forever.
    pub rotation_enabled: bool,
    /// Rotation policy: `daily`, `hourly`, or `size`. Only effective when
    /// `rotation_enabled = true`.
    pub rotation: RotationPolicy,
    /// Per-file size limit for size-based rotation (MB). Only effective
    /// when `rotation = "size"`.
    pub max_size_mb: u64,
    /// Number of rotated log files to retain. The oldest are deleted when
    /// exceeded. 0 means unlimited.
    pub max_files: u32,
    /// Number of days to retain historical logs. 0 means unlimited.
    pub max_age_days: u32,
    /// Compress historical log files with gzip. Only effective when
    /// `rotation_enabled = true`.
    pub compress: bool,
}

impl Default for LogFileConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/log/zephyr-scan/zephyr-scan.log"),
            rotation_enabled: true,
            rotation: RotationPolicy::Daily,
            max_size_mb: 100,
            max_files: 30,
            max_age_days: 90,
            compress: true,
        }
    }
}

/// Logging settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `json` for structured output, `pretty` for local development.
    pub format: LogFormat,
    /// `tracing` env-filter directive, e.g. `info,zephyr_scan=debug`.
    pub level: String,
    /// Output destination: `stdout`, `file`, or `both`.
    pub output: LogOutput,
    /// File output settings. Ignored when `output` is `stdout`.
    pub file: LogFileConfig,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".into(),
            output: LogOutput::Stdout,
            file: LogFileConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

/// Report configuration.
///
/// Reporting records metadata for each scan (no payload content), and
/// supports querying via CLI and HTTP API. Requires a persistence store to
/// query historical data — reuses the `cache.persistence` connection.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ReportConfig {
    /// Whether to record scan metadata. Off by default.
    pub enabled: bool,
    /// Whether to expose the report HTTP API. Off by default.
    pub api_enabled: bool,
    /// Number of days to retain data. 0 means keep forever.
    pub retention_days: u32,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_enabled: false,
            retention_days: 90,
        }
    }
}

impl Settings {
    /// Load settings from an optional TOML file, then apply environment
    /// variable overrides.
    ///
    /// Supports an `include` key in the main config file to pull in
    /// external TOML files:
    ///
    /// ```toml
    /// # Pull in other config files (paths relative to the main config)
    /// include = ["redis.toml", "logging.toml"]
    /// ```
    ///
    /// Merge precedence (low to high):
    /// 1. Included files (in declaration order, later overrides earlier)
    /// 2. The main config file (overrides included files)
    /// 3. `ZEPHYR_*` environment variables (highest priority)
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut builder = ::config::Config::builder();

        if let Some(path) = path {
            // Load the main file first, then extract the include list.
            let include_paths = extract_includes(path)?;

            // Included files have lower precedence than the main file,
            // so add them first.
            for inc in &include_paths {
                let resolved = resolve_include_path(path, inc);
                // `required(false)` keeps a missing include non-fatal. That is
                // the right behaviour for an optional override file, but a
                // *declared* include that is absent must not be silent: the
                // `config` crate ignores it, so the whole section falls back to
                // built-in defaults with nothing anywhere to say so. A
                // misspelled `acl.toml`, or a ConfigMap volume that failed to
                // mount, then silently disables access control while the process
                // starts cleanly and reports ready.
                //
                // The warning cannot be logged from here — `Settings::load`
                // runs before any tracing subscriber is installed, so it would
                // be discarded. Callers report it after logging is up; see
                // `Settings::missing_includes`.
                builder = builder.add_source(::config::File::from(resolved).required(false));
            }

            // Main file overrides included files.
            builder = builder.add_source(::config::File::from(path).required(false));
        }

        builder = builder.add_source(
            ::config::Environment::with_prefix("ZEPHYR")
                .prefix_separator("_")
                .separator("__"),
        );

        let raw = builder.build()?;

        // Deserialize on top of defaults, so partial files still produce
        // a complete Settings. A malformed file is a hard error —
        // silently falling back to defaults in a security tool is dangerous.
        // `try_deserialize` consumes the Config, so clone it for the
        // missing-table checks below.
        let mut settings: Settings = raw.clone().try_deserialize()?;
        settings.apply_defaults_for_missing(&raw);
        settings.validate()?;
        Ok(settings)
    }

    /// Reject configurations that would produce meaningless behavior.
    /// Check the configuration.
    ///
    /// # Shape of this function
    ///
    /// This used to be 210 lines and held every section's rules inline. It is
    /// now a delegation chain: each section owns its own `validate()`, which is
    /// the shape `tls`, `async_tasks`, `reload` and the tenant policies already
    /// used. A new config section now brings its own validation with it instead
    /// of adding another block here, and each section's rules can be read where
    /// the settings are defined rather than three hundred lines away.
    ///
    /// Every error message is byte-for-byte what it was, so nothing that matches
    /// on them changes. `every_section_error_message_is_unchanged` pins each one.
    ///
    /// One deliberate consequence: the old function interleaved the scan and
    /// server checks, so a configuration with **several** simultaneous faults
    /// could report a different first error than it does now. Both are correct
    /// rejections and the reported message is still one of the real faults; a
    /// config with a single fault — the case every test and every operator hits
    /// — reports exactly what it always did.
    fn validate(&self) -> Result<()> {
        self.server.validate()?;
        self.scan.validate()?;
        // Inbound TLS. Only the checks that need no filesystem access live in
        // `TlsConfig::validate`; whether the certificate files actually exist
        // is enforced at listener startup, where failing is fatal. See that
        // function for why the existence check is deliberately not at load time.
        self.tls.validate()?;
        self.async_tasks.validate()?;
        self.reload.validate()?;
        self.siem.validate()?;
        self.slo.validate()?;
        self.tenancy.validate()?;
        self.rbac.validate()?;
        self.rules_dist.validate()?;
        self.model_dist.validate()?;
        Ok(())
    }

    /// The `config` crate replaces whole tables rather than merging them,
    /// so tables missing from the file are restored here from defaults.
    fn apply_defaults_for_missing(&mut self, raw: &::config::Config) {
        if raw.get_table("server").is_err() {
            self.server = ServerConfig::default();
        }
        if raw.get_table("scan").is_err() {
            self.scan = ScanConfig::default();
        }
        if raw.get_table("llm").is_err() {
            self.llm = LlmConfig::default();
        }
        if raw.get_table("cache").is_err() {
            self.cache = CacheConfig::default();
        }
        if raw.get_table("logging").is_err() {
            self.logging = LoggingConfig::default();
        }
        if raw.get_table("report").is_err() {
            self.report = ReportConfig::default();
        }
        if raw.get_table("acl").is_err() {
            self.acl = AclConfig::default();
        }
        if raw.get_table("cdr").is_err() {
            self.cdr = crate::pipeline::cdr::CdrConfig::default();
        }
        if raw.get_table("siem").is_err() {
            self.siem = crate::util::siem::SiemConfig::default();
        }
        if raw.get_table("slo").is_err() {
            self.slo = crate::util::slo::SloConfig::default();
        }
        if raw.get_table("rbac").is_err() {
            self.rbac = crate::rbac::RbacConfig::default();
        }
        if raw.get_table("tenancy").is_err() {
            self.tenancy = crate::tenant::TenantConfig::default();
        }
        if raw.get_table("rules_dist").is_err() {
            self.rules_dist = crate::pipeline::rule_dist::RuleDistConfig::default();
        }
        if raw.get_table("tls").is_err() {
            self.tls = crate::server::tls::TlsConfig::default();
        }
        if raw.get_table("reload").is_err() {
            self.reload = ReloadConfig::default();
        }
        // P3-5: the list had drifted from Settings — sandbox, model_dist
        // and async_tasks sections were missing, so a partial config that
        // omitted one of them kept the derived Default from the serde
        // blanket default rather than this explicit path. Both produce the
        // same values today, but the drift was invisible until they
        // disagree.
        if raw.get_table("sandbox").is_err() {
            self.sandbox = crate::pipeline::sandbox::SandboxConfig::default();
        }
        if raw.get_table("model_dist").is_err() {
            self.model_dist = crate::pipeline::model_dist::ModelDistConfig::default();
        }
        if raw.get_table("async_tasks").is_err() {
            self.async_tasks = AsyncTasksConfig::default();
        }
    }
}

/// An `include` entry that names a file which does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingInclude {
    /// The name as written in the config file's `include` list.
    pub include: String,
    /// Where it was looked for, after resolving relative to the main file.
    pub path: PathBuf,
}

impl Settings {
    /// List the `include` entries that name files which do not exist.
    ///
    /// A declared include that is absent is not an error — every section has a
    /// working default — but it silently reverts that section to defaults, and
    /// in a security tool that can mean access control is off when the operator
    /// believes it is on. Callers use this to warn *after* logging has been
    /// initialised, because anything logged from inside [`Settings::load`] is
    /// discarded: loading the config is what tells the process where to log.
    ///
    /// Returns an empty list when there is no config file, it cannot be read,
    /// or it declares no includes — none of which are worth warning about here.
    /// The absolute paths of every file a reload of `path` depends on.
    ///
    /// The main file plus each declared include, resolved relative to it.
    /// Returned so the config watcher can stat all of them — editing an
    /// included file is at least as common as editing the main one, and a
    /// watcher that only looked at the main file would miss it entirely.
    ///
    /// Includes that do not exist are still returned, so that a file appearing
    /// later is noticed.
    pub fn watched_includes(path: &Path) -> Vec<PathBuf> {
        let Ok(includes) = extract_includes(path) else {
            return Vec::new();
        };
        includes
            .into_iter()
            .map(|inc| resolve_include_path(path, &inc))
            .collect()
    }

    pub fn missing_includes(path: Option<&Path>) -> Vec<MissingInclude> {
        let Some(path) = path else {
            return Vec::new();
        };
        let Ok(includes) = extract_includes(path) else {
            return Vec::new();
        };
        includes
            .into_iter()
            .filter_map(|inc| {
                let resolved = resolve_include_path(path, &inc);
                if resolved.exists() {
                    None
                } else {
                    Some(MissingInclude {
                        include: inc,
                        path: resolved,
                    })
                }
            })
            .collect()
    }
}

/// Extract the `include` list from the main config file.
///
/// Returns an empty list if the file doesn't exist or fails to parse
/// (non-fatal — the main file may be missing).
fn extract_includes(path: &Path) -> Result<Vec<String>> {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Ok(vec![]),
    };

    let value: toml::Value = match content.parse() {
        Ok(v) => v,
        Err(e) => {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "failed to parse config file {}: {e}",
                path.display()
            )));
        }
    };

    let includes = value
        .get("include")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Ok(includes)
}

/// Resolve an include path to an absolute path.
///
/// Relative paths are resolved against the main config file's directory.
fn resolve_include_path(main_path: &Path, include: &str) -> PathBuf {
    let inc = Path::new(include);
    if inc.is_absolute() {
        inc.to_path_buf()
    } else {
        main_path.parent().unwrap_or(Path::new(".")).join(inc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every section's validation error message, pinned.
    ///
    /// `Settings::validate` used to hold all of these inline in one 210-line
    /// function; it is now a delegation chain, and each section owns its own
    /// rules. The refactor was supposed to change nothing observable, and this
    /// test is what makes that checkable rather than asserted: each fault is
    /// introduced on its own, and the exact message is compared.
    ///
    /// It also guards the future. A message that changes here is a message an
    /// operator's runbook, a test elsewhere, or a support answer may depend on.
    #[test]
    fn every_section_error_message_is_unchanged() {
        // (description, how to introduce exactly one fault, expected message)
        type Fault = (&'static str, fn(&mut Settings), &'static str);
        let faults: &[Fault] = &[
            (
                "threshold out of range",
                |s| s.scan.block_threshold = 1.5,
                "scan.block_threshold must be within (0.0, 1.0], got 1.5",
            ),
            (
                "suspect above block",
                |s| {
                    s.scan.suspect_threshold = 0.9;
                    s.scan.block_threshold = 0.5;
                },
                "scan.suspect_threshold (0.9) must not exceed scan.block_threshold (0.5)",
            ),
            (
                "zero body limit",
                |s| s.scan.max_body_bytes = 0,
                "scan.max_body_bytes must be greater than 0",
            ),
            (
                "listeners collide",
                |s| {
                    s.server.http_addr = "127.0.0.1:9000".into();
                    s.server.icap_addr = "127.0.0.1:9000".into();
                },
                "server.http_addr and server.icap_addr must differ (both are 127.0.0.1:9000)",
            ),
            (
                "zero concurrency",
                |s| s.server.max_concurrency = 0,
                "server.max_concurrency must be greater than 0",
            ),
            (
                "siem without an address",
                |s| {
                    s.siem.enabled = true;
                    s.siem.addr = "   ".into();
                },
                "siem.addr must be set when siem.enabled is true",
            ),
            (
                "slo with a zero window",
                |s| {
                    s.slo.enabled = true;
                    s.slo.window = 0;
                },
                "slo.window must be greater than 0 when slo.enabled is true",
            ),
            (
                "slo rate out of range",
                |s| {
                    s.slo.enabled = true;
                    s.slo.max_error_rate = 1.5;
                },
                "slo.max_error_rate (1.5) must be between 0.0 and 1.0",
            ),
            (
                "tenancy without a header",
                |s| {
                    s.tenancy.enabled = true;
                    s.tenancy.header = " ".into();
                },
                "tenancy.header must be set when tenancy.enabled is true",
            ),
            (
                "rbac with an empty key",
                |s| {
                    s.rbac.enabled = true;
                    s.rbac.keys = vec![crate::rbac::ApiKeyEntry {
                        key: String::new(),
                        role: crate::rbac::Role::Admin,
                        tenant: None,
                        note: String::new(),
                    }];
                },
                "rbac.keys contains an entry with an empty key",
            ),
            (
                "rule distribution without a signing key",
                |s| {
                    s.rules_dist.enabled = true;
                    s.rules_dist.signing_key = String::new();
                },
                "rules_dist.signing_key must be set when rules_dist.enabled is true \
                 (unsigned rule distribution is a detection-disablement channel)",
            ),
            (
                "model distribution without a signing key",
                |s| {
                    s.model_dist.enabled = true;
                    s.model_dist.signing_key = String::new();
                },
                "model_dist.signing_key must be set when model_dist.enabled is true \
                 (unsigned model distribution would let the source replace every AI verdict)",
            ),
            (
                "model name with a path separator",
                |s| {
                    // A signing key must be present too, or the earlier
                    // signing_key check fires first and this row would be
                    // pinning the wrong message.
                    s.model_dist.enabled = true;
                    s.model_dist.signing_key = "k".into();
                    s.model_dist.model_name = "dir/model.onnx".into();
                },
                "model_dist.model_name must be a plain file name",
            ),
        ];

        for (what, introduce, expected) in faults {
            let mut s = Settings::default();
            introduce(&mut s);
            let err = match s.validate() {
                Ok(()) => panic!("{what}: expected a validation error, got Ok"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains(expected),
                "{what}: message changed.\n  expected to contain: {expected}\n  got: {err}"
            );
        }
    }

    /// Positive: the defaults still validate, so the delegation chain reaches
    /// every section and none of them rejects a default.
    #[test]
    fn defaults_still_validate_through_the_delegation_chain() {
        let s = Settings::default();
        s.server.validate().expect("server defaults");
        s.scan.validate().expect("scan defaults");
        s.tls.validate().expect("tls defaults");
        s.async_tasks.validate().expect("async_tasks defaults");
        s.reload.validate().expect("reload defaults");
        s.siem.validate().expect("siem defaults");
        s.slo.validate().expect("slo defaults");
        s.tenancy.validate().expect("tenancy defaults");
        s.rbac.validate().expect("rbac defaults");
        s.rules_dist.validate().expect("rules_dist defaults");
        s.model_dist.validate().expect("model_dist defaults");
        s.validate().expect("and the whole configuration together");
    }

    #[test]
    fn defaults_are_valid() {
        let s = Settings::default();
        assert!(s.validate().is_ok());
        assert!(s.scan.rules_enabled);
        assert!(!s.scan.ai_enabled);
    }

    /// Positive: the model-engineering knobs ship with safe defaults —
    /// inference is budgeted, drift is monitored, feedback is accepted.
    #[test]
    fn ai_engineering_defaults_are_sane() {
        let s = Settings::default();
        assert_eq!(s.scan.ai_inference_timeout_ms, 2000);
        assert!((s.scan.ai_drift_threshold_delta - 0.25).abs() < f32::EPSILON);
        assert!(s.scan.feedback_enabled);
        // Persistence is opt-in: without cache.persistence configured the
        // bounded memory ring remains the default store.
        assert!(!s.scan.feedback_persistence);
    }

    /// Switch: feedback persistence can be enabled on its own — the switch
    /// must not make an otherwise-valid config unloadable (the handler
    /// degrades with a clear error when no database is reachable, it does not
    /// break boot).
    #[test]
    fn feedback_persistence_switch_is_representable() {
        let mut s = Settings::default();
        s.scan.feedback_persistence = true;
        assert!(s.validate().is_ok());
    }

    /// Switch: CDR is off by default — reconstruction changes the bytes a
    /// recipient receives, so it must be opted into explicitly.
    #[test]
    fn cdr_is_disabled_by_default() {
        let s = Settings::default();
        assert!(!s.cdr.enabled);
        assert!(s.cdr.max_bytes > 0);
        assert!(s.cdr.max_archive_entries > 0);
    }

    /// Positive: the shipped defaults actually use the detection capability the
    /// repository ships.
    ///
    /// The signature corpus and the hash blocklist are both committed and
    /// `rules_dir` / `ioc_dir` already point at them, so a default that left
    /// these off was carrying detection assets it never consulted. Turning them
    /// on was measured first — see
    /// `enabling_ioc_and_decode_adds_no_false_positives` — so this test pins
    /// both the switch and the reasoning.
    #[test]
    fn detection_layers_ship_enabled() {
        let s = Settings::default();
        assert!(s.scan.rules_enabled, "L1 signatures must be on by default");
        assert!(
            s.scan.heuristic_enabled,
            "L1.5 heuristics must be on by default"
        );
        assert!(
            s.scan.binary_enabled,
            "binary detection must be on by default"
        );
        assert!(s.scan.precheck_enabled, "precheck must be on by default");
        assert!(
            s.scan.ioc_enabled,
            "IOC matching must be on: the ~3,000-digest corpus is committed and ioc_dir points at it"
        );
        assert!(
            s.scan.decode_enabled,
            "the decode layer must be on: otherwise a single base64 pass bypasses every raw-byte rule"
        );
        assert!(s.scan.vba_decompress);
        assert!(s.scan.pdf_decompress_streams);
    }

    /// Switch: the layers that legitimately stay off by default, and why.
    ///
    /// These are not oversights. Each needs something the repository cannot
    /// supply — a trained model, a network service, or a policy decision that
    /// belongs to the operator.
    #[test]
    fn layers_needing_external_supply_stay_off() {
        let s = Settings::default();
        assert!(
            !s.scan.ai_enabled,
            "no trained model ships with the repository; enabling AI by default would mean scoring against a placeholder"
        );
        assert!(!s.llm.enabled, "L3 sends full payloads to a third party");
        assert!(!s.sandbox.enabled, "sandbox needs an external service");
        assert!(
            !s.scan.shadow_mode,
            "shadow mode would stop enforcement silently"
        );
        assert!(
            !s.cdr.enabled,
            "CDR rewrites the content a recipient receives"
        );
    }

    /// Switch: SIEM export is off by default — it ships scan metadata off-box.
    #[test]
    fn siem_is_disabled_by_default() {
        let s = Settings::default();
        assert!(!s.siem.enabled);
        assert!(!s.siem.addr.is_empty());
        assert!(s.siem.queue_capacity > 0);
    }

    /// Switch: SLO alerting is off by default and ships usable targets.
    #[test]
    fn slo_is_disabled_by_default_with_usable_targets() {
        let s = Settings::default();
        assert!(!s.slo.enabled);
        assert!(s.slo.latency_p99_ms > 0);
        assert!(s.slo.window > 0);
        assert!(s.slo.min_samples > 0);
    }

    /// Positive: the rolling-upgrade knobs ship with usable defaults — a drain
    /// delay long enough for a load balancer to notice, and a grace cap so one
    /// stuck scan cannot hold the process open until SIGKILL.
    #[test]
    fn rolling_upgrade_defaults_are_sane() {
        let s = Settings::default();
        assert_eq!(s.server.shutdown_drain_delay_ms, 5000);
        assert_eq!(s.server.shutdown_grace_ms, 30_000);
        assert!(
            s.server.shutdown_grace_ms > s.server.shutdown_drain_delay_ms,
            "grace must exceed the drain delay, or nothing is left to drain"
        );
        assert!(!s.server.readiness_require_rules);
    }

    /// Boundary: both shutdown knobs accept 0, meaning "no wait" and "wait
    /// indefinitely" respectively, and the config still validates.
    #[test]
    fn rolling_upgrade_knobs_accept_zero() {
        let mut s = Settings::default();
        s.server.shutdown_drain_delay_ms = 0;
        s.server.shutdown_grace_ms = 0;
        s.server.readiness_require_rules = true;
        assert!(s.validate().is_ok());
    }

    /// Switch: RBAC is off by default, so upgrading changes no behaviour.
    #[test]
    fn rbac_is_disabled_by_default() {
        let s = Settings::default();
        assert!(!s.rbac.enabled);
        assert!(s.rbac.keys.is_empty());
        assert!(!s.rbac.allow_anonymous);
    }

    /// Switch: tenancy is off by default, and crucially the tenant header is
    /// NOT trusted by default — otherwise any caller could pick the most
    /// permissive configured policy.
    #[test]
    fn tenancy_is_disabled_and_header_untrusted_by_default() {
        let s = Settings::default();
        assert!(!s.tenancy.enabled);
        assert!(
            !s.tenancy.trust_tenant_header,
            "the tenant header must never be trusted by default"
        );
        assert!(!s.tenancy.require_tenant);
    }

    /// Negative: a tenant policy with an incoherent threshold pair is
    /// rejected at load time.
    #[test]
    fn incoherent_tenant_policy_is_rejected() {
        let mut s = Settings::default();
        s.tenancy.enabled = true;
        s.tenancy.tenants.insert(
            "acme".to_string(),
            crate::tenant::TenantPolicy {
                suspect_threshold: Some(0.9),
                block_threshold: Some(0.5),
                ..Default::default()
            },
        );
        assert!(s.validate().is_err());
    }

    /// Negative: a registered RBAC key with an empty secret is rejected.
    #[test]
    fn empty_rbac_key_is_rejected() {
        let mut s = Settings::default();
        s.rbac.enabled = true;
        s.rbac.keys = vec![crate::rbac::ApiKeyEntry {
            key: String::new(),
            role: crate::rbac::Role::Admin,
            tenant: None,
            note: String::new(),
        }];
        assert!(s.validate().is_err());
    }

    /// Positive: a coherent tenancy configuration validates.
    #[test]
    fn valid_tenancy_config_passes() {
        let mut s = Settings::default();
        s.tenancy.enabled = true;
        s.tenancy.require_tenant = true;
        s.tenancy.trust_tenant_header = true;
        s.tenancy.tenants.insert(
            "acme".to_string(),
            crate::tenant::TenantPolicy {
                suspect_threshold: Some(0.3),
                block_threshold: Some(0.8),
                ..Default::default()
            },
        );
        assert!(s.validate().is_ok());
    }

    /// Boundary: CDR limits are representable at their smallest meaningful
    /// value and still validate.
    #[test]
    fn cdr_limits_accept_small_values() {
        let mut s = Settings::default();
        s.cdr.enabled = true;
        s.cdr.max_bytes = 1;
        s.cdr.max_archive_entries = 1;
        s.cdr.max_decompressed_bytes = 1;
        assert!(s.validate().is_ok());
    }

    /// Boundary: disabling the inference budget and drift monitoring is
    /// representable and still validates — both are opt-out-by-zero.
    #[test]
    fn ai_engineering_knobs_accept_disabled_values() {
        let mut s = Settings::default();
        s.scan.ai_inference_timeout_ms = 0;
        s.scan.ai_drift_threshold_delta = 0.0;
        s.scan.feedback_enabled = false;
        assert!(s.validate().is_ok());
    }

    /// Negative: enabling SIEM export without a collector address is rejected
    /// at load time rather than failing silently at runtime.
    #[test]
    fn siem_enabled_without_address_is_rejected() {
        let mut s = Settings::default();
        s.siem.enabled = true;
        s.siem.addr = String::new();
        assert!(s.validate().is_err());
    }

    /// Negative: an SLO rate outside 0.0–1.0 is rejected.
    #[test]
    fn slo_rate_out_of_range_is_rejected() {
        let mut s = Settings::default();
        s.slo.enabled = true;
        s.slo.max_error_rate = 1.5;
        assert!(s.validate().is_err());

        let mut s = Settings::default();
        s.slo.enabled = true;
        s.slo.max_block_rate = -0.1;
        assert!(s.validate().is_err());
    }

    /// Boundary: a zero-length SLO window is rejected when alerting is on.
    #[test]
    fn slo_zero_window_is_rejected() {
        let mut s = Settings::default();
        s.slo.enabled = true;
        s.slo.window = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    fn inverted_thresholds_are_rejected() {
        let mut s = Settings::default();
        s.scan.suspect_threshold = 0.9;
        s.scan.block_threshold = 0.5;
        assert!(s.validate().is_err());
    }

    #[test]
    fn zero_body_limit_is_rejected() {
        let mut s = Settings::default();
        s.scan.max_body_bytes = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    fn missing_file_falls_back_to_defaults() {
        let s = Settings::load(Some(Path::new("conf/does-not-exist.toml"))).unwrap();
        assert_eq!(s.scan.max_body_bytes, ScanConfig::default().max_body_bytes);
    }

    #[test]
    fn include_merges_external_config() {
        let dir = std::env::temp_dir().join("zephyr_include_test");
        std::fs::create_dir_all(&dir).unwrap();

        // Included file
        let inc_path = dir.join("inc.toml");
        std::fs::write(&inc_path, "[server]\nmax_concurrency = 128\n").unwrap();

        // Main file
        let main_path = dir.join("main.toml");
        std::fs::write(
            &main_path,
            "include = [\"inc.toml\"]\n[scan]\nmax_body_bytes = 1024\n",
        )
        .unwrap();

        let s = Settings::load(Some(&main_path)).unwrap();
        // Included file takes effect
        assert_eq!(s.server.max_concurrency, 128);
        // Main file takes effect
        assert_eq!(s.scan.max_body_bytes, 1024);
        // Unconfigured fields keep defaults
        assert!(s.scan.rules_enabled);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn main_file_overrides_included() {
        let dir = std::env::temp_dir().join("zephyr_include_override_test");
        std::fs::create_dir_all(&dir).unwrap();

        let inc_path = dir.join("inc.toml");
        std::fs::write(
            &inc_path,
            "[server]\nmax_concurrency = 128\nhttp_addr = \"0.0.0.0:9090\"\n",
        )
        .unwrap();

        let main_path = dir.join("main.toml");
        std::fs::write(
            &main_path,
            "include = [\"inc.toml\"]\n[server]\nmax_concurrency = 256\n",
        )
        .unwrap();

        let s = Settings::load(Some(&main_path)).unwrap();
        // Main file overrides included file
        assert_eq!(s.server.max_concurrency, 256);
        // Fields in included file not overridden by main still take effect
        assert_eq!(s.server.http_addr, "0.0.0.0:9090");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_include_relative_to_main() {
        let main = Path::new("/etc/zephyr/main.toml");
        let resolved = resolve_include_path(main, "redis.toml");
        assert_eq!(resolved, PathBuf::from("/etc/zephyr/redis.toml"));
    }

    #[test]
    fn resolve_include_absolute() {
        let main = Path::new("/etc/zephyr/main.toml");
        let resolved = resolve_include_path(main, "/etc/other/redis.toml");
        assert_eq!(resolved, PathBuf::from("/etc/other/redis.toml"));
    }

    // ─── Rule distribution ──────────────────────────────────────────────

    /// Switch: rule distribution is off by default — it replaces the active
    /// rule set fleet-wide, so it must be opted into deliberately.
    #[test]
    fn rules_dist_is_disabled_by_default() {
        let s = Settings::default();
        assert!(!s.rules_dist.enabled);
        assert!(
            !s.rules_dist.allow_downgrade,
            "replay protection must be on by default"
        );
        assert!(s.rules_dist.max_files > 0);
        assert!(s.rules_dist.max_total_bytes > 0);
        assert!(s.validate().is_ok());
    }

    /// Negative: distribution enabled with a zero poll interval is rejected
    /// rather than spinning in a tight loop.
    #[test]
    fn rules_dist_zero_interval_is_rejected() {
        let mut s = Settings::default();
        s.rules_dist.enabled = true;
        s.rules_dist.interval_secs = 0;
        assert!(s.validate().is_err());
    }

    /// Negative: plain http:// distribution without a signature is rejected.
    /// Rule distribution is a detection-disablement channel, so over
    /// plaintext HTTP the fleet's rules could otherwise be replaced in transit.
    #[test]
    fn rules_dist_plain_http_without_signature_is_rejected() {
        let mut s = Settings::default();
        s.rules_dist.enabled = true;
        s.rules_dist.source = crate::pipeline::rule_dist::RuleDistSource::Http;
        s.rules_dist.url = "http://rules.internal/bundle.tar.gz".into();
        s.rules_dist.require_signature = false;
        assert!(
            s.validate().is_err(),
            "plain http:// must require a signature"
        );
    }

    /// Positive: the same plain http:// URL is accepted once a signature is
    /// required and a key is configured.
    #[test]
    fn rules_dist_plain_http_with_signature_is_accepted() {
        let mut s = Settings::default();
        s.rules_dist.enabled = true;
        s.rules_dist.source = crate::pipeline::rule_dist::RuleDistSource::Http;
        s.rules_dist.url = "http://rules.internal/bundle.tar.gz".into();
        s.rules_dist.require_signature = true;
        s.rules_dist.signing_key = "k".into();
        assert!(s.validate().is_ok());
    }

    /// Negative: require_signature without a signing key could never succeed,
    /// so it is a configuration error rather than a runtime rejection loop.
    #[test]
    fn rules_dist_require_signature_without_key_is_rejected() {
        let mut s = Settings::default();
        s.rules_dist.enabled = true;
        s.rules_dist.require_signature = true;
        s.rules_dist.signing_key = String::new();
        assert!(s.validate().is_err());
    }

    /// Negative: an http source with a non-http URL is rejected up front.
    #[test]
    fn rules_dist_http_source_needs_http_url() {
        let mut s = Settings::default();
        s.rules_dist.enabled = true;
        s.rules_dist.source = crate::pipeline::rule_dist::RuleDistSource::Http;
        s.rules_dist.url = "ftp://rules.internal/bundle.tar.gz".into();
        assert!(s.validate().is_err());
    }

    /// Boundary: a disabled distribution section is never validated, so an
    /// unusable directory or URL does not block startup when it is off.
    #[test]
    fn rules_dist_disabled_is_not_validated() {
        let mut s = Settings::default();
        s.rules_dist.enabled = false;
        s.rules_dist.interval_secs = 0;
        s.rules_dist.require_signature = true; // with no key
        assert!(s.validate().is_ok());
    }

    // ─── Missing includes ───────────────────────────────────────────────

    /// Positive: includes that exist are not reported as missing.
    #[test]
    fn present_includes_are_not_reported_missing() {
        let dir = std::env::temp_dir().join("zephyr_inc_present");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.toml"), "[scan]\nmax_body_bytes = 4096\n").unwrap();
        let main = dir.join("main.toml");
        std::fs::write(&main, "include = [\"a.toml\"]\n").unwrap();

        assert!(Settings::missing_includes(Some(&main)).is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Positive: a declared include that does not exist IS reported, with the
    /// name as written and the path it was looked for at.
    #[test]
    fn absent_includes_are_reported() {
        let dir = std::env::temp_dir().join("zephyr_inc_absent");
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("main.toml");
        std::fs::write(&main, "include = [\"gone.toml\", \"also-gone.toml\"]\n").unwrap();

        let missing = Settings::missing_includes(Some(&main));
        assert_eq!(missing.len(), 2);
        assert_eq!(missing[0].include, "gone.toml");
        assert!(missing[0].path.ends_with("gone.toml"));
        assert_eq!(missing[1].include, "also-gone.toml");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Mixed: only the absent entries are reported, and the present ones are
    /// unaffected — the caller can warn precisely about what is wrong.
    #[test]
    fn only_absent_includes_are_reported() {
        let dir = std::env::temp_dir().join("zephyr_inc_mixed");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("real.toml"), "[scan]\nmax_body_bytes = 2048\n").unwrap();
        let main = dir.join("main.toml");
        std::fs::write(&main, "include = [\"real.toml\", \"ghost.toml\"]\n").unwrap();

        let missing = Settings::missing_includes(Some(&main));
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].include, "ghost.toml");

        // And the config still loads, using defaults for the missing section.
        let s = Settings::load(Some(&main)).unwrap();
        assert_eq!(s.scan.max_body_bytes, 2048);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Boundary: no config path, an unreadable file and a malformed file all
    /// yield an empty list rather than panicking — none of those is this
    /// function's job to complain about.
    #[test]
    fn missing_includes_is_empty_when_it_cannot_tell() {
        assert!(Settings::missing_includes(None).is_empty());
        assert!(Settings::missing_includes(Some(Path::new("conf/no-such-file.toml"))).is_empty());

        let dir = std::env::temp_dir().join("zephyr_inc_malformed");
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.toml");
        std::fs::write(&bad, "this is not = valid toml [[[\n").unwrap();
        assert!(Settings::missing_includes(Some(&bad)).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Refactor guard: the enum defaults are pinned.
    ///
    /// These five enums moved from hand-written `impl Default` to a derived
    /// `Default` with a `#[default]` variant. The two forms must produce the
    /// same value, and for `AclConfig` the stakes are higher still — a default
    /// that drifted to `enabled: true` would turn access control on for every
    /// deployment that relies on built-in defaults. Pinned here so any future
    /// change to a default is a deliberate, visible act.
    #[test]
    fn enum_defaults_are_pinned() {
        assert_eq!(PrecheckErrorPolicy::default(), PrecheckErrorPolicy::Skip);
        assert_eq!(PromptMode::default(), PromptMode::Builtin);
        assert_eq!(LogOutput::default(), LogOutput::Stdout);
        assert_eq!(RotationPolicy::default(), RotationPolicy::Daily);
        assert_eq!(ActionOnMalicious::default(), ActionOnMalicious::Block);
    }

    /// Refactor guard: the derived `AclConfig::default()` is the same as the
    /// hand-written one it replaced — access control off, no allowlist, no key.
    #[test]
    fn acl_default_is_still_fully_open_and_disabled() {
        let acl = AclConfig::default();
        assert!(!acl.enabled);
        assert!(acl.allow_ips.is_empty());
        assert!(acl.deny_ips.is_empty());
        assert!(acl.api_key.is_empty());
        assert!(!acl.require_key_for_health);
    }

    /// Boundary: a config file with no `include` key at all reports nothing.
    #[test]
    fn config_without_includes_reports_nothing_missing() {
        let dir = std::env::temp_dir().join("zephyr_inc_none");
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("main.toml");
        std::fs::write(&main, "[scan]\nmax_body_bytes = 8192\n").unwrap();

        assert!(Settings::missing_includes(Some(&main)).is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
