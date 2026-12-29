//! Rule-set distribution to cluster nodes.
//!
//! Every node in a cluster needs the same rules. Copying `*.yar` onto each
//! host by hand does not scale and, worse, gives you no way to tell whether
//! node 7 is still running last month's rule set. This module distributes
//! rules as a **verified bundle** and installs them through the same atomic
//! install/rollback machinery as a local hot reload.
//!
//! # The security problem this has to solve
//!
//! Rule distribution is a detection-disablement channel. Anyone who can write
//! to the distribution source can replace the fleet's rules with a set that
//! matches nothing, and every node will happily report `clean` from then on.
//! So three separate properties are enforced, and they are not the same
//! property:
//!
//! | Property | Mechanism | What it stops |
//! |---|---|---|
//! | **Integrity** | SHA-256 per file, listed in the manifest | A truncated or corrupted download becoming the active rule set |
//! | **Authenticity** | HMAC-SHA256 over the manifest, when `signing_key` is set | An attacker who can write to the distribution source |
//! | **Freshness** | Monotonic `sequence`, downgrade refused by default | A replay of an older, known-weak rule set |
//!
//! Per-file digests alone prove only that the files match the manifest sitting
//! beside them — an attacker who can rewrite the rules can rewrite the
//! manifest too. That is why the signature is a separate switch, and why
//! `require_signature` refuses an unsigned bundle outright rather than
//! accepting it with a warning.
//!
//! # Fail-closed behaviour
//!
//! A bundle that fails **any** check is rejected and the **currently loaded
//! rule set is kept unchanged**. There is no partial install and no "install
//! what verified". Distribution failing is an availability problem for rule
//! updates, never a reason to weaken detection that is already running.
//!
//! # Transports
//!
//! | Source | Use |
//! |---|---|
//! | `dir` | A shared or mounted directory — Kubernetes ConfigMap, NFS, a sidecar-written volume |
//! | `http` | An HTTP(S) endpoint, downloaded into a staging directory and then verified identically |
//!
//! Both converge on the same verification path, so an HTTP-sourced bundle is
//! checked exactly as strictly as a locally mounted one.
//!
//! # Bundle layout
//!
//! ```text
//! bundle/
//! ├── manifest.json     schema, sequence, version, per-file SHA-256, optional HMAC
//! ├── base.yar
//! └── webshells.yar
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pipeline::rules;

/// Manifest schema version this build understands.
pub const MANIFEST_SCHEMA: u32 = 1;

/// Manifest file name inside a bundle.
pub const MANIFEST_NAME: &str = "manifest.json";

/// Where bundles come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleDistSource {
    /// A local or mounted directory.
    #[default]
    Dir,
    /// An HTTP(S) endpoint serving a bundle as a `.tar.gz`.
    Http,
}

impl RuleDistSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleDistSource::Dir => "dir",
            RuleDistSource::Http => "http",
        }
    }
}

/// Rule distribution settings, loaded from the `[rules_dist]` config section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RuleDistConfig {
    /// Master switch. Off by default: distribution replaces the active rule
    /// set, so it must be an explicit decision.
    pub enabled: bool,
    pub source: RuleDistSource,
    /// Directory holding the bundle, for `source = "dir"`.
    pub dir: PathBuf,
    /// Bundle URL, for `source = "http"`.
    pub url: String,
    /// Directory an HTTP bundle is downloaded into before verification.
    pub staging_dir: PathBuf,
    /// Poll interval in seconds.
    pub interval_secs: u64,
    /// Shared HMAC-SHA256 key used to authenticate the manifest. Empty means
    /// bundles are unsigned.
    pub signing_key: String,
    /// Refuse a bundle that carries no valid signature.
    ///
    /// Only meaningful with a `signing_key`. Set it in production: without
    /// authenticity, anyone who can write to the distribution source can
    /// replace the fleet's rules with ones that match nothing.
    pub require_signature: bool,
    /// Accept a bundle whose `sequence` is lower than the installed one.
    ///
    /// Off by default. An ordered sequence is what makes replay detectable —
    /// without refusing downgrades, an attacker who can serve bundles can
    /// re-install a rule set whose gaps are already known.
    pub allow_downgrade: bool,
    /// Path of the persisted sequence watermark (replay protection across
    /// restarts; without it the counter lives only in process memory).
    pub watermark_file: PathBuf,
    /// Maximum rule files accepted in one bundle.
    pub max_files: usize,
    /// Maximum total bytes across the bundle's rule files.
    pub max_total_bytes: usize,
    /// Download timeout for the HTTP transport, in milliseconds.
    pub timeout_ms: u64,
}

impl Default for RuleDistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            source: RuleDistSource::Dir,
            dir: PathBuf::from("rules-dist"),
            url: String::new(),
            staging_dir: PathBuf::from("rules/.staged"),
            interval_secs: 300,
            signing_key: String::new(),
            require_signature: false,
            allow_downgrade: false,
            watermark_file: PathBuf::from(".rules-dist-watermark"),
            max_files: 1000,
            max_total_bytes: 64 * 1024 * 1024,
            timeout_ms: 10_000,
        }
    }
}

/// One file listed in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ManifestFile {
    /// File name relative to the bundle directory. Never a path.
    pub name: String,
    /// Lowercase hex SHA-256 of the file's contents.
    pub sha256: String,
    /// Size in bytes, as a cheap first check before hashing.
    pub bytes: u64,
}

/// The bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Manifest {
    /// Manifest schema this bundle was written against.
    pub schema: u32,
    /// Monotonic bundle counter. Higher is newer; used to refuse replays.
    pub sequence: u64,
    /// Content-derived rule-set version, for display and cross-node comparison.
    pub version: String,
    /// RFC 3339 creation timestamp, informational only.
    #[serde(default)]
    pub created_at: String,
    /// Rule files in the bundle.
    pub files: Vec<ManifestFile>,
    /// HMAC-SHA256 over [`Manifest::signing_payload`], lowercase hex.
    #[serde(default)]
    pub hmac_sha256: Option<String>,
}

impl RuleDistConfig {
    /// Check the rule distribution settings.
    ///
    /// Moved out of `Settings::validate`; messages unchanged. Rule distribution
    /// is a detection-disablement channel (see AGENTS.md): enabled distribution
    /// without authenticity lets whoever can write the source replace the
    /// fleet's rules with ones that match nothing, so a key is mandatory.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.signing_key.is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "rules_dist.signing_key must be set when rules_dist.enabled is true \
                 (unsigned rule distribution is a detection-disablement channel)"
            )));
        }
        if self.interval_secs == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "rules_dist.interval_secs must be greater than 0 when rules_dist.enabled is true"
            )));
        }
        if self.max_files == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "rules_dist.max_files must be greater than 0 when rules_dist.enabled is true"
            )));
        }
        if self.max_total_bytes == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "rules_dist.max_total_bytes must be greater than 0 when rules_dist.enabled is true"
            )));
        }
        match self.source {
            RuleDistSource::Dir => {
                if self.dir.as_os_str().is_empty() {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "rules_dist.dir must be set when rules_dist.source = \"dir\""
                    )));
                }
            }
            RuleDistSource::Http => {
                if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "rules_dist.url must be an http(s) URL when rules_dist.source = \"http\""
                    )));
                }
                // Over plaintext HTTP anyone on the path can replace the
                // fleet's rules, so a signature is mandatory there.
                if self.url.starts_with("http://") && !self.require_signature {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "rules_dist over plain http:// requires require_signature = true"
                    )));
                }
            }
        }
        if self.require_signature && self.signing_key.is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "rules_dist.require_signature is true but rules_dist.signing_key is empty"
            )));
        }
        Ok(())
    }
}

impl Manifest {
    /// The exact bytes covered by the signature.
    ///
    /// Deterministic by construction: fields in a fixed order, and the file
    /// list sorted by name. Two nodes verifying the same manifest therefore
    /// always compute the same payload, regardless of key ordering in the
    /// JSON they received.
    pub fn signing_payload(&self) -> String {
        let mut files: Vec<&ManifestFile> = self.files.iter().collect();
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = format!(
            "zephyrscan-rules-v{}\nsequence={}\nversion={}\n",
            self.schema, self.sequence, self.version
        );
        for f in files {
            out.push_str(&format!("{} {} {}\n", f.name, f.bytes, f.sha256));
        }
        out
    }

    /// Compute the HMAC-SHA256 of this manifest under `key`.
    pub fn compute_hmac(&self, key: &str) -> String {
        hmac_sha256_hex(key.as_bytes(), self.signing_payload().as_bytes())
    }
}

/// A bundle that passed every check.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub manifest: Manifest,
    pub dir: PathBuf,
    /// Absolute paths of the verified rule files, in manifest order.
    pub files: Vec<PathBuf>,
}

/// Why a bundle was rejected. Every variant leaves the running rule set alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectReason {
    /// The manifest is missing or unreadable.
    ManifestMissing,
    /// The manifest is not valid JSON, or the schema is unsupported.
    ManifestInvalid,
    /// The manifest lists no rule files.
    EmptyBundle,
    /// A listed file is missing from the bundle.
    FileMissing(String),
    /// A file's size does not match the manifest.
    SizeMismatch(String),
    /// A file's digest does not match the manifest.
    DigestMismatch(String),
    /// A manifest entry names a path rather than a file inside the bundle.
    UnsafeName(String),
    /// More files or bytes than the configured limits.
    LimitExceeded,
    /// No signature, when one is required.
    UnsignedBundle,
    /// The signature does not verify under the configured key.
    BadSignature,
    /// The bundle is older than the installed one, and downgrades are refused.
    Downgrade { offered: u64, installed: u64 },
    /// The rules failed to compile.
    CompileFailed,
    /// The download failed.
    FetchFailed,
}

impl RejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            RejectReason::ManifestMissing => "manifest_missing",
            RejectReason::ManifestInvalid => "manifest_invalid",
            RejectReason::EmptyBundle => "empty_bundle",
            RejectReason::FileMissing(_) => "file_missing",
            RejectReason::SizeMismatch(_) => "size_mismatch",
            RejectReason::DigestMismatch(_) => "digest_mismatch",
            RejectReason::UnsafeName(_) => "unsafe_name",
            RejectReason::LimitExceeded => "limit_exceeded",
            RejectReason::UnsignedBundle => "unsigned_bundle",
            RejectReason::BadSignature => "bad_signature",
            RejectReason::Downgrade { .. } => "downgrade_refused",
            RejectReason::CompileFailed => "compile_failed",
            RejectReason::FetchFailed => "fetch_failed",
        }
    }
}

/// Outcome of one distribution attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    /// A new rule set was installed.
    Installed {
        version: String,
        sequence: u64,
        rules: usize,
    },
    /// The bundle matches what is already installed; nothing was done.
    UpToDate { version: String, sequence: u64 },
    /// The bundle was rejected; the running rule set was kept unchanged.
    Rejected { reason: RejectReason },
}

impl SyncOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyncOutcome::Installed { .. } => "installed",
            SyncOutcome::UpToDate { .. } => "up_to_date",
            SyncOutcome::Rejected { .. } => "rejected",
        }
    }
}

// ---------------------------------------------------------------------------
// Counters and installed state
// ---------------------------------------------------------------------------

/// Distribution counters, exposed on `/metrics`.
#[derive(Default)]
pub struct RuleDistStats {
    pub installed: AtomicU64,
    pub up_to_date: AtomicU64,
    pub rejected: AtomicU64,
    pub fetch_failed: AtomicU64,
}

static STATS: OnceLock<RuleDistStats> = OnceLock::new();

/// Process-global distribution counters.
/// Hex-encode a digest (RustCrypto 0.11 dropped LowerHex on Output).
fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0xf) as usize] as char);
    }
    out
}

pub fn stats() -> &'static RuleDistStats {
    STATS.get_or_init(RuleDistStats::default)
}

/// Sequence number of the bundle currently installed by distribution.
static INSTALLED_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Sequence of the rule set distribution most recently installed (0 if none).
pub fn installed_sequence() -> u64 {
    INSTALLED_SEQUENCE.load(Ordering::SeqCst)
}

/// Read the persisted sequence watermark (0 when absent or unreadable — the
/// in-process counter still applies within a run).
fn watermark_sequence(cfg: &RuleDistConfig) -> u64 {
    std::fs::read_to_string(&cfg.watermark_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Persist the high-water mark so replay protection survives restarts.
/// Failure is logged loudly: a stale watermark weakens downgrade refusal,
/// which must be visible rather than silent.
fn persist_watermark(cfg: &RuleDistConfig, sequence: u64) {
    if let Some(parent) = cfg.watermark_file.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::error!(error = %e, "rules-dist watermark dir cannot be created");
            return;
        }
    }
    if let Err(e) = std::fs::write(&cfg.watermark_file, sequence.to_string()) {
        tracing::error!(error = %e, "rules-dist sequence watermark could not be persisted");
    }
}

/// Record an installed sequence. Exposed for tests and for startup paths that
/// install a bundle directly.
pub fn set_installed_sequence(sequence: u64) {
    INSTALLED_SEQUENCE.store(sequence, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Verify a bundle directory without installing anything.
///
/// Checks, in order: manifest present and well-formed, schema supported,
/// non-empty, limits, per-file name safety, size, digest, signature, and
/// freshness. The first failure is returned; nothing is installed.
pub fn verify_bundle(dir: &Path, cfg: &RuleDistConfig) -> Result<VerifiedBundle, RejectReason> {
    let manifest_path = dir.join(MANIFEST_NAME);
    let raw = std::fs::read_to_string(&manifest_path).map_err(|_| RejectReason::ManifestMissing)?;
    let manifest: Manifest =
        serde_json::from_str(&raw).map_err(|_| RejectReason::ManifestInvalid)?;

    if manifest.schema != MANIFEST_SCHEMA {
        return Err(RejectReason::ManifestInvalid);
    }
    if manifest.files.is_empty() {
        return Err(RejectReason::EmptyBundle);
    }
    if manifest.files.len() > cfg.max_files {
        return Err(RejectReason::LimitExceeded);
    }

    // Authenticity. Checked before the file digests so an unsigned bundle is
    // reported as unsigned rather than as some downstream mismatch.
    verify_signature(&manifest, cfg)?;

    let mut files = Vec::with_capacity(manifest.files.len());
    let mut total: u64 = 0;

    for entry in &manifest.files {
        // A manifest arrives from outside the process, so its names are
        // untrusted input: anything that could escape the bundle directory is
        // rejected outright rather than sanitised.
        if !is_safe_file_name(&entry.name) {
            return Err(RejectReason::UnsafeName(entry.name.clone()));
        }

        let path = dir.join(&entry.name);
        let meta =
            std::fs::metadata(&path).map_err(|_| RejectReason::FileMissing(entry.name.clone()))?;
        if !meta.is_file() {
            return Err(RejectReason::FileMissing(entry.name.clone()));
        }
        if meta.len() != entry.bytes {
            return Err(RejectReason::SizeMismatch(entry.name.clone()));
        }

        total = total.saturating_add(meta.len());
        if total > cfg.max_total_bytes as u64 {
            return Err(RejectReason::LimitExceeded);
        }

        let data =
            std::fs::read(&path).map_err(|_| RejectReason::FileMissing(entry.name.clone()))?;
        if !crate::acl::constant_time_eq(
            sha256_hex(&data).as_bytes(),
            entry.sha256.to_ascii_lowercase().as_bytes(),
        ) {
            return Err(RejectReason::DigestMismatch(entry.name.clone()));
        }

        files.push(path);
    }

    // Replay protection against the PERSISTED watermark (not just the
    // in-process counter): a restart must not make an old bundle
    // installable again.
    let installed = watermark_sequence(cfg).max(installed_sequence());
    if !cfg.allow_downgrade && manifest.sequence < installed {
        return Err(RejectReason::Downgrade {
            offered: manifest.sequence,
            installed,
        });
    }

    Ok(VerifiedBundle {
        manifest,
        dir: dir.to_path_buf(),
        files,
    })
}

/// Check the manifest signature against the configured policy.
fn verify_signature(manifest: &Manifest, cfg: &RuleDistConfig) -> Result<(), RejectReason> {
    match (&manifest.hmac_sha256, cfg.signing_key.is_empty()) {
        // A key is configured, so the bundle must carry a valid signature.
        (Some(offered), false) => {
            let expected = manifest.compute_hmac(&cfg.signing_key);
            if crate::acl::constant_time_eq(
                offered.to_ascii_lowercase().as_bytes(),
                expected.as_bytes(),
            ) {
                Ok(())
            } else {
                Err(RejectReason::BadSignature)
            }
        }
        // A key is configured but the bundle carries no signature.
        (None, false) => Err(RejectReason::UnsignedBundle),
        // No key configured: unsigned bundles are accepted unless explicitly
        // refused.
        (_, true) => {
            if cfg.require_signature {
                Err(RejectReason::UnsignedBundle)
            } else {
                Ok(())
            }
        }
    }
}

/// Whether a manifest entry names a plain file inside the bundle.
///
/// Rejects separators, parent traversal, absolute paths, drive letters and
/// control characters — the manifest is untrusted input, so this is a
/// boundary check rather than a formatting nicety.
fn is_safe_file_name(name: &str) -> bool {
    // The boundary rules are shared with the model channel — see
    // `dist_common`. They were implemented byte-for-byte identically in both
    // places, which meant a hardening applied to one and not the other would
    // open a traversal in exactly one channel, silently. Only the extension
    // policy is specific to rules.
    crate::pipeline::dist_common::is_safe_member(name, &["yar"])
}

/// SHA-256 of `data`, lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// HMAC-SHA256, lowercase hex. Implemented on top of `sha2` so no new
/// dependency is needed.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK: usize = 64;

    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex_lower(&outer.finalize())
}

// ---------------------------------------------------------------------------
// Publishing side
// ---------------------------------------------------------------------------

/// Build a manifest for every `*.yar` file in `dir`.
///
/// Used by whoever publishes a bundle, and by the tests. Files are sorted so
/// two runs over the same directory produce byte-identical manifests.
pub fn build_manifest(
    dir: &Path,
    sequence: u64,
    version: &str,
    signing_key: &str,
) -> std::io::Result<Manifest> {
    let mut entries: BTreeMap<String, ManifestFile> = BTreeMap::new();

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".yar") {
            continue;
        }
        let data = std::fs::read(&path)?;
        entries.insert(
            name.to_string(),
            ManifestFile {
                name: name.to_string(),
                sha256: sha256_hex(&data),
                bytes: data.len() as u64,
            },
        );
    }

    let manifest = Manifest {
        schema: MANIFEST_SCHEMA,
        sequence,
        version: version.to_string(),
        created_at: chrono::Utc::now().to_rfc3339(),
        files: entries.into_values().collect(),
        hmac_sha256: None,
    };

    let manifest = if signing_key.is_empty() {
        manifest
    } else {
        let mac = manifest.compute_hmac(signing_key);
        Manifest {
            hmac_sha256: Some(mac),
            ..manifest
        }
    };

    Ok(manifest)
}

/// Write a manifest into a bundle directory as pretty JSON.
pub fn write_manifest(dir: &Path, manifest: &Manifest) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(dir.join(MANIFEST_NAME), json)
}

// ---------------------------------------------------------------------------
// Sync
// ---------------------------------------------------------------------------

/// Verify the bundle in `dir` and install it if it is newer than what is
/// already running.
///
/// Every failure path leaves the active rule set untouched.
pub fn sync_from_dir(dir: &Path, cfg: &RuleDistConfig) -> SyncOutcome {
    let bundle = match verify_bundle(dir, cfg) {
        Ok(b) => b,
        Err(reason) => {
            stats().rejected.fetch_add(1, Ordering::Relaxed);
            tracing::error!(reason = reason.as_str(), dir = %dir.display(),
                "rule bundle rejected; keeping the running rule set");
            return SyncOutcome::Rejected { reason };
        }
    };

    let offered = bundle.manifest.sequence;
    // Replay protection reads the PERSISTED watermark, not just the
    // in-process counter: a restart must not make an old bundle installable
    // again.
    let installed = watermark_sequence(cfg).max(installed_sequence());

    // Freshness. A sequence below the installed one is a replay unless the
    // operator has explicitly allowed downgrades.
    if offered < installed && !cfg.allow_downgrade {
        stats().rejected.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            offered,
            installed,
            "rule bundle is older than the installed set; refusing (replay protection)"
        );
        return SyncOutcome::Rejected {
            reason: RejectReason::Downgrade { offered, installed },
        };
    }

    // Same sequence and same version: nothing to do. Checked before compiling,
    // so a steady state costs a manifest read rather than a full compile.
    if offered == installed {
        if let Some(current) = rules::global_version() {
            if current == bundle.manifest.version {
                stats().up_to_date.fetch_add(1, Ordering::Relaxed);
                return SyncOutcome::UpToDate {
                    version: current,
                    sequence: installed,
                };
            }
        }
    }

    // Compile into a new engine FIRST, from EXACTLY the verified manifest
    // list. If this fails, the running engine is untouched — a broken bundle
    // must never weaken detection. Compiling the bundle.files (not the
    // directory) closes the unsigned-extra-file hole: a `.yar` dropped into
    // the directory without being listed in the signed manifest could
    // otherwise reach the compiler past the signature.
    //
    // `Distributed` is passed EXPLICITLY here, and this is the only place that
    // should pass it. The label means "a signed distribution bundle (HMAC +
    // sequence watermark)", and this is the one path that has actually verified
    // those things — `verify_bundle` above checked the per-file digests, the
    // HMAC over the canonical manifest and the monotonic sequence before we got
    // here. Every other loader compiles rules that passed no such check, and
    // labelling them `Distributed` was how the default deployment came to
    // report its curated rules as having arrived through this channel.
    let engine = match rules::RuleEngine::from_file_list_tiered(
        bundle.files.clone(),
        rules::RuleProvenance::Distributed,
    ) {
        Ok(e) => e,
        Err(err) => {
            stats().rejected.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %err, "distributed rules failed to compile; keeping the running rule set");
            return SyncOutcome::Rejected {
                reason: RejectReason::CompileFailed,
            };
        }
    };

    let version = engine.version().to_string();
    let sequence = bundle.manifest.sequence;

    match rules::install_global_engine(engine) {
        Ok(count) => {
            set_installed_sequence(sequence);
            persist_watermark(cfg, sequence);
            stats().installed.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                rules = count,
                version = %version,
                sequence,
                "distributed rule set installed"
            );
            SyncOutcome::Installed {
                version,
                sequence,
                rules: count,
            }
        }
        Err(err) => {
            stats().rejected.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %err, "failed to install distributed rule set");
            SyncOutcome::Rejected {
                reason: RejectReason::CompileFailed,
            }
        }
    }
}

/// Fetch an HTTP bundle into the staging directory.
///
/// Downloads the archive, then unpacks it into `staging_dir`. Verification is
/// performed afterwards by [`sync_from_dir`], so a downloaded bundle is checked
/// exactly as strictly as a mounted one.
async fn fetch_http_bundle(cfg: &RuleDistConfig) -> Result<(), RejectReason> {
    if cfg.url.trim().is_empty() {
        return Err(RejectReason::FetchFailed);
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(cfg.timeout_ms.max(1)))
        .build()
        .map_err(|_| RejectReason::FetchFailed)?;

    let response = client
        .get(&cfg.url)
        .send()
        .await
        .map_err(|_| RejectReason::FetchFailed)?;
    if !response.status().is_success() {
        return Err(RejectReason::FetchFailed);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| RejectReason::FetchFailed)?;
    if bytes.len() > cfg.max_total_bytes {
        return Err(RejectReason::LimitExceeded);
    }

    // Start from a clean staging directory so a file removed from the bundle
    // cannot linger from a previous download and be picked up by the compiler.
    let staging = &cfg.staging_dir;
    if staging.exists() {
        std::fs::remove_dir_all(staging).map_err(|_| RejectReason::FetchFailed)?;
    }
    std::fs::create_dir_all(staging).map_err(|_| RejectReason::FetchFailed)?;

    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(&bytes[..]));
    let mut archive = tar::Archive::new(decoder);
    let mut unpacked = 0usize;

    for entry in archive.entries().map_err(|_| RejectReason::FetchFailed)? {
        let mut entry = entry.map_err(|_| RejectReason::FetchFailed)?;
        let path = entry
            .path()
            .map_err(|_| RejectReason::FetchFailed)?
            .into_owned();

        // Archive entry names come from the network: reject anything that
        // would land outside the staging directory.
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_bundle_member(&path, name) {
            return Err(RejectReason::UnsafeName(name.to_string()));
        }

        let dest = staging.join(name);
        let mut out = std::fs::File::create(&dest).map_err(|_| RejectReason::FetchFailed)?;
        std::io::copy(&mut entry, &mut out).map_err(|_| RejectReason::FetchFailed)?;
        unpacked += 1;
        if unpacked > cfg.max_files + 1 {
            return Err(RejectReason::LimitExceeded);
        }
    }

    Ok(())
}

/// Whether an archive member may be written into the staging directory.
fn is_safe_bundle_member(path: &Path, file_name: &str) -> bool {
    // Only flat members are accepted: `./x.yar`, `x.yar`, `./manifest.json`.
    let components = path.components().count();
    let flat = path.components().all(|c| {
        matches!(
            c,
            std::path::Component::CurDir | std::path::Component::Normal(_)
        )
    });
    if !flat || components > 2 {
        return false;
    }
    if file_name == MANIFEST_NAME {
        return true;
    }
    is_safe_file_name(file_name)
}

/// Run one distribution attempt against the configured source.
pub async fn sync_once(cfg: &RuleDistConfig) -> SyncOutcome {
    match cfg.source {
        RuleDistSource::Dir => sync_from_dir(&cfg.dir, cfg),
        RuleDistSource::Http => {
            if let Err(reason) = fetch_http_bundle(cfg).await {
                stats().fetch_failed.fetch_add(1, Ordering::Relaxed);
                stats().rejected.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    reason = reason.as_str(),
                    url = %cfg.url,
                    "rule bundle download failed; keeping the running rule set"
                );
                return SyncOutcome::Rejected { reason };
            }
            sync_from_dir(&cfg.staging_dir, cfg)
        }
    }
}

/// Start the background distribution task. Returns immediately.
pub fn start(cfg: RuleDistConfig) {
    if !cfg.enabled {
        return;
    }
    let interval = std::time::Duration::from_secs(cfg.interval_secs.max(1));

    tokio::spawn(async move {
        tracing::info!(
            source = cfg.source.as_str(),
            interval_secs = cfg.interval_secs,
            signed = !cfg.signing_key.is_empty(),
            require_signature = cfg.require_signature,
            allow_downgrade = cfg.allow_downgrade,
            "rule distribution started"
        );

        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let outcome = sync_once(&cfg).await;
            tracing::debug!(
                outcome = outcome.as_str(),
                "rule distribution pass complete"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary bundle directory with the given rule files.
    fn bundle_dir(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zephyr_ruledist_{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in files {
            std::fs::write(dir.join(name), body).unwrap();
        }
        dir
    }

    fn unsigned_cfg() -> RuleDistConfig {
        RuleDistConfig {
            enabled: true,
            ..Default::default()
        }
    }

    const RULE: &str = "rule zephyr_test_rule { strings: $a = \"needle\" condition: $a }";

    /// Build and write a valid manifest for a bundle directory.
    fn publish(dir: &Path, sequence: u64, key: &str) -> Manifest {
        let manifest = build_manifest(dir, sequence, "v-test", key).unwrap();
        write_manifest(dir, &manifest).unwrap();
        manifest
    }

    // ── R3: signed scope, persisted watermark ───────────────────────────

    /// Negative (R3): an unsigned `.yar` dropped into the bundle directory is
    /// never compiled — the engine is built from the signed manifest's file
    /// list, so a file that skipped the signature cannot reach the compiler.
    #[test]
    fn unsigned_extra_file_is_never_compiled() {
        let dir = bundle_dir("extra", &[("a.yar", RULE)]);
        publish(&dir, 5, "");
        // Not in the manifest, not signed.
        std::fs::write(
            dir.join("evil.yar"),
            "rule evil_disable_everything { condition: false }",
        )
        .unwrap();

        let cfg = unsigned_cfg();
        let bundle = verify_bundle(&dir, &cfg).expect("manifest itself is valid");
        let listed: Vec<String> = bundle
            .files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(listed, vec!["a.yar"], "only the signed manifest list");
    }

    /// Boundary (R3): the sequence watermark is PERSISTED, so a restart (a
    /// fresh in-process counter of 0) still refuses an older bundle.
    #[test]
    fn persisted_watermark_refuses_replay_after_restart() {
        let dir = bundle_dir("wm", &[("a.yar", RULE)]);
        publish(&dir, 10, "");
        let wm = std::env::temp_dir().join("zephyr_wm_test_marker");
        let _ = std::fs::remove_file(&wm);
        let cfg = RuleDistConfig {
            watermark_file: wm.clone(),
            ..unsigned_cfg()
        };
        assert!(verify_bundle(&dir, &cfg).is_ok());

        // Simulate "sequence 10 was installed in a previous process".
        std::fs::write(&wm, "10").unwrap();
        // Offer sequence 9: refused even though the in-process counter is 0.
        let dir9 = bundle_dir("wm9", &[("a.yar", RULE)]);
        publish(&dir9, 9, "");
        match verify_bundle(&dir9, &cfg) {
            Err(RejectReason::Downgrade { offered, installed }) => {
                assert_eq!((offered, installed), (9, 10));
            }
            other => panic!("expected downgrade rejection, got {other:?}"),
        }
        std::fs::remove_file(&wm).ok();
    }

    // ── Verification: happy path ────────────────────────────────────────

    /// Positive: a well-formed unsigned bundle verifies when no key is set.
    #[test]
    fn valid_bundle_verifies() {
        let dir = bundle_dir("valid", &[("a.yar", RULE)]);
        publish(&dir, 1, "");
        let bundle = verify_bundle(&dir, &unsigned_cfg()).expect("should verify");
        assert_eq!(bundle.manifest.sequence, 1);
        assert_eq!(bundle.files.len(), 1);
    }

    /// Positive: a correctly signed bundle verifies under the right key.
    #[test]
    fn signed_bundle_verifies_with_correct_key() {
        let dir = bundle_dir("signed", &[("a.yar", RULE)]);
        publish(&dir, 1, "s3cr3t");
        let cfg = RuleDistConfig {
            enabled: true,
            signing_key: "s3cr3t".into(),
            require_signature: true,
            ..Default::default()
        };
        assert!(verify_bundle(&dir, &cfg).is_ok());
    }

    // ── Verification: rejection paths ───────────────────────────────────

    /// Negative: a file whose bytes no longer match the manifest digest is
    /// rejected — this is the corruption guard.
    ///
    /// The replacement is deliberately the **same length** as the original, so
    /// the size check passes and the digest check is the one that fires. That
    /// matters: a same-length edit is what a targeted tamper looks like, and it
    /// proves the digest is actually being verified rather than the file merely
    /// being checked for truncation.
    #[test]
    fn tampered_file_is_rejected() {
        let dir = bundle_dir("tamper", &[("a.yar", RULE)]);
        publish(&dir, 1, "");

        // Same length, different bytes.
        let tampered = RULE.replace("needle", "needlX");
        assert_eq!(
            tampered.len(),
            RULE.len(),
            "the tamper fixture must preserve length to exercise the digest check"
        );
        assert_ne!(tampered, RULE);
        std::fs::write(dir.join("a.yar"), &tampered).unwrap();

        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::DigestMismatch("a.yar".to_string())
        );
    }

    /// Negative: a file whose length differs from the manifest is rejected too,
    /// by the cheaper size check that runs before hashing. Reported separately
    /// from a digest mismatch because it is a different failure with a different
    /// cause — truncation or a partial write, rather than altered content.
    #[test]
    fn truncated_file_is_rejected_by_the_size_check() {
        let dir = bundle_dir("trunc", &[("a.yar", RULE)]);
        publish(&dir, 1, "");

        std::fs::write(dir.join("a.yar"), &RULE[..RULE.len() / 2]).unwrap();

        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::SizeMismatch("a.yar".to_string())
        );
    }

    /// Negative: a signed bundle verified under the wrong key is rejected —
    /// this is the authenticity guard, which per-file digests cannot provide.
    #[test]
    fn signature_under_wrong_key_is_rejected() {
        let dir = bundle_dir("wrongkey", &[("a.yar", RULE)]);
        publish(&dir, 1, "s3cr3t");
        let cfg = RuleDistConfig {
            enabled: true,
            signing_key: "not-the-key".into(),
            ..Default::default()
        };
        assert_eq!(
            verify_bundle(&dir, &cfg).unwrap_err(),
            RejectReason::BadSignature
        );
    }

    /// Negative: an unsigned bundle is rejected when a key is configured.
    #[test]
    fn unsigned_bundle_is_rejected_when_key_configured() {
        let dir = bundle_dir("unsigned", &[("a.yar", RULE)]);
        publish(&dir, 1, "");
        let cfg = RuleDistConfig {
            enabled: true,
            signing_key: "s3cr3t".into(),
            ..Default::default()
        };
        assert_eq!(
            verify_bundle(&dir, &cfg).unwrap_err(),
            RejectReason::UnsignedBundle
        );
    }

    /// Negative: require_signature refuses an unsigned bundle even with no
    /// key configured — the fail-closed production setting.
    #[test]
    fn require_signature_refuses_unsigned_bundle() {
        let dir = bundle_dir("reqsig", &[("a.yar", RULE)]);
        publish(&dir, 1, "");
        let cfg = RuleDistConfig {
            enabled: true,
            require_signature: true,
            ..Default::default()
        };
        assert_eq!(
            verify_bundle(&dir, &cfg).unwrap_err(),
            RejectReason::UnsignedBundle
        );
    }

    /// Negative: a missing manifest is rejected rather than treated as an
    /// empty update.
    #[test]
    fn missing_manifest_is_rejected() {
        let dir = bundle_dir("nomanifest", &[("a.yar", RULE)]);
        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::ManifestMissing
        );
    }

    /// Boundary: a manifest with no rule files is rejected.
    #[test]
    fn empty_bundle_is_rejected() {
        let dir = bundle_dir("empty", &[("a.yar", RULE)]);
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA,
            sequence: 1,
            version: "v".into(),
            created_at: String::new(),
            files: vec![],
            hmac_sha256: None,
        };
        write_manifest(&dir, &manifest).unwrap();
        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::EmptyBundle
        );
    }

    /// Boundary: an unsupported schema is rejected rather than guessed at.
    #[test]
    fn unsupported_schema_is_rejected() {
        let dir = bundle_dir("schema", &[("a.yar", RULE)]);
        let mut manifest = build_manifest(&dir, 1, "v", "").unwrap();
        manifest.schema = 999;
        write_manifest(&dir, &manifest).unwrap();
        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::ManifestInvalid
        );
    }

    /// Negative: a listed file that is absent from the bundle is rejected.
    #[test]
    fn missing_listed_file_is_rejected() {
        let dir = bundle_dir("missingfile", &[("a.yar", RULE), ("b.yar", RULE)]);
        publish(&dir, 1, "");
        std::fs::remove_file(dir.join("b.yar")).unwrap();
        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::FileMissing("b.yar".to_string())
        );
    }

    /// Boundary: more files than the configured limit is rejected.
    #[test]
    fn file_count_limit_is_enforced() {
        let dir = bundle_dir("manyfiles", &[("a.yar", RULE), ("b.yar", RULE)]);
        publish(&dir, 1, "");
        let cfg = RuleDistConfig {
            enabled: true,
            max_files: 1,
            ..Default::default()
        };
        assert_eq!(
            verify_bundle(&dir, &cfg).unwrap_err(),
            RejectReason::LimitExceeded
        );
    }

    /// Boundary: a bundle larger than the byte limit is rejected.
    #[test]
    fn byte_limit_is_enforced() {
        let dir = bundle_dir("bigbytes", &[("a.yar", RULE)]);
        publish(&dir, 1, "");
        let cfg = RuleDistConfig {
            enabled: true,
            max_total_bytes: 4,
            ..Default::default()
        };
        assert_eq!(
            verify_bundle(&dir, &cfg).unwrap_err(),
            RejectReason::LimitExceeded
        );
    }

    // ── Path safety ─────────────────────────────────────────────────────

    /// Negative: a manifest entry that tries to escape the bundle directory is
    /// rejected outright — the manifest is untrusted input.
    #[test]
    fn unsafe_manifest_names_are_rejected() {
        for bad in [
            "../evil.yar",
            "sub/dir.yar",
            "..\\evil.yar",
            "C:evil.yar",
            "/etc/passwd",
            "rules.txt",
            "",
            "..",
        ] {
            assert!(!is_safe_file_name(bad), "should reject {bad:?}");
        }
        assert!(is_safe_file_name("base.yar"));
        assert!(is_safe_file_name("WebShells.YAR"));
    }

    /// Negative: an HTTP bundle member with a traversal path is refused.
    #[test]
    fn unsafe_archive_members_are_rejected() {
        assert!(!is_safe_bundle_member(
            Path::new("../../evil.yar"),
            "evil.yar"
        ));
        assert!(!is_safe_bundle_member(Path::new("a/b/c.yar"), "c.yar"));
        assert!(is_safe_bundle_member(Path::new("./base.yar"), "base.yar"));
        assert!(is_safe_bundle_member(
            Path::new("manifest.json"),
            "manifest.json"
        ));
    }

    // ── Freshness / replay ──────────────────────────────────────────────

    /// Negative: a bundle older than the installed one is refused by default,
    /// so a known-weak rule set cannot be replayed onto the fleet.
    #[test]
    fn downgrade_is_refused_by_default() {
        set_installed_sequence(10);
        let dir = bundle_dir("downgrade", &[("a.yar", RULE)]);
        publish(&dir, 5, "");
        match sync_from_dir(&dir, &unsigned_cfg()) {
            SyncOutcome::Rejected { reason } => assert_eq!(
                reason,
                RejectReason::Downgrade {
                    offered: 5,
                    installed: 10
                }
            ),
            other => panic!("expected downgrade rejection, got {other:?}"),
        }
        set_installed_sequence(0);
    }

    // ── Crypto primitives ───────────────────────────────────────────────

    /// Positive: HMAC-SHA256 matches the RFC 4231 test case 2, so the
    /// hand-rolled implementation is the real thing and not a lookalike.
    #[test]
    fn hmac_matches_rfc4231_vector() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// Boundary: a key longer than the hash block is hashed first, as the
    /// RFC specifies, rather than being truncated or panicking.
    #[test]
    fn hmac_handles_long_keys() {
        let long_key = vec![0xAAu8; 131];
        let mac = hmac_sha256_hex(&long_key, b"test");
        assert_eq!(mac.len(), 64, "must still produce a SHA-256-sized MAC");
        assert_ne!(mac, hmac_sha256_hex(&[0xAAu8; 64], b"test"));
    }

    /// Positive: the signing payload is deterministic and independent of the
    /// order files appear in the manifest.
    #[test]
    fn signing_payload_is_order_independent() {
        let a = Manifest {
            schema: 1,
            sequence: 7,
            version: "v".into(),
            created_at: String::new(),
            files: vec![
                ManifestFile {
                    name: "a.yar".into(),
                    sha256: "aa".into(),
                    bytes: 1,
                },
                ManifestFile {
                    name: "b.yar".into(),
                    sha256: "bb".into(),
                    bytes: 2,
                },
            ],
            hmac_sha256: None,
        };
        let mut b = a.clone();
        b.files.reverse();
        assert_eq!(a.signing_payload(), b.signing_payload());
        assert_eq!(a.compute_hmac("k"), b.compute_hmac("k"));
    }

    // ── Switch and helpers ──────────────────────────────────────────────

    /// Switch: distribution is off by default, since it replaces the active
    /// rule set.
    #[test]
    fn distribution_is_disabled_by_default() {
        let cfg = RuleDistConfig::default();
        assert!(!cfg.enabled);
        assert!(
            !cfg.allow_downgrade,
            "downgrades must be refused by default"
        );
        assert!(!cfg.require_signature);
    }

    /// Positive: reject reasons and outcomes have stable identifiers.
    #[test]
    fn identifiers_are_stable() {
        assert_eq!(RejectReason::BadSignature.as_str(), "bad_signature");
        assert_eq!(
            RejectReason::Downgrade {
                offered: 1,
                installed: 2
            }
            .as_str(),
            "downgrade_refused"
        );
        assert_eq!(
            SyncOutcome::UpToDate {
                version: "v".into(),
                sequence: 1
            }
            .as_str(),
            "up_to_date"
        );
    }

    /// Positive: publishing a bundle produces a manifest that then verifies —
    /// the two halves of the contract agree.
    #[test]
    fn published_manifest_round_trips() {
        let dir = bundle_dir("roundtrip", &[("a.yar", RULE), ("b.yar", RULE)]);
        let manifest = publish(&dir, 3, "k");
        assert_eq!(manifest.files.len(), 2);
        assert!(manifest.hmac_sha256.is_some(), "must be signed");
        let cfg = RuleDistConfig {
            enabled: true,
            signing_key: "k".into(),
            require_signature: true,
            ..Default::default()
        };
        let bundle = verify_bundle(&dir, &cfg).expect("round trip must verify");
        assert_eq!(bundle.manifest.sequence, 3);
    }

    /// Boundary: a directory with no rule files produces an empty manifest,
    /// which verification then rejects rather than installing nothing.
    #[test]
    fn empty_directory_produces_empty_manifest() {
        let dir = bundle_dir("emptydir", &[]);
        let manifest = build_manifest(&dir, 1, "v", "").unwrap();
        assert!(manifest.files.is_empty());
        write_manifest(&dir, &manifest).unwrap();
        assert_eq!(
            verify_bundle(&dir, &unsigned_cfg()).unwrap_err(),
            RejectReason::EmptyBundle
        );
    }

    /// Positive: digests are lowercase hex and stable for the same input.
    #[test]
    fn sha256_hex_is_stable() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(sha256_hex(b"abc"), sha256_hex(b"abc"));
        assert_ne!(sha256_hex(b"abc"), sha256_hex(b"abd"));
    }
}
