//! Model distribution — verified L2 model delivery (P2-9).
//!
//! Rules are distributed with SHA-256 digests, an HMAC-authenticated manifest
//! and replay protection ([`crate::pipeline::rule_dist`]). A model deserves
//! the same treatment: **whoever can replace the fleet's model can replace
//! every verdict the AI layer produces**, and a model that scores everything
//! benign is a detection-disablement channel exactly like an emptied rule
//! set. This module applies the rule-distribution trust scheme to model
//! artifacts:
//!
//! - `manifest.json` lists the bundle's files with per-file SHA-256 and
//!   sizes; the manifest carries an HMAC-SHA256 over a canonical payload
//!   (same scheme as rule bundles — see `rule_dist::Manifest`'s format).
//! - `require_signature` (on by default when a key is set, and enforced
//!   whenever `enabled = true`) refuses unsigned bundles.
//! - `sequence` is a monotonic counter. The high-water mark is **persisted**
//!   next to the installed model, so a restart does not reset replay
//!   protection (the in-process watermark alone would).
//! - Installation validates the new model by **loading it into a fresh
//!   `Analyzer` before swapping the global** — a model that cannot load
//!   leaves the running one untouched. The swap itself is a single `Arc`
//!   write; no scan ever sees a half-applied model.
//!
//! # Flow
//!
//! ```text
//! poll -> fetch (http) or read (dir) -> verify manifest + digests + HMAC
//!      -> sequence watermark check -> load into a fresh Analyzer
//!      -> atomic file install -> swap the global analyzer
//! ```
//!
//! A bundle rejected at any step changes nothing.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::pipeline::rule_dist::{hmac_sha256_hex, sha256_hex};
use crate::Result;

/// Manifest file name inside a model bundle (same as rule bundles).
pub const MANIFEST_NAME: &str = "manifest.json";

/// Manifest schema understood by this implementation.
pub const MANIFEST_SCHEMA: u32 = 1;

/// Where the installed-sequence watermark lives, relative to the install
/// directory. Persisted so replay protection survives restarts.
pub const WATERMARK_NAME: &str = ".model-dist-watermark";

/// File types a model bundle may contain. The model itself plus its metrics
/// sidecar; nothing else — a bundle is not a generic file drop.
const ALLOWED_EXTENSIONS: [&str; 2] = ["onnx", "json"];

/// Where models come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelDistSource {
    /// A directory on disk (mounted share, sidecar sync).
    Dir,
    /// An HTTP(S) URL serving a gzipped tar of the bundle.
    Http,
}

impl ModelDistSource {
    /// Stable lowercase name for logs and status output.
    pub fn as_str(&self) -> &'static str {
        match self {
            ModelDistSource::Dir => "dir",
            ModelDistSource::Http => "http",
        }
    }
}

/// Model distribution configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelDistConfig {
    /// Master switch. Off by default: replacing the deployed model replaces
    /// what every AI verdict is computed from.
    pub enabled: bool,
    pub source: ModelDistSource,
    /// Directory holding the bundle, for `source = "dir"`.
    pub dir: PathBuf,
    /// Bundle URL, for `source = "http"`.
    pub url: String,
    /// Directory an HTTP bundle is downloaded into before verification.
    pub staging_dir: PathBuf,
    /// Directory the verified model is installed into (the live model path
    /// is `<install_dir>/<model_name>`).
    pub install_dir: PathBuf,
    /// File name of the model inside the bundle and after install.
    pub model_name: String,
    /// Poll interval in seconds.
    pub interval_secs: u64,
    /// Shared HMAC-SHA256 key used to authenticate the manifest.
    pub signing_key: String,
    /// Refuse a bundle that carries no valid signature. Enforced
    /// automatically when `enabled = true` — model distribution without
    /// authenticity is a detection-disablement channel.
    pub require_signature: bool,
    /// Accept a bundle whose `sequence` is lower than the installed one.
    /// Off by default; replays are how stale-gap models come back.
    pub allow_downgrade: bool,
    /// Maximum total bytes across the bundle's files.
    pub max_total_bytes: u64,
    /// HTTP fetch timeout.
    pub timeout_ms: u64,
}

impl Default for ModelDistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            source: ModelDistSource::Dir,
            dir: PathBuf::from("./model-dist"),
            url: String::new(),
            staging_dir: PathBuf::from("./model-dist-staging"),
            install_dir: PathBuf::from("./models"),
            model_name: String::from("zephyrscan-v1.onnx"),
            interval_secs: 300,
            signing_key: String::new(),
            require_signature: true,
            allow_downgrade: false,
            max_total_bytes: 128 * 1024 * 1024,
            timeout_ms: 30_000,
        }
    }
}

impl ModelDistConfig {
    /// Check the model distribution settings.
    ///
    /// Moved out of `Settings::validate`; messages unchanged. A model without
    /// authenticity is a detection-disablement channel: whoever can write the
    /// source can ship a model that scores everything benign, so enabled
    /// distribution requires a signing key.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.interval_secs == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "model_dist.interval_secs must be greater than 0 when model_dist.enabled is true"
            )));
        }
        if self.max_total_bytes == 0 {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "model_dist.max_total_bytes must be greater than 0 when model_dist.enabled is true"
            )));
        }
        if self.signing_key.is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "model_dist.signing_key must be set when model_dist.enabled is true \
                 (unsigned model distribution would let the source replace every AI verdict)"
            )));
        }
        if self.model_name.is_empty() || self.model_name.contains('/') {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "model_dist.model_name must be a plain file name"
            )));
        }
        match self.source {
            ModelDistSource::Dir => {
                if self.dir.as_os_str().is_empty() {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "model_dist.dir must be set when model_dist.source = \"dir\""
                    )));
                }
            }
            ModelDistSource::Http => {
                if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "model_dist.url must be an http(s) URL when model_dist.source = \"http\""
                    )));
                }
            }
        }
        Ok(())
    }
}

/// One file listed in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelManifestFile {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

/// The bundle manifest. Field-for-field compatible with the rule bundle
/// manifest so tooling (and the signing payload format) is shared.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelManifest {
    pub schema: u32,
    /// Monotonic bundle counter; higher is newer.
    pub sequence: u64,
    /// Content-derived version label, informational.
    pub version: String,
    #[serde(default)]
    pub created_at: String,
    pub files: Vec<ModelManifestFile>,
    #[serde(default)]
    pub hmac_sha256: Option<String>,
}

impl ModelManifest {
    /// The exact bytes covered by the signature — same canonical layout as
    /// rule bundles (`rule_dist::Manifest::signing_payload`), with the
    /// domain tag distinguishing the two.
    pub fn signing_payload(&self) -> String {
        let mut files: Vec<&ModelManifestFile> = self.files.iter().collect();
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = format!(
            "zephyrscan-model-v{}\nsequence={}\nversion={}\n",
            self.schema, self.sequence, self.version
        );
        for f in files {
            out.push_str(&format!("{} {} {}\n", f.name, f.bytes, f.sha256));
        }
        out
    }

    pub fn compute_hmac(&self, key: &str) -> String {
        hmac_sha256_hex(key.as_bytes(), self.signing_payload().as_bytes())
    }
}

/// Why a model bundle was rejected. Every variant leaves the running model
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelRejectReason {
    ManifestMissing,
    ManifestInvalid,
    EmptyBundle,
    UnsafeName(String),
    FileMissing(String),
    SizeMismatch(String),
    DigestMismatch(String),
    LimitExceeded,
    BadSignature,
    UnsignedBundle,
    Replay(u64, u64),
    NoModel,
    LoadFailed,
    InstallFailed,
}

impl ModelRejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            ModelRejectReason::ManifestMissing => "manifest_missing",
            ModelRejectReason::ManifestInvalid => "manifest_invalid",
            ModelRejectReason::EmptyBundle => "empty_bundle",
            ModelRejectReason::UnsafeName(_) => "unsafe_name",
            ModelRejectReason::FileMissing(_) => "file_missing",
            ModelRejectReason::SizeMismatch(_) => "size_mismatch",
            ModelRejectReason::DigestMismatch(_) => "digest_mismatch",
            ModelRejectReason::LimitExceeded => "limit_exceeded",
            ModelRejectReason::BadSignature => "bad_signature",
            ModelRejectReason::UnsignedBundle => "unsigned_bundle",
            ModelRejectReason::Replay(_, _) => "replay",
            ModelRejectReason::NoModel => "no_model",
            ModelRejectReason::LoadFailed => "load_failed",
            ModelRejectReason::InstallFailed => "install_failed",
        }
    }
}

/// A bundle that passed verification.
#[derive(Debug, Clone)]
pub struct VerifiedModelBundle {
    pub manifest: ModelManifest,
    pub dir: PathBuf,
    pub files: Vec<PathBuf>,
}

/// Process-global counter of installed model sequence.
static INSTALLED_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Sequence of the installed model bundle (0 before the first install).
pub fn installed_sequence() -> u64 {
    INSTALLED_SEQUENCE.load(Ordering::SeqCst)
}

/// Read the persisted watermark (survives restarts); 0 when absent.
fn read_watermark(path: &Path) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn write_watermark(path: &Path, sequence: u64) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, sequence.to_string())?;
    Ok(())
}

/// Whether a manifest entry names a plain model-bundle file.
///
/// Same boundary rules as the rule bundle check: no separators, no
/// traversal, no absolute paths, no control characters — plus an extension
/// allowlist, because a model bundle may only carry model artifacts.
fn is_safe_model_file_name(name: &str) -> bool {
    // The boundary rules are shared with the rule channel — see `dist_common`.
    // This function and `rule_dist::is_safe_file_name` were byte-for-byte
    // identical apart from the extension test. Only the extension policy below
    // is specific to models.
    crate::pipeline::dist_common::is_safe_member(name, &ALLOWED_EXTENSIONS)
}

/// Verify a model bundle directory against the configured policy.
///
/// Checks, in order: manifest present and parseable, schema, non-empty,
/// signature, per-file size + SHA-256, total budget, and the replay
/// watermark. Digest comparison is constant-time.
pub fn verify_bundle(
    dir: &Path,
    cfg: &ModelDistConfig,
) -> std::result::Result<VerifiedModelBundle, ModelRejectReason> {
    let raw = std::fs::read_to_string(dir.join(MANIFEST_NAME))
        .map_err(|_| ModelRejectReason::ManifestMissing)?;
    let manifest: ModelManifest =
        serde_json::from_str(&raw).map_err(|_| ModelRejectReason::ManifestInvalid)?;

    if manifest.schema != MANIFEST_SCHEMA {
        return Err(ModelRejectReason::ManifestInvalid);
    }
    if manifest.files.is_empty() {
        return Err(ModelRejectReason::EmptyBundle);
    }

    // Authenticity first: an unsigned bundle is reported as unsigned, not as
    // some downstream digest mismatch. Model distribution without
    // authenticity is a detection-disablement channel, so `enabled` implies
    // `require_signature`.
    let require_sig = cfg.require_signature || cfg.enabled;
    match (&manifest.hmac_sha256, cfg.signing_key.is_empty()) {
        (Some(offered), false) => {
            let expected = manifest.compute_hmac(&cfg.signing_key);
            if !crate::acl::constant_time_eq(
                offered.to_ascii_lowercase().as_bytes(),
                expected.as_bytes(),
            ) {
                return Err(ModelRejectReason::BadSignature);
            }
        }
        (None, false) => return Err(ModelRejectReason::UnsignedBundle),
        (_, true) => {
            if require_sig {
                return Err(ModelRejectReason::UnsignedBundle);
            }
        }
    }

    let mut files = Vec::with_capacity(manifest.files.len());
    let mut total: u64 = 0;

    for entry in &manifest.files {
        if !is_safe_model_file_name(&entry.name) {
            return Err(ModelRejectReason::UnsafeName(entry.name.clone()));
        }
        let path = dir.join(&entry.name);
        let meta = std::fs::metadata(&path)
            .map_err(|_| ModelRejectReason::FileMissing(entry.name.clone()))?;
        if !meta.is_file() {
            return Err(ModelRejectReason::FileMissing(entry.name.clone()));
        }
        if meta.len() != entry.bytes {
            return Err(ModelRejectReason::SizeMismatch(entry.name.clone()));
        }
        total = total.saturating_add(meta.len());
        if total > cfg.max_total_bytes {
            return Err(ModelRejectReason::LimitExceeded);
        }
        let data =
            std::fs::read(&path).map_err(|_| ModelRejectReason::FileMissing(entry.name.clone()))?;
        if !crate::acl::constant_time_eq(
            sha256_hex(&data).as_bytes(),
            entry.sha256.to_ascii_lowercase().as_bytes(),
        ) {
            return Err(ModelRejectReason::DigestMismatch(entry.name.clone()));
        }
        files.push(path);
    }

    if !files
        .iter()
        .any(|p| p.file_name().and_then(|n| n.to_str()) == Some(cfg.model_name.as_str()))
    {
        return Err(ModelRejectReason::NoModel);
    }

    // Replay protection against the persisted watermark (not just the
    // in-process counter): a restart must not make an old bundle installable
    // again.
    let watermark_path = cfg.install_dir.join(WATERMARK_NAME);
    let installed = read_watermark(&watermark_path).max(installed_sequence());
    if !cfg.allow_downgrade && manifest.sequence < installed {
        return Err(ModelRejectReason::Replay(manifest.sequence, installed));
    }

    Ok(VerifiedModelBundle {
        manifest,
        dir: dir.to_path_buf(),
        files,
    })
}

/// Outcome of one distribution attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelSyncOutcome {
    Installed { version: String, sequence: u64 },
    Unchanged { sequence: u64 },
    Rejected { reason: ModelRejectReason },
}

/// Verify and (when newer) install a bundle from `dir`.
///
/// The candidate model is loaded into a fresh `Analyzer` **before** anything
/// is written: a model that cannot load is a rejection, not an outage. Only
/// then are files installed (write-temp-then-rename, so a crash mid-install
/// cannot leave a truncated model at the live path) and the global analyzer
/// swapped.
pub fn sync_from_dir(dir: &Path, cfg: &ModelDistConfig, threshold: f32) -> ModelSyncOutcome {
    let bundle = match verify_bundle(dir, cfg) {
        Ok(b) => b,
        Err(reason) => {
            tracing::error!(
                reason = reason.as_str(),
                "model bundle rejected; keeping the running model"
            );
            return ModelSyncOutcome::Rejected { reason };
        }
    };

    let watermark_path = cfg.install_dir.join(WATERMARK_NAME);
    let installed = read_watermark(&watermark_path).max(installed_sequence());
    if bundle.manifest.sequence == installed && installed > 0 {
        return ModelSyncOutcome::Unchanged {
            sequence: installed,
        };
    }

    // Load the candidate first — fail here and the running model is
    // untouched.
    let Some(model_src) = bundle
        .files
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(cfg.model_name.as_str()))
    else {
        // verify_bundle enforces this; reachable only if its guarantee and
        // this lookup ever disagree — refuse rather than panic either way.
        return ModelSyncOutcome::Rejected {
            reason: ModelRejectReason::NoModel,
        };
    };
    let candidate = match crate::pipeline::analyzer::Analyzer::load(model_src, threshold) {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "distributed model failed to load; keeping the running model");
            return ModelSyncOutcome::Rejected {
                reason: ModelRejectReason::LoadFailed,
            };
        }
    };

    // Install: create the destination once, write to a temp name beside the
    // final path, rename over it.
    if let Err(e) = std::fs::create_dir_all(&cfg.install_dir) {
        tracing::error!(error = %e, "model install dir cannot be created");
        return ModelSyncOutcome::Rejected {
            reason: ModelRejectReason::InstallFailed,
        };
    }
    for src in &bundle.files {
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let dest = cfg.install_dir.join(name);
        let tmp = cfg.install_dir.join(format!(".{name}.incoming"));
        let data = match std::fs::read(src) {
            Ok(d) => d,
            Err(e) => {
                tracing::error!(error = %e, file = name, "model file could not be re-read");
                return ModelSyncOutcome::Rejected {
                    reason: ModelRejectReason::InstallFailed,
                };
            }
        };
        if let Err(e) = std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &dest)) {
            tracing::error!(error = %e, file = name, "model file install failed");
            return ModelSyncOutcome::Rejected {
                reason: ModelRejectReason::InstallFailed,
            };
        }
    }

    // The swap itself: a single Arc write. Scans in flight keep the old
    // model; scans after this point get the new one.
    crate::pipeline::analyzer::replace_global(candidate);
    // A new model changes what verdicts a payload gets; cached verdicts from
    // the previous model must not outlive the swap (same rule as rule-set
    // hot reload).
    crate::cache::bump_policy_generation();
    INSTALLED_SEQUENCE.store(bundle.manifest.sequence, Ordering::SeqCst);
    if let Err(e) = write_watermark(&watermark_path, bundle.manifest.sequence) {
        // The model is installed and live; a failed watermark only weakens
        // replay protection across restarts, which must be visible.
        tracing::error!(error = %e, "model sequence watermark could not be persisted");
    }

    let version = bundle.manifest.version.clone();
    let sequence = bundle.manifest.sequence;
    tracing::info!(version = %version, sequence, "distributed model installed");
    ModelSyncOutcome::Installed { version, sequence }
}

/// Fetch an HTTP bundle (gzipped tar) into the staging directory.
///
/// Same shape as the rule-bundle fetch: clean staging dir, flat members
/// only, everything verified afterwards by [`verify_bundle`].
pub async fn fetch_http_bundle(
    cfg: &ModelDistConfig,
) -> std::result::Result<(), ModelRejectReason> {
    if cfg.url.trim().is_empty() {
        return Err(ModelRejectReason::ManifestMissing);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(cfg.timeout_ms.max(1)))
        .build()
        .map_err(|_| ModelRejectReason::InstallFailed)?;
    let response = client
        .get(&cfg.url)
        .send()
        .await
        .map_err(|_| ModelRejectReason::InstallFailed)?;
    if !response.status().is_success() {
        return Err(ModelRejectReason::InstallFailed);
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| ModelRejectReason::InstallFailed)?;
    if bytes.len() as u64 > cfg.max_total_bytes {
        return Err(ModelRejectReason::LimitExceeded);
    }

    let staging = &cfg.staging_dir;
    if staging.exists() {
        std::fs::remove_dir_all(staging).map_err(|_| ModelRejectReason::InstallFailed)?;
    }
    std::fs::create_dir_all(staging).map_err(|_| ModelRejectReason::InstallFailed)?;

    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(&bytes[..]));
    let mut archive = tar::Archive::new(decoder);
    let mut unpacked = 0usize;
    for entry in archive
        .entries()
        .map_err(|_| ModelRejectReason::InstallFailed)?
    {
        let mut entry = entry.map_err(|_| ModelRejectReason::InstallFailed)?;
        let path = entry
            .path()
            .map_err(|_| ModelRejectReason::InstallFailed)?
            .into_owned();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let flat = path.components().all(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::Normal(_)
            )
        }) && path.components().count() <= 2;
        if !flat {
            return Err(ModelRejectReason::UnsafeName(name.to_string()));
        }
        let member_ok = name == MANIFEST_NAME || is_safe_model_file_name(name);
        if !member_ok {
            return Err(ModelRejectReason::UnsafeName(name.to_string()));
        }
        let mut out = std::fs::File::create(staging.join(name))
            .map_err(|_| ModelRejectReason::InstallFailed)?;
        std::io::copy(&mut entry, &mut out).map_err(|_| ModelRejectReason::InstallFailed)?;
        unpacked += 1;
        if unpacked > ALLOWED_EXTENSIONS.len() * 64 + 2 {
            return Err(ModelRejectReason::LimitExceeded);
        }
    }
    Ok(())
}

/// Run one distribution attempt against the configured source.
pub async fn sync_once(cfg: &ModelDistConfig, threshold: f32) -> ModelSyncOutcome {
    match cfg.source {
        ModelDistSource::Dir => sync_from_dir(&cfg.dir, cfg, threshold),
        ModelDistSource::Http => {
            if let Err(reason) = fetch_http_bundle(cfg).await {
                tracing::error!(reason = reason.as_str(), url = %cfg.url, "model bundle download failed");
                return ModelSyncOutcome::Rejected { reason };
            }
            sync_from_dir(&cfg.staging_dir, cfg, threshold)
        }
    }
}

/// Start the background model-distribution task. Returns immediately.
pub fn start(cfg: ModelDistConfig, threshold: f32) {
    if !cfg.enabled {
        return;
    }
    tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(cfg.interval_secs.max(1)));
        loop {
            ticker.tick().await;
            let _ = sync_once(&cfg, threshold).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a signed bundle fixture in a temp dir.
    fn bundle(dir: &Path, sequence: u64, key: &str, model_bytes: &[u8]) -> ModelManifest {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("zephyrscan-v1.onnx"), model_bytes).unwrap();
        std::fs::write(
            dir.join("zephyrscan-v1-metrics.json"),
            b"{\"threshold\": 0.05}",
        )
        .unwrap();
        let manifest = ModelManifest {
            schema: MANIFEST_SCHEMA,
            sequence,
            version: format!("test-{sequence}"),
            created_at: String::new(),
            files: vec![
                ModelManifestFile {
                    name: "zephyrscan-v1.onnx".into(),
                    sha256: sha256_hex(model_bytes),
                    bytes: model_bytes.len() as u64,
                },
                ModelManifestFile {
                    name: "zephyrscan-v1-metrics.json".into(),
                    sha256: sha256_hex(b"{\"threshold\": 0.05}"),
                    bytes: b"{\"threshold\": 0.05}".len() as u64,
                },
            ],
            hmac_sha256: None,
        };
        let mut signed = manifest.clone();
        signed.hmac_sha256 = Some(signed.compute_hmac(key));
        std::fs::write(
            dir.join(MANIFEST_NAME),
            serde_json::to_string_pretty(&signed).unwrap(),
        )
        .unwrap();
        signed
    }

    fn cfg_for(bundle_dir: &Path, install_dir: &Path) -> ModelDistConfig {
        ModelDistConfig {
            enabled: true,
            source: ModelDistSource::Dir,
            dir: bundle_dir.to_path_buf(),
            signing_key: "test-key".into(),
            install_dir: install_dir.to_path_buf(),
            ..Default::default()
        }
    }

    /// Positive: a correctly signed bundle with matching digests verifies.
    #[test]
    fn signed_bundle_with_matching_digests_verifies() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        bundle(
            &bundle_dir,
            7,
            "test-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert!(out.is_ok(), "got {out:?}");
        assert_eq!(out.unwrap().manifest.sequence, 7);
    }

    /// Negative: a tampered file (digest mismatch) is rejected.
    #[test]
    fn tampered_file_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        bundle(
            &bundle_dir,
            7,
            "test-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        // Tamper AFTER signing, keeping the length identical so the digest
        // (not the size) is what catches it.
        std::fs::write(
            bundle_dir.join("zephyrscan-v1.onnx"),
            b"tamperedbyt".repeat(64),
        )
        .unwrap();
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(
            out.unwrap_err(),
            ModelRejectReason::DigestMismatch("zephyrscan-v1.onnx".into())
        );
    }

    /// Negative: a bundle signed with the wrong key is rejected, and the
    /// digest check never even runs.
    #[test]
    fn wrong_signature_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        bundle(
            &bundle_dir,
            7,
            "other-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(out.unwrap_err(), ModelRejectReason::BadSignature);
    }

    /// Negative: an unsigned bundle is refused — enabled model distribution
    /// without authenticity is a detection-disablement channel.
    #[test]
    fn unsigned_bundle_is_refused_when_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        let mut m = bundle(
            &bundle_dir,
            7,
            "test-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        m.hmac_sha256 = None;
        std::fs::write(
            bundle_dir.join(MANIFEST_NAME),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(out.unwrap_err(), ModelRejectReason::UnsignedBundle);
    }

    /// Boundary: replay protection uses the persisted watermark, so a lower
    /// sequence is refused even in a fresh process (in-memory counter 0).
    #[test]
    fn replay_against_persisted_watermark_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(install.join(WATERMARK_NAME), "10").unwrap();
        bundle(
            &bundle_dir,
            9,
            "test-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(out.unwrap_err(), ModelRejectReason::Replay(9, 10));

        // allow_downgrade lifts the refusal.
        let mut cfg = cfg_for(&bundle_dir, &install);
        cfg.allow_downgrade = true;
        assert!(verify_bundle(&bundle_dir, &cfg).is_ok());
    }

    /// Boundary: a manifest that does not list the model file is rejected —
    /// a metrics-only bundle installs nothing.
    #[test]
    fn bundle_without_the_model_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        let mut m = bundle(
            &bundle_dir,
            7,
            "test-key",
            b"model-bytes".repeat(64).as_slice(),
        );
        m.files.retain(|f| f.name.ends_with(".json"));
        m.hmac_sha256 = Some(m.compute_hmac("test-key"));
        std::fs::write(
            bundle_dir.join(MANIFEST_NAME),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(out.unwrap_err(), ModelRejectReason::NoModel);
    }

    /// Negative (install path): a bundle whose model cannot load (here:
    /// garbage bytes) is rejected and nothing is written to the install
    /// directory — the running model is never touched by a broken bundle.
    #[test]
    fn unloadable_model_is_rejected_without_install() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        // Valid signature and digests, but the "model" is not an ONNX file.
        bundle(
            &bundle_dir,
            7,
            "test-key",
            b"not-an-onnx-model".repeat(128).as_slice(),
        );
        let out = sync_from_dir(&bundle_dir, &cfg_for(&bundle_dir, &install), 0.5);
        assert_eq!(
            out,
            ModelSyncOutcome::Rejected {
                reason: ModelRejectReason::LoadFailed
            }
        );
        assert!(!install.join("zephyrscan-v1.onnx").exists());
        assert!(!install.join(WATERMARK_NAME).exists());
    }

    /// Switch: a disabled configuration is inert by construction (start
    /// returns without spawning), and defaults are safe: off, signature
    /// required, downgrades refused, 128 MiB cap.
    #[test]
    fn defaults_are_off_and_strict() {
        let cfg = ModelDistConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.require_signature);
        assert!(!cfg.allow_downgrade);
        assert!(cfg.max_total_bytes > 0);
        assert!(cfg.model_name.ends_with(".onnx"));
    }

    /// Boundary: an empty-bundle manifest is rejected rather than installed
    /// as a no-op.
    #[test]
    fn empty_bundle_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle_dir = tmp.path().join("bundle");
        let install = tmp.path().join("models");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        let m = ModelManifest {
            schema: MANIFEST_SCHEMA,
            sequence: 1,
            version: "empty".into(),
            created_at: String::new(),
            files: vec![],
            hmac_sha256: None,
        };
        std::fs::write(
            bundle_dir.join(MANIFEST_NAME),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
        let out = verify_bundle(&bundle_dir, &cfg_for(&bundle_dir, &install));
        assert_eq!(out.unwrap_err(), ModelRejectReason::EmptyBundle);
    }
}

/// Negative: the model channel rejects traversal and path shapes in manifest
/// names, exactly as the rule channel does.
///
/// # The gap this closes
///
/// `is_safe_model_file_name` and `rule_dist::is_safe_file_name` were
/// consolidated into `dist_common` because they were byte-for-byte
/// identical. Removing the traversal check from that shared function made
/// the rule channel's test fail — and **every model_dist test still passed**.
///
/// The model channel's path-traversal boundary was therefore untested. That
/// is precisely the risk the redundancy audit (§1) describes: two copies of
/// a security check, where hardening one and not the other would open a
/// traversal in exactly one channel. The consolidation removed the two
/// copies; this test removes the blind spot that let the gap go unnoticed.
#[test]
fn unsafe_manifest_names_are_rejected() {
    let long = "x".repeat(256);
    let bad = [
        "",                          // empty
        ".",                         // directory
        "..",                        // parent directory
        "../evil.onnx",              // traversal
        "sub/dir.onnx",              // forward separator
        "sub\\dir.onnx",             // back separator
        "C:model.onnx",              // Windows drive letter
        "..\\..\\evil.onnx",         // traversal, backslash
        "a..b.onnx",                 // `..` anywhere
        "/etc/passwd",               // absolute path
        "model\nwith\nnewline.onnx", // control characters
        "model\0nul.onnx",           // NUL
        &long,                       // over the length bound
    ];
    for name in bad {
        assert!(
            !is_safe_model_file_name(name),
            "{name:?} must be rejected by the model channel's manifest boundary"
        );
    }
}

/// Positive: legitimate model artifact names are accepted, so the boundary
/// is not simply rejecting everything.
#[test]
fn legitimate_model_names_are_accepted() {
    for name in ["zephyrscan-v1.onnx", "model.json", "UPPER.ONNX"] {
        assert!(
            is_safe_model_file_name(name),
            "{name} should be accepted by the model channel"
        );
    }
}

/// Negative: a safe name with a disallowed extension is rejected — the model
/// channel may only carry model artifacts.
#[test]
fn a_safe_name_with_a_disallowed_extension_is_rejected() {
    assert!(!is_safe_model_file_name("payload.exe"));
    assert!(
        !is_safe_model_file_name("rules.yar"),
        "that belongs to the rule channel"
    );
    assert!(is_safe_model_file_name("model.onnx"));
}
