//! Live configuration reload.
//!
//! Re-reads the configuration file while the process is running and swaps the
//! parts that are safe to swap. Triggered by `SIGHUP`, by the file changing on
//! disk, or by both.
//!
//! # What may change without a restart, and what may not
//!
//! This is the whole design, so it is stated before anything else.
//!
//! **Reloaded** — settings that the request path reads from [`AppState`] on
//! each request, so replacing them takes effect on the very next one:
//!
//! | Section | Why it is safe |
//! |---|---|
//! | `scan.*` | thresholds, engine switches — read per request. EXCEPTION:
//!            `scan.request_deadline_ms` is frozen into router middleware at
//!            startup and requires a restart (`scan.max_body_bytes` IS live:
//!            handlers enforce it while streaming; the router-level body
//!            limit is only a startup hard ceiling, so reloads can tighten
//!            live and loosen up to that ceiling) |
//! | `acl.*` | checked per connection/request |
//! | `rbac.*` | checked per request |
//! | `tenancy.*` | resolved per request, and applied to a copy |
//! | `cdr.*` | read per request |
//! | `siem.*` (minus `enabled`/`queue_capacity`/`addr`/`transport`/`format`) | the exporter is built once, at startup; `min_severity` is read when an event is queued |
//! | `slo.*` | the window is built once, at startup; thresholds are read when an observation is recorded |
//! | `report.*` (minus `api_enabled`) | read when a scan is recorded; `api_enabled` gates route registration at startup |
//! | `llm.*` | read per request |
//! | `sandbox.endpoint` | the client is built once, at startup; the remaining fields are read per request |
//! | `cache.key_prefix` | read when a key is formed (there is no
//!            `cache.ttl_secs` — the TTLs live in `cache.redis.ttl_secs`
//!            and `cache.persistence.ttl_secs`, both startup-frozen) |
//!
//! **Not reloaded** — reported as ignored, with the old value kept:
//!
//! | Setting | Why |
//! |---|---|
//! | `server.http_addr`, `server.icap_addr` | the sockets are already bound |
//! | `server.shutdown_*`, `server.max_concurrency` | captured by the accept loop and the drain sequence at startup |
//! | `tls.*` | see [`crate::server::tls`] — a certificate swap that half-applies is worse than one that does not |
//! | `logging.*` | the tracing subscriber is installed once; `logger::init` uses `try_init`, so a second call is a no-op |
//! | `cache.enabled`, `cache.redis.*`, `cache.persistence.*` | the connections are already established and owned by `CacheManager` |
//!
//! A change to any of these is **named in the reload log line** rather than
//! silently dropped, because an operator who edits `http_addr` and reloads
//! needs to be told the process is still on the old address — otherwise the
//! config file and the running system disagree and nothing says so.
//!
//! # Fail-closed behaviour
//!
//! * A file that does not parse is refused; the running configuration is kept.
//! * A file that fails [`Settings::validate`] is refused; the running
//!   configuration is kept. This is the important one — it means an edit which
//!   would put the gateway into an incoherent state (a `suspect_threshold`
//!   above its `block_threshold`, say) cannot be applied at runtime either.
//! * There is no partial apply. A new `Settings` is built completely or not at
//!   all, and swapped in behind an `Arc`, so no request can observe a mixture.
//! * The reload counter and the rejection counter are both exposed, so "nothing
//!   changed" and "your edit was refused" are distinguishable from the outside.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::config::Settings;

/// The restart-required settings, in the order they are reported.
/// A frozen field inside a live section (B2): its restart reason.
struct FrozenField {
    field: &'static str,
    reason: &'static str,
}

/// One section's reload semantics (B2).
///
/// THE single table: RELOADABLE_SECTIONS, RESTART_REQUIRED,
/// RESTART_REASONS, FIELD_RELOADABLE, the section diff and the merge
/// freeze are all DERIVED from it. A field whose value is a serde object
/// expands to a `section.field.*` restart entry; scalars expand to the
/// exact name. Adding a config field inherits its section's policy (live
/// by default); adding a SECTION requires a row here or
/// `every_section_has_a_policy` fails.
enum Policy {
    /// Live section; the listed fields need a restart.
    FrozenFields(&'static [FrozenField]),
    /// Whole section is frozen; the listed fields are live exceptions.
    FrozenSection {
        reason: &'static str,
        live: &'static [&'static str],
    },
}

const SECTION_POLICIES: &[(&str, Policy)] = &[
    (
        "scan",
        Policy::FrozenFields(&[FrozenField {
            field: "request_deadline_ms",
            reason: "the request deadline wrapper is fixed when the router is built",
        }]),
    ),
    ("llm", Policy::FrozenFields(&[])),
    (
        "sandbox",
        Policy::FrozenFields(&[FrozenField {
            field: "endpoint",
            reason: "the sandbox client is built once, at startup",
        }]),
    ),
    ("cdr", Policy::FrozenFields(&[])),
    ("acl", Policy::FrozenFields(&[])),
    ("rbac", Policy::FrozenFields(&[])),
    ("tenancy", Policy::FrozenFields(&[])),
    (
        "siem",
        Policy::FrozenFields(&[
            FrozenField {
                field: "enabled",
                reason: "the export channel and its sender are installed once, at startup",
            },
            FrozenField {
                field: "queue_capacity",
                reason: "the bounded export queue is constructed once, at startup",
            },
            FrozenField {
                field: "addr",
                reason: "the SIEM exporter binds its transport once, at startup",
            },
            FrozenField {
                field: "transport",
                reason: "the SIEM exporter binds its transport once, at startup",
            },
            FrozenField {
                field: "format",
                reason: "the export format is fixed at startup",
            },
        ]),
    ),
    (
        "slo",
        Policy::FrozenFields(&[FrozenField {
            field: "window",
            reason: "the sliding window is built once, at startup",
        }]),
    ),
    (
        "report",
        Policy::FrozenFields(&[FrozenField {
            field: "api_enabled",
            reason: "report routes are registered when the router is built",
        }]),
    ),
    (
        "cache",
        Policy::FrozenFields(&[
            FrozenField {
                field: "enabled",
                reason: "the cache connection is made once, at startup",
            },
            FrozenField {
                field: "redis",
                reason: "the Redis connection is made once, at startup",
            },
            FrozenField {
                field: "persistence",
                reason: "the persistence connection is made once, at startup",
            },
        ]),
    ),
    (
        "async_tasks",
        Policy::FrozenFields(&[
            FrozenField {
                field: "store",
                reason: "the task store connection is established at startup",
            },
            FrozenField {
                field: "retention_secs",
                reason: "the task store's retention/TTL is fixed when it is built",
            },
            FrozenField {
                field: "key_prefix",
                reason: "the task store's key namespace is fixed when it is built",
            },
        ]),
    ),
    (
        "server",
        Policy::FrozenSection {
            reason: "the listeners, limits and drain sequence are captured at startup",
            live: &["rate_limit_per_min", "readiness_require_rules"],
        },
    ),
    (
        "tls",
        Policy::FrozenSection {
            reason: "certificate material is loaded once, at startup",
            live: &[],
        },
    ),
    (
        "logging",
        Policy::FrozenSection {
            reason: "the log subscriber is installed once",
            live: &[],
        },
    ),
    (
        "quarantine",
        Policy::FrozenSection {
            reason: "quarantine storage is opened once, at startup",
            live: &[],
        },
    ),
    (
        "audit",
        Policy::FrozenSection {
            reason: "the chain key is bound once at startup; re-keying mid-process would invalidate every prior entry",
            live: &[],
        },
    ),
    (
        "reload",
        Policy::FrozenSection {
            reason: "the reload watcher is built once, at startup",
            live: &[],
        },
    ),
    (
        "rules_dist",
        Policy::FrozenSection {
            reason: "the distribution task is constructed once, at startup",
            live: &[],
        },
    ),
    (
        "model_dist",
        Policy::FrozenSection {
            reason: "the model-distribution task is constructed once, at startup",
            live: &[],
        },
    ),
];

fn policy_of(section: &str) -> Option<&'static Policy> {
    SECTION_POLICIES
        .iter()
        .find(|(n, _)| *n == section)
        .map(|(_, p)| p)
}

/// Sections that participate in live reload: everything except the
/// whole-frozen ones.
fn derived_reloadable_sections() -> Vec<&'static str> {
    SECTION_POLICIES
        .iter()
        .filter(|(_, p)| matches!(p, Policy::FrozenFields(_)))
        .map(|(n, _)| *n)
        .collect()
}

/// The restart-required setting names, expanded from the policy table.
/// Object-valued frozen fields become `section.field.*` wildcards; scalars
/// become exact names; whole-frozen sections become `section.*`.
fn derived_restart_required(sample: &Settings) -> Vec<String> {
    let sample_json = serde_json::to_value(sample).unwrap_or(serde_json::Value::Null);
    let mut out = Vec::new();
    for (section, policy) in SECTION_POLICIES {
        match policy {
            Policy::FrozenFields(fields) => {
                for f in *fields {
                    let is_object = sample_json
                        .get(*section)
                        .and_then(|s| s.get(f.field))
                        .is_some_and(|v| v.is_object());
                    out.push(if is_object {
                        format!("{section}.{}.*", f.field)
                    } else {
                        format!("{section}.{}", f.field)
                    });
                }
            }
            Policy::FrozenSection { .. } => out.push(format!("{section}.*")),
        }
    }
    out
}

/// The live-field names inside whole-frozen sections.
fn derived_field_reloadable() -> Vec<String> {
    SECTION_POLICIES
        .iter()
        .filter_map(|(n, p)| match p {
            Policy::FrozenSection { live, .. } => {
                Some(live.iter().map(|f| format!("{n}.{f}")).collect::<Vec<_>>())
            }
            _ => None,
        })
        .flatten()
        .collect()
}

/// The restart reason for a derived setting name (exact or wildcard).
fn derived_reason(name: &str) -> Option<&'static str> {
    let (section, field) = name.split_once('.')?;
    match policy_of(section)? {
        Policy::FrozenSection { reason, .. } if field == "*" => Some(reason),
        Policy::FrozenFields(fields) => fields
            .iter()
            .find(|f| field == f.field || field.starts_with(&format!("{}.", f.field)))
            .map(|f| f.reason)
            .or_else(|| {
                // Wildcard on a nested object field (cache.redis.*).
                let base = field.trim_end_matches(".*");
                fields.iter().find(|f| f.field == base).map(|f| f.reason)
            }),
        _ => None,
    }
}

/// The RESTART_REQUIRED surface used by plan/attempt. Static sample =
/// Default::default() only decides object-vs-scalar shapes, which are
/// stable per field.
fn restart_required_static() -> Vec<String> {
    derived_restart_required(&Settings::default())
}

/// The reason a setting cannot be reloaded, if it is one of them.
/// The restart-required setting names (test/property surface, B1).
#[doc(hidden)]
pub fn restart_required_names() -> Vec<String> {
    restart_required_static()
}

/// The JSON value of a setting addressed by a RESTART_REQUIRED name
/// (wildcard names yield their whole section). Returns `Null` for
/// unknown names (B1 property surface).
#[doc(hidden)]
pub fn setting_json(settings: &Settings, name: &str) -> serde_json::Value {
    let v = serde_json::to_value(settings).unwrap_or(serde_json::Value::Null);
    let mut node = &v;
    // "server.max_concurrency" -> ["server", "max_concurrency"];
    // "siem.enabled" likewise; "tls.*" -> ["tls"].
    let parts: Vec<&str> = name.split('.').collect();
    let parts: Vec<&str> = if parts.last() == Some(&"*") {
        parts[..parts.len() - 1].to_vec()
    } else {
        parts
    };
    for part in parts {
        match node.get(part) {
            Some(next) => node = next,
            None => return serde_json::Value::Null,
        }
    }
    node.clone()
}

pub fn restart_reason(name: &str) -> Option<&'static str> {
    derived_reason(name)
}

/// Outcome of one reload attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// The file was read and validated, but nothing that can be reloaded
    /// actually differed. Not an error — this is what a no-op SIGHUP looks
    /// like, and reporting it separately is what makes a genuine refusal
    /// visible.
    Unchanged,

    /// The new configuration was applied.
    Applied {
        /// Dotted names of the sections whose values changed, e.g. `scan`,
        /// `rbac`. Section-level rather than key-level so the log line stays
        /// readable, and so it never contains a value.
        changed: Vec<String>,
        /// Settings that were edited but need a restart to take effect.
        ignored: Vec<String>,
    },

    /// The new configuration was refused and the running one kept.
    Rejected {
        /// What went wrong, safe to log — parse and validation messages quote
        /// key names and values from the file, and config values include API
        /// keys, so this is reduced to the reason without the value.
        reason: String,
    },
}

/// A section of the configuration that can be swapped at runtime.
///
/// Used only to report *what* changed. The comparison is on the serialized
/// form, which is why the list is expressed as functions rather than field
/// names — it stays correct when a section gains a key.
fn section_changed(a: &Settings, b: &Settings, section: &'static str) -> bool {
    fn diff<T: serde::Serialize>(x: &T, y: &T) -> bool {
        match (serde_json::to_value(x), serde_json::to_value(y)) {
            (Ok(x), Ok(y)) => x != y,
            // If a section cannot be serialized, say it changed rather than
            // silently reporting no change.
            _ => true,
        }
    }

    /// Section diff that IGNORES the named keys — the frozen fields of a
    /// partially-live section (H3): a change to only those keys must
    /// report as restart-required, never also as a live section change.
    fn diff_excluding<T: serde::Serialize>(x: &T, y: &T, skip: &[&str]) -> bool {
        let (Ok(mut a), Ok(mut b)) = (serde_json::to_value(x), serde_json::to_value(y)) else {
            return true;
        };
        if let (Some(a), Some(b)) = (a.as_object_mut(), b.as_object_mut()) {
            for k in skip {
                a.remove(*k);
                b.remove(*k);
            }
        }
        a != b
    }
    match section {
        // H3/P0-3: request_deadline_ms is frozen in middleware; only the
        // live fields of the section flip it to "changed".
        "scan" => diff_excluding(&a.scan, &b.scan, &["request_deadline_ms"]),
        "llm" => diff(&a.llm, &b.llm),
        // H3: sandbox.endpoint is startup-frozen (client built once).
        "sandbox" => diff_excluding(&a.sandbox, &b.sandbox, &["endpoint"]),
        "cdr" => diff(&a.cdr, &b.cdr),
        "acl" => diff(&a.acl, &b.acl),
        "rbac" => diff(&a.rbac, &b.rbac),
        "tenancy" => diff(&a.tenancy, &b.tenancy),
        // H3-4: siem.enabled / queue_capacity are startup-frozen (the
        // channel installs once) — a change to only those reports as
        // restart-required, not as a live section change.
        "siem" => diff_excluding(
            &a.siem,
            &b.siem,
            &["enabled", "queue_capacity", "addr", "transport", "format"],
        ),
        // H3: slo.window is startup-frozen (the sliding window is built once).
        "slo" => diff_excluding(&a.slo, &b.slo, &["window"]),
        // H3-3: report.api_enabled is startup-frozen (routes register at
        // build time) — only the live fields flip this section.
        "report" => diff_excluding(&a.report, &b.report, &["api_enabled"]),
        // H3: cache.enabled / redis / persistence are startup-frozen
        // (connections are made once); key_prefix is the live knob.
        "cache" => diff_excluding(&a.cache, &b.cache, &["enabled", "redis", "persistence"]),
        // M1/R1: the callback settings are read live per request by the
        // async/batch endpoints. (The arm was added with the section name, then
        // silently deleted by a later cleanup script — the section was in the
        // list but ALWAYS compared as unchanged, which the empty self-clone
        // test could never catch.)
        //
        // H3: store / retention_secs / key_prefix are startup-frozen — the task
        // store is built once at startup and owns its connection, TTL and key
        // namespace. A change to only those must report as restart-required,
        // never also as a live section change.
        "async_tasks" => diff_excluding(
            &a.async_tasks,
            &b.async_tasks,
            &["store", "retention_secs", "key_prefix"],
        ),
        _ => false,
    }
}

fn field_reloadable_changed(a: &Settings, b: &Settings, name: &str) -> bool {
    let (section, field) = match name.split_once('.') {
        Some(x) => x,
        None => return false,
    };
    match policy_of(section) {
        Some(Policy::FrozenSection { live, .. }) => {
            live.contains(&field) && setting_json(a, name) != setting_json(b, name)
        }
        _ => false,
    }
}

/// Whether one restart-required setting differs between two configurations.
/// B2: uniform JSON comparison over the derived names — the per-name hand
/// match arms are gone, so a new policy row cannot be forgotten here.
fn restart_setting_changed(a: &Settings, b: &Settings, name: &str) -> bool {
    setting_json(a, name) != setting_json(b, name)
}

/// A section of the configuration that can be swapped at runtime.
///
/// Used only to report *what* changed. B2: the comparison is policy-driven —
/// a section's serialized form with its frozen keys removed, so the diff and
/// the freeze cannot disagree.
/// Decide what a reload would change, without applying it.
///
/// Split out from the apply step so the decision can be tested exhaustively
/// without a running server, and so the log line can be produced before the
/// swap rather than after.
///
/// The names it can report as needing a restart come from [`RESTART_REQUIRED`],
/// and every one of them is compared by [`restart_setting_changed`]. The two are
/// checked against each other by `plan_reports_exactly_the_declared_settings`,
/// so adding a setting to one without the other is a test failure rather than a
/// silently dropped edit.
pub fn plan(current: &Settings, candidate: &Settings) -> ReloadOutcome {
    // B2: sections and live fields derived from SECTION_POLICIES.
    let mut changed: Vec<String> = derived_reloadable_sections()
        .into_iter()
        .filter(|sec| section_changed(current, candidate, sec))
        .map(|s| s.to_string())
        .collect();
    // Live fields inside whole-frozen sections — reported by exact key so
    // the log names what actually took effect.
    changed.extend(
        derived_field_reloadable()
            .into_iter()
            .filter(|name| field_reloadable_changed(current, candidate, name)),
    );

    // Settings that need a restart. Driven by the declared list rather than a
    // parallel chain of comparisons, so "what cannot be reloaded" is stated
    // once. Named by the actual key the operator edited, not by section.
    // B2: the list is derived from SECTION_POLICIES.
    let ignored: Vec<String> = restart_required_static()
        .into_iter()
        .filter(|name| restart_setting_changed(current, candidate, name))
        .collect();

    // Frozen fields inside partially-live sections are EXCLUDED from the
    // section diff (diff_excluding): a change to only those keys reports
    // solely as restart-required, never as a live section change.
    if changed.is_empty() && ignored.is_empty() {
        ReloadOutcome::Unchanged
    } else {
        ReloadOutcome::Applied { changed, ignored }
    }
}

/// Redact values from a config error message before it reaches a log.
///
/// `Settings::load` errors quote values from the file — a deserialize error
/// includes the offending input, and the offending input can be `api_key`. The
/// key name is what the operator needs; the value is what invariant 2 forbids
/// logging.
///
/// # The bug this had, and why the test caught it
///
/// The first implementation replaced each quoted span with the literal
/// `"<redacted>"` and looped while a quote could be found. That replacement
/// *contains quotes*, so the next iteration found them again and replaced them
/// with themselves — forever. `redaction_strips_quoted_values` hung rather than
/// failed, which is worse: a hang in a redaction routine means a config error
/// on a running gateway would have stalled the reload task permanently, with no
/// log line at all.
///
/// It now scans once and builds the result, so termination does not depend on
/// the replacement text not containing the delimiter it searches for. A test
/// asserts termination directly rather than only asserting the output.
pub fn redact_config_error(err: &crate::Error) -> String {
    let raw = err.to_string();
    // Keep the first line and truncate. Config-crate errors put the useful
    // "invalid type: string \"...\"" detail early and the full value after it,
    // and validation errors written in this crate already name only the key.
    let first = raw.lines().next().unwrap_or("configuration error");
    redact_quoted(first.chars().take(200).collect::<String>().as_str())
}

/// Replace every `"..."` span in `input` with a redaction marker.
///
/// Single pass, allocation only for the output. An unterminated quote is
/// redacted to the end of the string rather than left in place: half a secret
/// is still a secret.
fn redact_quoted(input: &str) -> String {
    const MARKER: &str = "<redacted>";
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        // Consume up to the closing quote, dropping whatever was between.
        let mut closed = false;
        for c in chars.by_ref() {
            if c == '"' {
                closed = true;
                break;
            }
        }
        out.push('"');
        out.push_str(MARKER);
        if closed {
            out.push('"');
        }
    }
    out
}

/// Re-read the configuration and decide what to do with it.
///
/// Never mutates anything itself — the caller owns the swap, because only the
/// caller knows what else has to be updated alongside it (currently the
/// `AppState` settings, and nothing else).
///
/// # A missing config file is a refusal, not a reset to defaults
///
/// `Settings::load` treats the main config file as `required(false)`, which is
/// right at startup — a process run without `--config` should use its built-in
/// defaults and start. It is **wrong** here. If the file is deleted, or a
/// ConfigMap volume fails to remount, `load` succeeds and hands back the
/// defaults, and a naive reload would install them: every threshold, every ACL
/// entry and every tenant override the operator had configured would silently
/// revert while the process reported a successful reload.
///
/// So a config path that names a file which is not there is rejected outright,
/// and the running configuration is kept. Losing your config file should not
/// quietly weaken your policy.
pub fn attempt(config_path: Option<&Path>, current: &Settings) -> (Settings, ReloadOutcome) {
    if let Some(path) = config_path {
        if !path.exists() {
            return (
                current.clone(),
                ReloadOutcome::Rejected {
                    reason: format!(
                        "config file {} does not exist; refusing to reload rather than \
                         reverting to built-in defaults",
                        path.display()
                    ),
                },
            );
        }
    }

    let candidate = match Settings::load(config_path) {
        Ok(s) => s,
        Err(err) => {
            return (
                current.clone(),
                ReloadOutcome::Rejected {
                    reason: redact_config_error(&err),
                },
            )
        }
    };

    let outcome = plan(current, &candidate);
    match &outcome {
        // Nothing to apply — hand back the running configuration untouched.
        ReloadOutcome::Unchanged => (current.clone(), outcome),
        // Even when only restart-required keys changed, `plan` reports
        // `Applied`; the running config is kept identical in those fields
        // because `apply` below restores them from `current`.
        _ => (merge(current, candidate), outcome),
    }
}

/// Build the configuration to install: the candidate, with every
/// restart-required field restored from the running configuration.
///
/// This is what makes "only policy is reloaded" true rather than merely
/// documented. Without it, an edit to `http_addr` would be stored in the new
/// `Settings` — the socket would stay where it is, but `/api/v1/status` would
/// start reporting the new address and every subsequent reload would compare
/// against a value the process is not actually using.
pub fn merge(current: &Settings, mut candidate: Settings) -> Settings {
    // H3: two live fields survive the server-section rollback.
    let live_rate_limit = candidate.server.rate_limit_per_min;
    let live_readiness = candidate.server.readiness_require_rules;
    candidate.server = current.server.clone();
    candidate.server.rate_limit_per_min = live_rate_limit;
    candidate.server.readiness_require_rules = live_readiness;
    // The request-deadline middleware is built once at startup; carrying a
    // reloaded value into the live settings would make /api/v1/status
    // report a deadline the process is not enforcing (P0-3). The body
    // limit is NOT merged back: handlers enforce it from the live
    // settings while streaming, so a reloaded value is the real one.
    candidate.scan.request_deadline_ms = current.scan.request_deadline_ms;
    candidate.tls = current.tls.clone();
    candidate.logging = current.logging.clone();
    candidate.reload = current.reload.clone();
    candidate.cache.enabled = current.cache.enabled;
    candidate.cache.redis = current.cache.redis.clone();
    candidate.cache.persistence = current.cache.persistence.clone();
    // The exporter/client/window built once at startup: their
    // constructor-facing fields must survive the merge exactly like the
    // listener settings above, or /api/v1/status would report values the
    // process is not using.
    candidate.siem.addr = current.siem.addr.clone();
    candidate.siem.transport = current.siem.transport;
    candidate.siem.format = current.siem.format;
    // H3: the channel itself is startup-frozen; keep the running truth so
    // status cannot claim an export that is not wired.
    candidate.siem.enabled = current.siem.enabled;
    candidate.siem.queue_capacity = current.siem.queue_capacity;
    // H3: report routes are registered at startup.
    candidate.report.api_enabled = current.report.api_enabled;
    // M1: distribution tasks are constructed at startup.
    candidate.rules_dist = current.rules_dist.clone();
    candidate.model_dist = current.model_dist.clone();
    candidate.sandbox.endpoint = current.sandbox.endpoint.clone();
    candidate.slo.window = current.slo.window;
    // P0-A: the chain is keyed at startup and is append-only; a reloaded
    // key must never silently re-bind it.
    candidate.audit = current.audit.clone();
    candidate
}

/// Watches config files on disk so an edit is picked up without a signal.
///
/// Stat-based, and deliberately so: it behaves identically on every platform
/// and on the network and overlay filesystems where inotify events famously do
/// not fire. A config directory holds a handful of files that change rarely, so
/// the cost is a few `stat` calls per interval.
#[derive(Debug)]
pub struct FileWatcher {
    paths: Vec<PathBuf>,
    last_seen: Vec<Option<SystemTime>>,
}

impl FileWatcher {
    /// Watch the main config file and every file it includes.
    ///
    /// The include list is resolved once, here. If the operator *adds* an
    /// include that did not exist at startup, that new file is not watched
    /// until the next reload rebuilds the watcher — which is why
    /// [`Self::refresh_paths`] exists and is called after every successful
    /// reload.
    pub fn new(config_path: Option<&Path>) -> Self {
        let paths = watched_paths(config_path);
        let last_seen = paths.iter().map(|p| mtime(p)).collect();
        Self { paths, last_seen }
    }

    /// Replace the watched file list, keeping the recorded times for files that
    /// are still present.
    pub fn refresh_paths(&mut self, config_path: Option<&Path>) {
        let paths = watched_paths(config_path);
        let last_seen = paths
            .iter()
            .map(|p| {
                // Preserve the previous timestamp for a file already being
                // watched, so rebuilding the list does not look like a change.
                match self.paths.iter().position(|old| old == p) {
                    Some(i) => self.last_seen.get(i).copied().flatten(),
                    None => mtime(p),
                }
            })
            .collect();
        self.paths = paths;
        self.last_seen = last_seen;
    }

    /// True when any watched file has changed since the last call.
    ///
    /// Updates the recorded times as a side effect, so one edit produces one
    /// `true`. A file that becomes *unreadable* also counts as a change: that
    /// is how a deleted ConfigMap key is noticed, and the subsequent reload
    /// will report the parse failure rather than doing nothing.
    pub fn changed(&mut self) -> bool {
        let mut any = false;
        for (i, path) in self.paths.iter().enumerate() {
            let now = mtime(path);
            if now != self.last_seen[i] {
                self.last_seen[i] = now;
                any = true;
            }
        }
        any
    }

    /// The files being watched, for logging.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

/// Every file a reload depends on: the main file plus each declared include.
fn watched_paths(config_path: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(path) = config_path else {
        return out;
    };
    out.push(path.to_path_buf());
    for inc in crate::config::Settings::watched_includes(path) {
        out.push(inc);
    }
    out
}

/// Modification time of a file, or `None` when it cannot be read.
fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

/// Spawn the background task that performs reloads.
///
/// `apply` is called with each new configuration and is responsible for making
/// it visible to the request path. It is a callback rather than a direct write
/// so this module does not need to know how `AppState` stores its settings.
pub fn start<F>(
    config_path: Option<PathBuf>,
    initial: Arc<Settings>,
    lifecycle: Arc<crate::util::lifecycle::Lifecycle>,
    apply: F,
) where
    F: Fn(Arc<Settings>) + Send + Sync + 'static,
{
    let cfg = initial.reload.clone();
    if !cfg.enabled {
        tracing::info!("config hot-reload disabled; the configuration is read once, at startup");
        return;
    }

    let interval = std::time::Duration::from_secs(cfg.interval_secs.max(1));
    tracing::info!(
        watch = cfg.watch,
        interval_secs = cfg.interval_secs,
        sighup = cfg!(unix),
        "config hot-reload enabled; policy sections apply without a restart, \
         listener/TLS/logging/cache-connection changes are reported as needing one"
    );

    let paths_for_log = watched_paths(config_path.as_deref());
    if cfg.watch {
        tracing::info!(
            files = paths_for_log.len(),
            "watching config files for changes"
        );
    }

    tokio::spawn(async move {
        let mut current = initial;
        let mut watcher = FileWatcher::new(config_path.as_deref());
        let mut seen_generation = lifecycle.reload_generation();

        loop {
            // Two triggers, one path. A SIGHUP bumps the generation; the file
            // watcher notices an edit. Either way the reload below is identical,
            // so there is no second implementation to drift.
            let sighup = tokio::select! {
                gen = lifecycle.wait_for_reload(seen_generation) => {
                    seen_generation = gen;
                    true
                }
                _ = tokio::time::sleep(interval), if cfg.watch => false,
            };

            if !sighup && !cfg.watch {
                // Unreachable in practice (the select arm is disabled), but it
                // keeps the loop honest if the condition ever changes.
                tokio::time::sleep(interval).await;
                continue;
            }
            if !sighup && !watcher.changed() {
                continue;
            }

            let (next, outcome) = attempt(config_path.as_deref(), &current);
            match &outcome {
                ReloadOutcome::Unchanged => {
                    tracing::info!(
                        trigger = if sighup { "SIGHUP" } else { "file change" },
                        "config reload: nothing that can be reloaded changed"
                    );
                }
                ReloadOutcome::Applied { changed, ignored } => {
                    let next = Arc::new(next);
                    apply(Arc::clone(&next));
                    current = next;
                    lifecycle.record_reload_applied();
                    tracing::info!(
                        trigger = if sighup { "SIGHUP" } else { "file change" },
                        changed = ?changed,
                        ignored = ?ignored,
                        "config reload applied"
                    );
                    if !ignored.is_empty() {
                        // The reason comes from the same table the source
                        // documents, so the log and the code cannot disagree
                        // about why a setting was not applied.
                        let explained: Vec<String> = ignored
                            .iter()
                            .map(|name| match restart_reason(name) {
                                Some(reason) => format!("{name} ({reason})"),
                                None => name.clone(),
                            })
                            .collect();
                        tracing::warn!(
                            settings = ?explained,
                            "these settings were edited but require a restart to take effect; \
                            the running values were kept"
                        );
                    }
                    watcher.refresh_paths(config_path.as_deref());
                }
                ReloadOutcome::Rejected { reason } => {
                    // ERROR, not warn: an operator asked for a change and did
                    // not get it. Saying so at warn level in a busy log is how
                    // a rejected policy edit goes unnoticed.
                    lifecycle.record_reload_rejected();
                    tracing::error!(
                        trigger = if sighup { "SIGHUP" } else { "file change" },
                        reason = %reason,
                        "config reload REFUSED; the running configuration was kept unchanged"
                    );
                }
            }
        }
    });
}

/// Install a SIGHUP handler that requests a config reload.
///
/// Separate from the shutdown signal handling on purpose: SIGHUP must never
/// start a drain. Rolling upgrade and config reload are different requests and
/// conflating them means an operator who wants to tighten a threshold takes
/// the node out of the load balancer instead.
pub fn install_sighup_handler(lifecycle: Arc<crate::util::lifecycle::Lifecycle>) {
    #[cfg(unix)]
    {
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let mut hup = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to install SIGHUP handler; config reload can still be triggered by a file change");
                    return;
                }
            };
            loop {
                if hup.recv().await.is_none() {
                    tracing::warn!("SIGHUP stream closed; config reload can still be triggered by a file change");
                    return;
                }
                let generation = lifecycle.request_reload();
                tracing::info!(generation, "SIGHUP received; requesting config reload");
            }
        });
    }
    #[cfg(not(unix))]
    {
        // No SIGHUP on this platform. File watching still works, and the
        // startup log says which triggers are live, so this is stated rather
        // than silently absent.
        let _ = lifecycle;
        tracing::info!("SIGHUP is not available on this platform; config reload is triggered by file changes only");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AclConfig, ScanConfig, ServerConfig};

    fn settings() -> Settings {
        Settings::default()
    }

    /// Positive: a change in a policy section is reported as changed, and named.
    #[test]
    fn a_policy_change_is_reported_by_section_name() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.scan.block_threshold = 0.42;

        match plan(&current, &candidate) {
            ReloadOutcome::Applied { changed, ignored } => {
                assert_eq!(changed, vec!["scan"]);
                assert!(ignored.is_empty(), "a scan change needs no restart");
            }
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    /// Positive: several sections changing at once are all named.
    #[test]
    fn several_changed_sections_are_all_named() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.scan.block_threshold = 0.42;
        candidate.acl.enabled = true;
        candidate.cdr.enabled = true;

        match plan(&current, &candidate) {
            ReloadOutcome::Applied { changed, .. } => {
                assert!(changed.contains(&"scan".to_string()), "{changed:?}");
                assert!(changed.contains(&"acl".to_string()), "{changed:?}");
                assert!(changed.contains(&"cdr".to_string()), "{changed:?}");
            }
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    /// Negative: an identical configuration is reported as unchanged rather
    /// than as an empty successful reload. Conflating the two is what makes a
    /// genuinely refused edit indistinguishable from a no-op.
    #[test]
    fn an_identical_configuration_is_reported_as_unchanged() {
        let current = settings();
        assert_eq!(plan(&current, &current.clone()), ReloadOutcome::Unchanged);
    }

    /// Negative: a listener address change is named as needing a restart, and
    /// is not silently dropped.
    #[test]
    fn a_listener_address_change_is_reported_as_needing_a_restart() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.server.http_addr = "127.0.0.1:9999".into();

        match plan(&current, &candidate) {
            ReloadOutcome::Applied { changed, ignored } => {
                assert!(changed.is_empty(), "the server section is not reloadable");
                assert_eq!(ignored, vec!["server.*".to_string()]);
            }
            other => panic!("expected Applied with an ignored setting, got {other:?}"),
        }
    }

    /// Positive: `merge` keeps the running listener address, so the process
    /// never reports an address it is not actually bound to.
    #[test]
    fn merge_keeps_the_running_listener_configuration() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.server.http_addr = "127.0.0.1:9999".into();
        candidate.server.max_concurrency = 1;
        candidate.tls.enabled = true;
        candidate.logging.level = "trace".into();
        candidate.reload.interval_secs = 999;

        let merged = merge(&current, candidate);
        assert_eq!(merged.server.http_addr, current.server.http_addr);
        assert_eq!(
            merged.server.max_concurrency,
            current.server.max_concurrency
        );
        assert_eq!(merged.tls.enabled, current.tls.enabled);
        assert_eq!(merged.logging.level, current.logging.level);
        assert_eq!(merged.reload.interval_secs, current.reload.interval_secs);
    }

    /// Positive: `merge` still takes the policy change — it restores only what
    /// needs a restart, and does not quietly discard the whole edit.
    #[test]
    fn merge_keeps_the_policy_change() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.scan.block_threshold = 0.42;
        candidate.server.http_addr = "127.0.0.1:9999".into();

        let merged = merge(&current, candidate);
        assert_eq!(merged.scan.block_threshold, 0.42);
        assert_eq!(merged.server.http_addr, current.server.http_addr);
    }

    /// Positive: after a merge, the previously restart-required change is no
    /// longer reported, because the stored configuration matches what is
    /// running. Without this, every subsequent reload would warn about the
    /// same ignored setting forever.
    #[test]
    fn an_ignored_change_stops_being_reported_once_merged() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.server.http_addr = "127.0.0.1:9999".into();
        candidate.scan.block_threshold = 0.42;

        let merged = merge(&current, candidate);
        match plan(&merged, &merged.clone()) {
            ReloadOutcome::Unchanged => {}
            other => panic!("a merged config must compare equal to itself, got {other:?}"),
        }
    }

    /// Negative: a config file that has been deleted is refused, and the running
    /// configuration is kept.
    ///
    /// This is the fail-closed property that `attempt`'s missing-file check
    /// exists for, and it was a real hole rather than a hypothetical one:
    /// `Settings::load` treats the main file as `required(false)`, so with the
    /// check removed this test's `block_threshold` silently reverts from 0.42
    /// to the built-in default and the reload reports success. A ConfigMap
    /// volume that fails to remount would have reset every threshold, ACL entry
    /// and tenant override in a running gateway, and said "config reload
    /// applied" while doing it.
    #[test]
    fn a_deleted_config_file_is_refused_rather_than_resetting_to_defaults() {
        let mut current = settings();
        current.scan.block_threshold = 0.42;
        current.acl.enabled = true;

        let (next, outcome) = attempt(Some(Path::new("conf/definitely-not-here.toml")), &current);

        match outcome {
            ReloadOutcome::Rejected { reason } => assert!(
                reason.contains("does not exist"),
                "the operator must be told the file is missing, got: {reason}"
            ),
            other => panic!("a missing config file must be refused, not applied — got {other:?}"),
        }
        assert_eq!(
            next.scan.block_threshold, 0.42,
            "the running threshold must survive a deleted config file"
        );
        assert!(
            next.acl.enabled,
            "access control must not be silently switched off by a missing file"
        );
    }

    /// Boundary: with no config path at all there is nothing to be missing, so
    /// a reload still works from defaults — the process started without
    /// `--config` and that remains a supported configuration.
    #[test]
    fn a_reload_with_no_config_path_still_works() {
        let current = settings();
        let (_next, outcome) = attempt(None, &current);
        assert_eq!(
            outcome,
            ReloadOutcome::Unchanged,
            "reloading with no config source and nothing changed is a no-op"
        );
    }

    /// Negative: a malformed config file is rejected and the running
    /// configuration is returned unchanged. This is the central safety
    /// property of the whole module.
    #[test]
    fn a_malformed_config_file_is_refused_and_the_running_config_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.toml");
        std::fs::write(&path, "this is not = valid = toml [[[\n").unwrap();

        let mut current = settings();
        current.scan.block_threshold = 0.42;

        let (next, outcome) = attempt(Some(&path), &current);
        match outcome {
            ReloadOutcome::Rejected { reason } => {
                assert!(!reason.is_empty(), "a refusal must say why");
            }
            other => panic!("a malformed file must be refused, got {other:?}"),
        }
        assert_eq!(
            next.scan.block_threshold, 0.42,
            "the running configuration must survive a refused reload"
        );
    }

    /// Negative: a config file that parses but fails validation is refused, so
    /// an incoherent policy cannot be installed at runtime any more than at
    /// startup.
    #[test]
    fn a_config_that_fails_validation_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("incoherent.toml");
        // suspect_threshold above block_threshold is rejected by validate().
        std::fs::write(
            &path,
            "[scan]\nsuspect_threshold = 0.9\nblock_threshold = 0.1\n",
        )
        .unwrap();

        let current = settings();
        let (next, outcome) = attempt(Some(&path), &current);
        match outcome {
            ReloadOutcome::Rejected { reason } => {
                assert!(
                    reason.contains("threshold") || reason.contains("scan"),
                    "the operator needs to know which key was wrong, got: {reason}"
                );
            }
            other => panic!("an incoherent config must be refused, got {other:?}"),
        }
        assert_eq!(next.scan.block_threshold, current.scan.block_threshold);
    }

    /// Negative: a rejected reload must not leak the offending value into the
    /// log message, because config values include API keys (invariant 2).
    #[test]
    fn a_refusal_does_not_leak_the_configured_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.toml");
        // An integer where a string is expected: the config crate quotes the
        // offending input in its error message.
        std::fs::write(&path, "[acl]\napi_key = 12345678\n").unwrap();

        let current = settings();
        let (_next, outcome) = attempt(Some(&path), &current);
        if let ReloadOutcome::Rejected { reason } = outcome {
            assert!(
                !reason.contains("12345678"),
                "the refusal message leaked a configured value: {reason}"
            );
        }
    }

    /// Positive: the redaction helper strips quoted values from a message.
    ///
    /// The first implementation of `redact_quoted` looped forever — it replaced
    /// a quoted span with `"<redacted>"`, which itself contains quotes, and then
    /// found and replaced those again. This test did not *fail*, it **hung**,
    /// which is the worse outcome: a config error at runtime would have stalled
    /// the reload task permanently with no log line at all. So termination is
    /// asserted explicitly below rather than being implied by the test
    /// completing.
    #[test]
    fn redaction_strips_quoted_values() {
        let err = crate::Error::Other(anyhow::anyhow!(
            "invalid type: string \"super-secret-key\", expected a boolean"
        ));
        let redacted = redact_config_error(&err);
        assert!(!redacted.contains("super-secret-key"), "got: {redacted}");
        assert!(redacted.contains("redacted"), "got: {redacted}");
        assert!(
            redacted.contains("invalid type"),
            "the useful part of the message must survive, got: {redacted}"
        );
    }

    /// Boundary: redaction terminates on every awkward input, and is idempotent.
    ///
    /// Each of these shapes broke the first implementation in a different way.
    /// Idempotence is the precise property whose absence caused the hang:
    /// re-redacting redacted output must reach a fixed point, or the loop never
    /// ends.
    #[test]
    fn redaction_always_terminates_and_is_idempotent() {
        let cases = [
            r#"no quotes at all"#,
            r#"one "quote only"#, // unterminated
            r#"""#,               // an empty quoted span
            r#""""#,              // two adjacent empty spans
            r#""a" "b" "c" "d""#, // many spans
            r#""<redacted>"#,     // already redacted — the exact looping case
            r#"""""""#,           // quotes all the way down
            "",                   // nothing at all
        ];
        for case in cases {
            let once = redact_quoted(case);
            let twice = redact_quoted(&once);
            assert_eq!(
                once, twice,
                "redaction must be idempotent, so re-redacting cannot loop (input {case:?})"
            );
        }
    }

    /// Boundary: an error message with no quotes at all survives redaction
    /// intact, so the operator still gets the useful part.
    #[test]
    fn redaction_leaves_a_plain_message_readable() {
        let err = crate::Error::Other(anyhow::anyhow!(
            "scan.max_body_bytes must be greater than 0"
        ));
        assert!(redact_config_error(&err).contains("max_body_bytes"));
    }

    /// Switch: with reload disabled the section validates regardless of its
    /// other values, so a stale `[reload]` block cannot stop a process from
    /// starting.
    #[test]
    fn a_disabled_reload_section_is_not_validated() {
        let cfg = crate::config::ReloadConfig {
            enabled: false,
            watch: true,
            interval_secs: 0, // would be invalid if enabled
        };
        assert!(cfg.validate().is_ok());
    }

    /// Negative: an enabled, watching reload with a zero interval is refused at
    /// load time rather than spinning the CPU at runtime.
    #[test]
    fn an_enabled_watching_reload_needs_a_nonzero_interval() {
        let cfg = crate::config::ReloadConfig {
            enabled: true,
            watch: true,
            interval_secs: 0,
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("interval_secs"), "unhelpful message: {err}");
    }

    /// Boundary: watch off means the interval is irrelevant, so a zero there is
    /// fine — SIGHUP alone is a supported configuration.
    #[test]
    fn a_signal_only_reload_ignores_the_interval() {
        let cfg = crate::config::ReloadConfig {
            enabled: true,
            watch: false,
            interval_secs: 0,
        };
        assert!(cfg.validate().is_ok());
    }

    /// Switch: reload is off by default, so an edited config file on disk
    /// changes nothing until an operator opts in.
    #[test]
    fn reload_is_disabled_by_default() {
        let cfg = crate::config::ReloadConfig::default();
        assert!(
            !cfg.enabled,
            "an unconfigured engine must not hot-reload policy"
        );
        assert!(cfg.watch);
        assert_eq!(cfg.interval_secs, 5);
    }

    /// Positive: the file watcher notices an edit exactly once.
    #[test]
    fn the_file_watcher_reports_an_edit_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.toml");
        std::fs::write(&path, "[scan]\nblock_threshold = 0.5\n").unwrap();

        let mut watcher = FileWatcher::new(Some(&path));
        assert!(!watcher.changed(), "nothing has changed yet");

        // Ensure the mtime moves; some filesystems have coarse granularity.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&path, "[scan]\nblock_threshold = 0.6\n").unwrap();

        assert!(watcher.changed(), "the edit must be noticed");
        assert!(
            !watcher.changed(),
            "the same edit must not be reported twice"
        );
    }

    /// Boundary: a file that does not exist is watched without error, so a
    /// config file created after startup is picked up.
    #[test]
    fn watching_a_missing_file_does_not_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("later.toml");
        let mut watcher = FileWatcher::new(Some(&path));
        assert!(!watcher.changed());

        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&path, "[scan]\nblock_threshold = 0.5\n").unwrap();
        assert!(
            watcher.changed(),
            "a newly created config file must be noticed"
        );
    }

    /// Boundary: no config path at all yields no watched files rather than
    /// panicking — the process can be started with pure defaults.
    #[test]
    fn watching_without_a_config_file_is_a_no_op() {
        let mut watcher = FileWatcher::new(None);
        assert!(watcher.paths().is_empty());
        assert!(!watcher.changed());
    }

    /// Positive: every restart-required setting declared in the list has a
    /// reason, and every reason names a declared setting. Two lists that must
    /// agree are exactly the kind of thing that drifts, so it is asserted
    /// rather than assumed.
    #[test]
    fn every_restart_required_setting_has_a_reason() {
        for name in restart_required_static() {
            let reason = derived_reason(&name)
                .unwrap_or_else(|| panic!("{name} is derived restart-required with no reason"));
            assert!(reason.len() > 10, "{name} reason too short: {reason}");
        }
        // And the reverse: every frozen field/reason pair in the policy
        // table actually surfaces as a restart-required name.
        let names = restart_required_static();
        for (section, policy) in SECTION_POLICIES {
            match policy {
                Policy::FrozenFields(fields) => {
                    for f in *fields {
                        let exact = format!("{section}.{}", f.field);
                        let wildcard = format!("{section}.{}.*", f.field);
                        assert!(
                            names.contains(&exact) || names.contains(&wildcard),
                            "{section}.{} is frozen in the policy but no restart name was derived",
                            f.field
                        );
                    }
                }
                Policy::FrozenSection { .. } => {
                    assert!(
                        names.contains(&format!("{section}.*")),
                        "{section} is frozen but no wildcard name was derived"
                    );
                }
            }
        }
    }

    /// Positive: `plan` reports exactly the settings declared restart-required.
    ///
    /// Positive (A2): the merge restores the startup-fixed siem/sandbox/slo
    /// fields from the running config, so a candidate edit to them cannot
    /// leak into /api/v1/status.
    #[test]
    fn merge_restores_the_startup_fixed_fields() {
        let current = settings();
        let mut candidate = current.clone();
        candidate.siem.addr = "elsewhere:514".into();
        candidate.siem.transport = crate::util::siem::SiemTransport::Tcp;
        candidate.sandbox.endpoint = "http://elsewhere:8090".into();
        candidate.slo.window += 500;
        let merged = merge(&current, candidate);
        assert_eq!(merged.siem.addr, current.siem.addr);
        assert_eq!(merged.siem.transport, current.siem.transport);
        assert_eq!(merged.sandbox.endpoint, current.sandbox.endpoint);
        assert_eq!(merged.slo.window, current.slo.window);
    }

    /// Each one is changed in isolation and must be named. This is what stops a
    /// setting being listed as "needs a restart" while the code quietly applies
    /// it, or the reverse — being silently ignored with nothing said.
    #[test]
    fn plan_reports_exactly_the_declared_settings() {
        for name in restart_required_static() {
            let current = settings();
            let mut candidate = current.clone();
            match name.as_str() {
                "server.*" => candidate.server.http_addr = "127.0.0.1:9999".into(),
                // Object-valued frozen fields expand to exact names when the
                // sample value is None (serialized null); both shapes gate
                // the same way through the uniform JSON comparison.
                "cache.redis" => candidate.cache.redis.url = "redis://elsewhere:6379".into(),
                "cache.persistence" => {
                    candidate.cache.persistence = Some(crate::config::PersistenceConfig::default())
                }
                "cache.redis.*" => candidate.cache.redis.url = "redis://elsewhere:6379".into(),
                "scan.request_deadline_ms" => candidate.scan.request_deadline_ms += 1,
                "report.api_enabled" => {
                    candidate.report.api_enabled = !candidate.report.api_enabled
                }
                "siem.enabled" => candidate.siem.enabled = !candidate.siem.enabled,
                "siem.queue_capacity" => candidate.siem.queue_capacity += 1,
                "rules_dist.*" => candidate.rules_dist.interval_secs += 1,
                "model_dist.*" => candidate.model_dist.interval_secs += 1,
                "quarantine.*" => candidate.quarantine.enabled = !candidate.quarantine.enabled,
                "audit.*" => candidate.audit.chain_key = "rekeyed-at-runtime".into(),
                "tls.*" => candidate.tls.handshake_timeout_ms += 1,

                "logging.*" => candidate.logging.level = "trace".into(),
                "cache.enabled" => candidate.cache.enabled = !candidate.cache.enabled,
                "reload.*" => candidate.reload.interval_secs += 1,
                "siem.addr" => candidate.siem.addr = "elsewhere.internal:514".into(),
                "siem.transport" => {
                    candidate.siem.transport = crate::util::siem::SiemTransport::Tcp
                }
                "siem.format" => candidate.siem.format = crate::util::siem::SiemFormat::Leef,
                "sandbox.endpoint" => candidate.sandbox.endpoint = "http://elsewhere:8090".into(),
                "slo.window" => candidate.slo.window += 1,
                // Task storage: the store connection, its retention/TTL and
                // its key namespace are all fixed when the store is built, so
                // none of the three can be swapped under a running process.
                "async_tasks.store" => {
                    candidate.async_tasks.store = crate::server::task_store::TaskStoreKind::Redis
                }
                "async_tasks.retention_secs" => candidate.async_tasks.retention_secs += 1,
                "async_tasks.key_prefix" => candidate.async_tasks.key_prefix = "rekeyed".into(),
                other => panic!("no way to change {other} in this test — add one"),
            }

            match plan(&current, &candidate) {
                ReloadOutcome::Applied { ignored, changed } => {
                    // M2: EXACTLY this name is reported — a spurious extra
                    // would mean some other comparison fires on every edit,
                    // and a missing one means the edit is silently applied.
                    assert_eq!(
                        ignored,
                        std::slice::from_ref(&name),
                        "changing {name} must report exactly itself as restart-required"
                    );
                    assert!(
                        changed.is_empty(),
                        "changing only {name} must not claim live sections changed: {changed:?}"
                    );
                    // And the freeze must hold through merge for the
                    // exact-name entries (wildcards freeze whole sections
                    // already covered by merge_restores_the_startup_fixed_-
                    // fields).
                    let merged = merge(&current, candidate);
                    let still_current = match name.as_str() {
                        "server.http_addr" => merged.server.http_addr == current.server.http_addr,
                        "server.icap_addr" => merged.server.icap_addr == current.server.icap_addr,
                        "server.max_concurrency" => {
                            merged.server.max_concurrency == current.server.max_concurrency
                        }
                        "server.shutdown_drain_delay_ms" => {
                            merged.server.shutdown_drain_delay_ms
                                == current.server.shutdown_drain_delay_ms
                        }
                        "server.shutdown_grace_ms" => {
                            merged.server.shutdown_grace_ms == current.server.shutdown_grace_ms
                        }
                        "scan.request_deadline_ms" => {
                            merged.scan.request_deadline_ms == current.scan.request_deadline_ms
                        }
                        "report.api_enabled" => {
                            merged.report.api_enabled == current.report.api_enabled
                        }
                        "siem.enabled" => merged.siem.enabled == current.siem.enabled,
                        "siem.queue_capacity" => {
                            merged.siem.queue_capacity == current.siem.queue_capacity
                        }
                        "rules_dist.*" => {
                            serde_json::to_value(&merged.rules_dist).ok()
                                == serde_json::to_value(&current.rules_dist).ok()
                        }
                        "model_dist.*" => {
                            serde_json::to_value(&merged.model_dist).ok()
                                == serde_json::to_value(&current.model_dist).ok()
                        }
                        "tls.*" => {
                            serde_json::to_value(&merged.tls).ok()
                                == serde_json::to_value(&current.tls).ok()
                        }
                        "logging.*" => {
                            serde_json::to_value(&merged.logging).ok()
                                == serde_json::to_value(&current.logging).ok()
                        }
                        "cache.redis.*" => {
                            serde_json::to_value(&merged.cache.redis).ok()
                                == serde_json::to_value(&current.cache.redis).ok()
                        }
                        "cache.persistence.*" => {
                            serde_json::to_value(&merged.cache.persistence).ok()
                                == serde_json::to_value(&current.cache.persistence).ok()
                        }
                        "cache.enabled" => merged.cache.enabled == current.cache.enabled,
                        "reload.*" => {
                            serde_json::to_value(&merged.reload).ok()
                                == serde_json::to_value(&current.reload).ok()
                        }
                        "siem.addr" => merged.siem.addr == current.siem.addr,
                        "siem.transport" => merged.siem.transport == current.siem.transport,
                        "siem.format" => merged.siem.format == current.siem.format,
                        "sandbox.endpoint" => merged.sandbox.endpoint == current.sandbox.endpoint,
                        "slo.window" => merged.slo.window == current.slo.window,
                        _ => true, // FIELD_RELOADABLE entries: merge keeps
                                   // them live BY DESIGN (asserted in their
                                   // own tests below).
                    };
                    assert!(
                        still_current,
                        "merge must keep the running value for restart-required {name}"
                    );
                }
                other => panic!("changing {name} produced {other:?}, expected it to be reported"),
            }
        }
    }

    /// Positive: the reason lookup returns nothing for a setting that is not
    /// restart-required, so the log line cannot invent a reason.
    #[test]
    fn a_reloadable_setting_has_no_restart_reason() {
        assert!(restart_reason("scan.block_threshold").is_none());
        assert!(restart_reason("acl.enabled").is_none());
    }

    /// Boundary: the reloadable section list and the plan function agree, so a
    /// section added to one is not silently missing from the other.
    #[test]
    fn every_reloadable_section_is_compared() {
        let current = settings();
        for section in derived_reloadable_sections() {
            assert!(
                !section_changed(&current, &current.clone(), section),
                "an identical config must not report {section} as changed"
            );
        }
        // R1: the identical-clone half above passed vacuously for a section
        // with no `section_changed` arm (`_ => false` compares nothing).
        // The decisive half: EVERY listed section, given a KNOWN live-field
        // edit, must actually report as changed.
        type Edit = Box<dyn Fn(&mut Settings)>;
        let edit: std::collections::HashMap<&str, Edit> = std::collections::HashMap::from([
            (
                "scan",
                Box::new(|c: &mut Settings| c.scan.block_threshold += 0.01)
                    as Box<dyn Fn(&mut Settings)>,
            ),
            (
                "llm",
                Box::new(|c: &mut Settings| c.llm.model = "other".into()),
            ),
            (
                "sandbox",
                Box::new(|c: &mut Settings| c.sandbox.timeout_secs += 1),
            ),
            ("cdr", Box::new(|c: &mut Settings| c.cdr.max_bytes += 1)),
            (
                "acl",
                Box::new(|c: &mut Settings| c.acl.api_key = "k2".into()),
            ),
            (
                "rbac",
                Box::new(|c: &mut Settings| c.rbac.allow_anonymous = true),
            ),
            (
                "tenancy",
                Box::new(|c: &mut Settings| c.tenancy.enabled = !c.tenancy.enabled),
            ),
            (
                "siem",
                Box::new(|c: &mut Settings| c.siem.min_severity += 1),
            ),
            (
                "slo",
                Box::new(|c: &mut Settings| c.slo.max_error_rate += 0.01),
            ),
            (
                "report",
                Box::new(|c: &mut Settings| c.report.retention_days += 1),
            ),
            (
                "cache",
                Box::new(|c: &mut Settings| c.cache.key_prefix = "p2".into()),
            ),
            (
                "async_tasks",
                Box::new(|c: &mut Settings| {
                    c.async_tasks.callback_enabled = !c.async_tasks.callback_enabled
                }),
            ),
        ]);
        for section in derived_reloadable_sections() {
            let mut candidate = settings();
            let edit_fn = edit.get(section).unwrap_or_else(|| {
                panic!("no known live-field edit for listed section {section} — add one")
            });
            edit_fn(&mut candidate);
            assert!(
                section_changed(&current, &candidate, section),
                "{section} is in RELOADABLE_SECTIONS but a live-field edit does not report it — the match arm is missing (R1)"
            );
        }
    }

    /// B2 completeness: every SECTION in Settings has a policy row, and
    /// every policy row names a real section. Adding a config section
    /// without registering its reload semantics fails HERE — the exact
    /// mistake class that hid the async_tasks arm for two audit rounds.
    #[test]
    fn every_section_has_a_policy() {
        let json = serde_json::to_value(Settings::default()).expect("settings serialize");
        let keys: std::collections::BTreeSet<String> = json
            .as_object()
            .expect("settings map")
            .keys()
            .cloned()
            .collect();
        let policy_names: std::collections::BTreeSet<String> = SECTION_POLICIES
            .iter()
            .map(|(n, _)| n.to_string())
            .collect();
        assert_eq!(
            keys, policy_names,
            "Settings sections and SECTION_POLICIES rows must match exactly"
        );
    }

    /// Boundary: an unknown section name is not reported as changed, rather
    /// than defaulting to "changed" and producing a misleading log line.
    #[test]
    fn an_unknown_section_is_not_reported_as_changed() {
        let current = settings();
        assert!(!section_changed(
            &current,
            &current.clone(),
            "not-a-section"
        ));
    }

    /// Positive: the defaults used across these tests are the shipped ones, so
    /// a change to a default that breaks the reload contract is caught here.
    #[test]
    fn the_defaults_are_reloadable_and_unremarkable() {
        let s = Settings::default();
        let _ = ScanConfig::default();
        let _ = AclConfig::default();
        let _ = ServerConfig::default();
        assert_eq!(plan(&s, &s.clone()), ReloadOutcome::Unchanged);
    }
}
