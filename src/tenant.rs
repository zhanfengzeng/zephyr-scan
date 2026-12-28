//! Multi-tenant policy isolation.
//!
//! One engine instance often serves several tenants — business units, customers
//! behind a shared gateway, or separate integration pipelines. Each has its
//! own risk appetite, so each needs its own thresholds, actions and
//! exceptions, without one tenant's policy becoming another's.
//!
//! # The security problem this module has to solve
//!
//! A tenant identifier that the *caller* chooses is not a tenant identifier at
//! all — it is an escalation vector. If anyone can send
//! `X-Zephyr-Tenant: permissive`, then per-tenant policy means an attacker
//! picks the weakest policy in the configuration.
//!
//! So tenant identity is resolved in a fixed order of decreasing trust, and
//! **the untrusted source is off by default**:
//!
//! | Order | Source | Trusted? | When |
//! |---|---|---|---|
//! | 1 | API key → `tenant` binding | Yes | `rbac.enabled` and the key declares a tenant |
//! | 2 | Tenant header | **Only if explicitly enabled** | `tenancy.trust_tenant_header = true` |
//! | 3 | None | — | Falls back to `default_policy` |
//!
//! `trust_tenant_header` defaults to **false**. Turn it on only when something
//! you control — a reverse proxy that has already authenticated the caller —
//! sets that header and strips any inbound copy. A key's tenant binding always
//! wins: a caller holding a key bound to `acme` cannot become `widgets` by
//! sending a header.
//!
//! # What a tenant policy can override
//!
//! | Knob | Effect |
//! |---|---|
//! | `enabled` | Kill switch — `false` rejects every request for that tenant |
//! | `block_threshold` / `suspect_threshold` | Per-tenant scoring |
//! | `shadow_mode` | Evaluate policy without enforcing it |
//! | `action_malicious` | `block` or `quarantine` |
//! | `exception_rule_prefixes` | Per-tenant false-positive suppression |
//! | `allowed_types` | Precheck format allowlist |
//! | `max_body_bytes` | Per-tenant size ceiling |
//! | `cdr_enabled` | Whether this tenant may request reconstruction |
//!
//! Every field is optional; `None` means *inherit the global value*. A tenant
//! policy is applied to a **copy** of the global [`ScanConfig`], so one
//! tenant's settings can never leak into another's request, and the global
//! configuration is never mutated at runtime.
//!
//! # Fail-closed details
//!
//! - An **unknown tenant** gets `default_policy`, not the most permissive
//!   configured policy.
//! - With `require_tenant = true`, a request that resolves to no tenant at all
//!   is rejected rather than silently served under the default.
//! - Threshold overrides are validated: a tenant cannot configure
//!   `suspect_threshold > block_threshold`, which would make the verdict
//!   ladder incoherent.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::config::{ActionOnMalicious, ScanConfig};

/// Per-tenant policy overrides. Every field is optional; `None` inherits the
/// global setting.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct TenantPolicy {
    /// Tenant kill switch. `Some(false)` rejects every request for this
    /// tenant with 403. `None` or `Some(true)` serves normally.
    pub enabled: Option<bool>,
    /// Score at or above which the payload is malicious.
    pub block_threshold: Option<f32>,
    /// Score at or above which the payload is suspicious.
    pub suspect_threshold: Option<f32>,
    /// Compute verdicts but never enforce — record-only evaluation.
    pub shadow_mode: Option<bool>,
    /// What happens to a malicious verdict.
    pub action_malicious: Option<ActionOnMalicious>,
    /// Rule-id prefixes suppressed for this tenant (known false positives).
    pub exception_rule_prefixes: Option<Vec<String>>,
    /// Precheck format allowlist (`xml`, `hl7`, `json`). Empty = unrestricted.
    pub allowed_types: Option<Vec<String>>,
    /// Per-tenant payload size ceiling (bytes).
    pub max_body_bytes: Option<usize>,
    /// Whether this tenant may use the CDR endpoint.
    pub cdr_enabled: Option<bool>,
    /// Free-text note for operators. Never used in decisions.
    pub note: String,
}

impl TenantConfig {
    /// Check the tenancy settings and every tenant's policy.
    ///
    /// Moved out of `Settings::validate`; messages unchanged.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.header.trim().is_empty() {
            return Err(crate::Error::Other(anyhow::anyhow!(
                "tenancy.header must be set when tenancy.enabled is true"
            )));
        }
        for (id, policy) in &self.tenants {
            policy.validate(id)?;
        }
        Ok(())
    }
}

impl TenantPolicy {
    /// Whether this tenant is switched on. Defaults to on when unspecified.
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }

    /// Check the policy for internal coherence.
    ///
    /// A tenant whose suspect threshold exceeds its block threshold would make
    /// the verdict ladder incoherent, so it is rejected at load time rather
    /// than producing surprising verdicts at runtime.
    pub fn validate(&self, tenant: &str) -> crate::Result<()> {
        if let (Some(suspect), Some(block)) = (self.suspect_threshold, self.block_threshold) {
            if suspect > block {
                return Err(crate::Error::Other(anyhow::anyhow!(
                    "tenancy.tenants.{tenant}: suspect_threshold ({suspect}) must not exceed block_threshold ({block})"
                )));
            }
        }
        for (name, value) in [
            ("block_threshold", self.block_threshold),
            ("suspect_threshold", self.suspect_threshold),
        ] {
            if let Some(v) = value {
                if !(0.0..=1.0).contains(&v) {
                    return Err(crate::Error::Other(anyhow::anyhow!(
                        "tenancy.tenants.{tenant}: {name} ({v}) must be between 0.0 and 1.0"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Tenancy settings, loaded from the `[tenancy]` config section.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct TenantConfig {
    /// Master switch. Off by default: every request is served under the
    /// global policy, exactly as before.
    pub enabled: bool,
    /// Header carrying the tenant id, e.g. `x-zephyr-tenant`.
    pub header: String,
    /// **Trust the tenant header.** Off by default, and it should stay off
    /// unless a proxy you control sets this header and strips any inbound
    /// copy. With it on, any caller can name any tenant — including the most
    /// permissive one configured.
    pub trust_tenant_header: bool,
    /// Reject requests that resolve to no tenant at all, instead of serving
    /// them under the default policy.
    pub require_tenant: bool,
    /// Policy applied when no tenant resolves, or the tenant is unknown.
    /// Keep this the **strictest** policy you are willing to serve, because
    /// it is what an unrecognised caller receives.
    pub default_policy: TenantPolicy,
    /// Per-tenant overrides, keyed by tenant id.
    pub tenants: HashMap<String, TenantPolicy>,
}

impl Default for TenantConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            header: "x-zephyr-tenant".to_string(),
            trust_tenant_header: false,
            require_tenant: false,
            default_policy: TenantPolicy::default(),
            tenants: HashMap::new(),
        }
    }
}

/// Where a resolved tenant came from. Recorded in the audit trail so an
/// operator can tell key-derived identity from a trusted-proxy header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantSource {
    /// Bound to the caller's API key — the trusted path.
    ApiKey,
    /// Taken from the tenant header, which requires `trust_tenant_header`.
    Header,
    /// No tenant resolved; the default policy applies.
    Default,
}

impl TenantSource {
    pub fn as_str(self) -> &'static str {
        match self {
            TenantSource::ApiKey => "api_key",
            TenantSource::Header => "header",
            TenantSource::Default => "default",
        }
    }
}

/// The resolved tenant for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTenant {
    /// Tenant id, or `None` when the default policy applies.
    pub id: Option<String>,
    pub source: TenantSource,
}

impl ResolvedTenant {
    /// The label recorded in audit and SIEM events.
    pub fn label(&self) -> &str {
        self.id.as_deref().unwrap_or("default")
    }
}

/// Resolve the tenant for a request.
///
/// `key_tenant` is the binding from the caller's API key (always trusted).
/// `header_value` is the raw tenant header, used only when
/// `trust_tenant_header` is set. A key binding always wins, so a caller
/// cannot escalate by sending a header.
pub fn resolve(
    key_tenant: Option<&str>,
    header_value: Option<&str>,
    cfg: &TenantConfig,
) -> ResolvedTenant {
    if !cfg.enabled {
        return ResolvedTenant {
            id: None,
            source: TenantSource::Default,
        };
    }

    // 1. The key binding is authoritative and cannot be overridden.
    if let Some(tenant) = key_tenant {
        if !tenant.is_empty() {
            return ResolvedTenant {
                id: Some(tenant.to_string()),
                source: TenantSource::ApiKey,
            };
        }
    }

    // 2. The header is only consulted when explicitly trusted.
    if cfg.trust_tenant_header {
        if let Some(raw) = header_value {
            let trimmed = raw.trim();
            if is_valid_tenant_id(trimmed) {
                return ResolvedTenant {
                    id: Some(trimmed.to_string()),
                    source: TenantSource::Header,
                };
            }
        }
    }

    // 3. No tenant — the default policy applies.
    ResolvedTenant {
        id: None,
        source: TenantSource::Default,
    }
}

/// Tenant ids are restricted to a conservative character set.
///
/// The id reaches log lines, audit events and SIEM records, so it is
/// validated rather than sanitised: a value containing control characters,
/// whitespace or separators is rejected outright and the default policy is
/// used instead.
fn is_valid_tenant_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// The policy in force for a resolved tenant.
///
/// An unknown tenant receives `default_policy` — never another tenant's
/// policy, and never the most permissive one configured.
pub fn policy_for<'a>(resolved: &ResolvedTenant, cfg: &'a TenantConfig) -> &'a TenantPolicy {
    match &resolved.id {
        Some(id) => cfg.tenants.get(id).unwrap_or(&cfg.default_policy),
        None => &cfg.default_policy,
    }
}

/// Build the effective scan configuration for a tenant.
///
/// Returns a **copy** of `base` with the tenant's overrides applied. The global
/// configuration is never mutated, so concurrent requests for different
/// tenants cannot observe each other's policy.
pub fn effective_scan_config(base: &ScanConfig, policy: &TenantPolicy) -> ScanConfig {
    let mut cfg = base.clone();

    if let Some(v) = policy.block_threshold {
        cfg.block_threshold = v;
    }
    if let Some(v) = policy.suspect_threshold {
        cfg.suspect_threshold = v;
    }
    if let Some(v) = policy.shadow_mode {
        cfg.shadow_mode = v;
    }
    if let Some(v) = policy.action_malicious {
        cfg.action_malicious = v;
    }
    if let Some(v) = &policy.exception_rule_prefixes {
        cfg.exception_rule_prefixes = v.clone();
    }
    if let Some(v) = &policy.allowed_types {
        cfg.precheck_allowed_types = v.clone();
    }
    if let Some(v) = policy.max_body_bytes {
        cfg.max_body_bytes = v;
    }

    cfg
}

/// Whether a tenant may use the CDR endpoint, given the global setting.
///
/// Both must allow it: CDR is opt-in globally, and a tenant can only narrow
/// that, never widen it.
pub fn cdr_permitted(global_enabled: bool, policy: &TenantPolicy) -> bool {
    global_enabled && policy.cdr_enabled.unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> TenantPolicy {
        TenantPolicy::default()
    }

    fn cfg() -> TenantConfig {
        let mut tenants = HashMap::new();
        tenants.insert(
            "acme".to_string(),
            TenantPolicy {
                block_threshold: Some(0.9),
                shadow_mode: Some(true),
                ..Default::default()
            },
        );
        tenants.insert(
            "widgets".to_string(),
            TenantPolicy {
                block_threshold: Some(0.5),
                ..Default::default()
            },
        );
        TenantConfig {
            enabled: true,
            trust_tenant_header: false,
            tenants,
            ..Default::default()
        }
    }

    // ── Resolution and trust ────────────────────────────────────────────

    /// Positive: a tenant bound to the API key is resolved, and the source is
    /// recorded as the trusted path.
    #[test]
    fn key_binding_resolves_tenant() {
        let r = resolve(Some("acme"), None, &cfg());
        assert_eq!(r.id.as_deref(), Some("acme"));
        assert_eq!(r.source, TenantSource::ApiKey);
        assert_eq!(r.label(), "acme");
    }

    /// Negative: an untrusted header is ignored when trust_tenant_header is
    /// off — the default, and the property that stops a caller from choosing
    /// the weakest configured policy.
    #[test]
    fn untrusted_header_is_ignored() {
        let c = cfg();
        assert!(!c.trust_tenant_header, "header trust must default to off");
        let r = resolve(None, Some("widgets"), &c);
        assert_eq!(r.id, None, "untrusted header must not resolve a tenant");
        assert_eq!(r.source, TenantSource::Default);
    }

    /// Positive: the header is honoured once explicitly trusted.
    #[test]
    fn trusted_header_resolves_tenant() {
        let c = TenantConfig {
            trust_tenant_header: true,
            ..cfg()
        };
        let r = resolve(None, Some("widgets"), &c);
        assert_eq!(r.id.as_deref(), Some("widgets"));
        assert_eq!(r.source, TenantSource::Header);
    }

    /// Negative: a key binding wins over the header, so a caller holding a key
    /// for one tenant cannot become another by sending a header.
    #[test]
    fn key_binding_overrides_header() {
        let c = TenantConfig {
            trust_tenant_header: true,
            ..cfg()
        };
        let r = resolve(Some("acme"), Some("widgets"), &c);
        assert_eq!(r.id.as_deref(), Some("acme"));
        assert_eq!(r.source, TenantSource::ApiKey);
    }

    /// Switch: with tenancy disabled, no tenant ever resolves.
    #[test]
    fn disabled_tenancy_resolves_default() {
        let c = TenantConfig::default();
        assert!(!c.enabled);
        let r = resolve(Some("acme"), Some("acme"), &c);
        assert_eq!(r.id, None);
        assert_eq!(r.source, TenantSource::Default);
        assert_eq!(r.label(), "default");
    }

    /// Boundary: a tenant id with separators or control characters is
    /// rejected rather than sanitised, so it cannot reach a log line.
    #[test]
    fn malformed_tenant_id_is_rejected() {
        let c = TenantConfig {
            trust_tenant_header: true,
            ..cfg()
        };
        for bad in ["", "  ", "a b", "a\nb", "a/b", "x\"y", &"t".repeat(65)] {
            let r = resolve(None, Some(bad), &c);
            assert_eq!(r.id, None, "should reject {bad:?}");
        }
        // Surrounding whitespace on an otherwise valid id is tolerated.
        let r = resolve(None, Some("  widgets  "), &c);
        assert_eq!(r.id.as_deref(), Some("widgets"));
    }

    // ── Policy selection ────────────────────────────────────────────────

    /// Positive: a known tenant gets its own policy.
    #[test]
    fn known_tenant_gets_its_policy() {
        let c = cfg();
        let r = resolve(Some("acme"), None, &c);
        assert_eq!(policy_for(&r, &c).block_threshold, Some(0.9));
    }

    /// Negative: an unknown tenant gets the DEFAULT policy, never another
    /// tenant's — and in particular never the most permissive one configured.
    #[test]
    fn unknown_tenant_gets_default_policy() {
        let c = cfg();
        let r = resolve(Some("stranger"), None, &c);
        let p = policy_for(&r, &c);
        assert_eq!(
            p.block_threshold, None,
            "must inherit global, not a tenant's"
        );
        assert!(p.is_enabled());
    }

    // ── Policy application ──────────────────────────────────────────────

    /// Positive: overrides are applied to the effective config.
    #[test]
    fn overrides_are_applied() {
        let base = ScanConfig::default();
        let p = TenantPolicy {
            block_threshold: Some(0.95),
            suspect_threshold: Some(0.4),
            shadow_mode: Some(true),
            action_malicious: Some(ActionOnMalicious::Quarantine),
            exception_rule_prefixes: Some(vec!["rule.fp".into()]),
            allowed_types: Some(vec!["xml".into()]),
            max_body_bytes: Some(1024),
            ..Default::default()
        };
        let eff = effective_scan_config(&base, &p);
        assert_eq!(eff.block_threshold, 0.95);
        assert_eq!(eff.suspect_threshold, 0.4);
        assert!(eff.shadow_mode);
        assert_eq!(eff.action_malicious, ActionOnMalicious::Quarantine);
        assert_eq!(eff.exception_rule_prefixes, vec!["rule.fp".to_string()]);
        assert_eq!(eff.precheck_allowed_types, vec!["xml".to_string()]);
        assert_eq!(eff.max_body_bytes, 1024);
    }

    /// Negative: an empty policy changes nothing — every knob is inherited.
    #[test]
    fn empty_policy_inherits_everything() {
        let base = ScanConfig::default();
        let eff = effective_scan_config(&base, &policy());
        assert_eq!(eff.block_threshold, base.block_threshold);
        assert_eq!(eff.suspect_threshold, base.suspect_threshold);
        assert_eq!(eff.shadow_mode, base.shadow_mode);
        assert_eq!(eff.max_body_bytes, base.max_body_bytes);
        assert_eq!(eff.action_malicious, base.action_malicious);
    }

    /// Positive: applying a policy never mutates the global config, so
    /// concurrent tenants cannot observe each other's settings.
    #[test]
    fn applying_policy_does_not_mutate_base() {
        let base = ScanConfig::default();
        let before = base.block_threshold;
        let p = TenantPolicy {
            block_threshold: Some(0.11),
            ..Default::default()
        };
        let _ = effective_scan_config(&base, &p);
        assert_eq!(
            base.block_threshold, before,
            "base config must be unchanged"
        );
    }

    /// Negative: a tenant cannot widen CDR beyond the global setting — both
    /// must allow it.
    #[test]
    fn cdr_cannot_be_widened_by_a_tenant() {
        let allow = TenantPolicy {
            cdr_enabled: Some(true),
            ..Default::default()
        };
        // Globally off → tenant cannot enable it.
        assert!(!cdr_permitted(false, &allow));
        // Globally on, tenant silent → permitted.
        assert!(cdr_permitted(true, &policy()));
        // Globally on, tenant opts out → refused.
        let deny = TenantPolicy {
            cdr_enabled: Some(false),
            ..Default::default()
        };
        assert!(!cdr_permitted(true, &deny));
    }

    // ── Kill switch and validation ──────────────────────────────────────

    /// Switch: a tenant can be switched off entirely.
    #[test]
    fn tenant_kill_switch_is_honoured() {
        assert!(policy().is_enabled(), "unspecified means enabled");
        let off = TenantPolicy {
            enabled: Some(false),
            ..Default::default()
        };
        assert!(!off.is_enabled());
    }

    /// Negative: an incoherent threshold pair is rejected at load time.
    #[test]
    fn incoherent_thresholds_are_rejected() {
        let p = TenantPolicy {
            suspect_threshold: Some(0.9),
            block_threshold: Some(0.5),
            ..Default::default()
        };
        assert!(p.validate("acme").is_err());
    }

    /// Negative: an out-of-range threshold is rejected.
    #[test]
    fn out_of_range_threshold_is_rejected() {
        let p = TenantPolicy {
            block_threshold: Some(1.5),
            ..Default::default()
        };
        assert!(p.validate("acme").is_err());
        let p = TenantPolicy {
            suspect_threshold: Some(-0.1),
            ..Default::default()
        };
        assert!(p.validate("acme").is_err());
    }

    /// Boundary: a coherent, partially specified policy validates.
    #[test]
    fn valid_policy_passes_validation() {
        let p = TenantPolicy {
            suspect_threshold: Some(0.3),
            block_threshold: Some(0.8),
            ..Default::default()
        };
        assert!(p.validate("acme").is_ok());
        assert!(policy().validate("empty").is_ok());
    }

    /// Positive: the tenant source has stable identifiers for the audit trail.
    #[test]
    fn tenant_source_identifiers_are_stable() {
        assert_eq!(TenantSource::ApiKey.as_str(), "api_key");
        assert_eq!(TenantSource::Header.as_str(), "header");
        assert_eq!(TenantSource::Default.as_str(), "default");
    }
}
