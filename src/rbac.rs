//! Role-based access control (RBAC) for the HTTP API.
//!
//! The ACL in [`crate::acl`] answers *"may this caller reach the API at all?"*
//! — IP filtering and a single shared API key. RBAC answers the finer question
//! *"which parts of the API may this caller use?"*, so a scanning proxy cannot
//! roll back the rule set, and a dashboard cannot submit scans.
//!
//! Disabled by default. With `rbac.enabled = false` the engine behaves exactly
//! as before, so upgrading changes nothing until the operator opts in.
//!
//! # Roles
//!
//! | Permission | Admin | Operator | Scanner | ReadOnly |
//! |---|:--:|:--:|:--:|:--:|
//! | `Scan` — submit payloads | ✅ | ✅ | ✅ | — |
//! | `Cdr` — request reconstruction | ✅ | ✅ | ✅ | — |
//! | `ReadStatus` — status / OpenAPI | ✅ | ✅ | ✅ | ✅ |
//! | `ReadMetrics` — `/metrics` | ✅ | ✅ | — | ✅ |
//! | `ReadReports` — report and feedback reads | ✅ | ✅ | — | — |
//! | `WriteFeedback` — label FP/FN | ✅ | ✅ | — | — |
//! | `ManageRules` — reload / rollback / redo | ✅ | — | — | — |
//!
//! **`ManageRules` is Admin-only on purpose.** Replacing or rolling back the
//! rule set disables detection wholesale; an operator role that can do that is
//! an admin role with a friendlier name. Operators get everything needed to
//! run the service day to day, and nothing that can switch detection off.
//!
//! `Scanner` is what an ICAP/HTTP integration proxy holds: it may submit
//! payloads and read engine state so it can health-check, but it cannot read
//! scan reports (which describe other tenants' traffic) or touch policy.
//!
//! # Route mapping and fail-closed default
//!
//! [`required_permission`] maps method + path to a permission. An
//! **unrecognised path requires `ManageRules`** — a route added later is
//! denied to non-admins until someone deliberately classifies it, rather than
//! silently becoming reachable.
//!
//! # Key comparison
//!
//! Keys are compared with [`crate::acl::constant_time_eq`], so a caller cannot
//! recover a key byte by byte from response timings.

use serde::{Deserialize, Serialize};

/// Caller role, bound to an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Full access, including rule-set mutation.
    Admin,
    /// Runs the service: scans, reports, feedback, metrics. No rule mutation.
    Operator,
    /// Submits payloads and reads engine state. What an integration proxy holds.
    #[default]
    Scanner,
    /// Reads status and metrics only.
    ReadOnly,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Scanner => "scanner",
            Role::ReadOnly => "readonly",
        }
    }
}

/// A capability required by an API route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Submit a payload for scanning.
    Scan,
    /// Request a CDR reconstruction.
    Cdr,
    /// Read `/api/v1/status` or the OpenAPI document.
    ReadStatus,
    /// Read `/metrics`.
    ReadMetrics,
    /// Read scan reports or the feedback summary.
    ReadReports,
    /// Submit FP/FN feedback.
    WriteFeedback,
    /// Reload, roll back or redo the YARA rule set.
    ManageRules,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Scan => "scan",
            Permission::Cdr => "cdr",
            Permission::ReadStatus => "read_status",
            Permission::ReadMetrics => "read_metrics",
            Permission::ReadReports => "read_reports",
            Permission::WriteFeedback => "write_feedback",
            Permission::ManageRules => "manage_rules",
        }
    }
}

/// Whether `role` is granted `permission`.
pub fn role_allows(role: Role, permission: Permission) -> bool {
    use Permission::*;
    use Role::*;

    match role {
        // Admin holds every capability.
        Admin => true,
        // Operator runs the service but cannot disable detection.
        Operator => matches!(
            permission,
            Scan | Cdr | ReadStatus | ReadMetrics | ReadReports | WriteFeedback
        ),
        // An integration proxy: submit and health-check, nothing else.
        Scanner => matches!(permission, Scan | Cdr | ReadStatus),
        // A dashboard: observe only.
        ReadOnly => matches!(permission, ReadStatus | ReadMetrics),
    }
}

/// One API key, its role, and optionally the tenant it is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ApiKeyEntry {
    /// The secret presented in `Authorization: Bearer <key>`.
    pub key: String,
    /// Capabilities granted to this key.
    #[serde(default)]
    pub role: Role,
    /// Tenant this key acts for. When set, the tenant is taken from the key
    /// and any tenant header is ignored — the caller cannot choose.
    #[serde(default)]
    pub tenant: Option<String>,
    /// Free-text label for operators (which system holds this key).
    #[serde(default)]
    pub note: String,
}

/// RBAC settings, loaded from the `[rbac]` config section.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct RbacConfig {
    /// Master switch. When false, RBAC is not applied and the legacy ACL
    /// behaviour is unchanged.
    pub enabled: bool,
    /// Registered API keys. Empty with `enabled = true` rejects everything
    /// except the unauthenticated `/health`.
    pub keys: Vec<ApiKeyEntry>,
    /// Allow requests that present no key at all. Off by default: with RBAC
    /// on, an unidentified caller has no role and therefore no permissions.
    pub allow_anonymous: bool,
}

/// Outcome of authenticating a presented token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authenticated<'a> {
    /// The token matched a registered key.
    Key(&'a ApiKeyEntry),
    /// RBAC is off, or anonymous access is permitted.
    Anonymous,
    /// RBAC is on and the token is missing or unknown.
    Denied,
}

impl RbacConfig {
    /// Check the key list.
    ///
    /// Moved out of `Settings::validate`; messages unchanged. The
    /// anonymous-access warning stays a warning rather than an error: it is
    /// permitted, but it means unidentified callers fall back to read-only, and
    /// that is worth surfacing at every load.
    pub fn validate(&self) -> crate::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.allow_anonymous {
            tracing::warn!(
                "rbac.allow_anonymous is true; unauthenticated callers will be treated as read-only"
            );
        }
        for entry in &self.keys {
            if entry.key.is_empty() {
                return Err(crate::Error::Other(anyhow::anyhow!(
                    "rbac.keys contains an entry with an empty key"
                )));
            }
        }
        Ok(())
    }
}

/// Authenticate a presented bearer token against the configured keys.
///
/// Comparison is constant time. Every registered key is compared — the loop
/// does not short-circuit on a match — so the time taken does not reveal
/// which key prefix was correct.
pub fn authenticate<'a>(token: Option<&str>, cfg: &'a RbacConfig) -> Authenticated<'a> {
    if !cfg.enabled {
        return Authenticated::Anonymous;
    }

    let Some(token) = token else {
        return if cfg.allow_anonymous {
            Authenticated::Anonymous
        } else {
            Authenticated::Denied
        };
    };

    let mut found: Option<&ApiKeyEntry> = None;
    for entry in &cfg.keys {
        if crate::acl::constant_time_eq(token.as_bytes(), entry.key.as_bytes()) {
            found = Some(entry);
        }
    }

    match found {
        Some(entry) => Authenticated::Key(entry),
        None => {
            if cfg.allow_anonymous {
                Authenticated::Anonymous
            } else {
                Authenticated::Denied
            }
        }
    }
}

/// The role an authenticated caller holds. Anonymous callers get the least
/// privileged role, never a privileged one.
pub fn role_of(auth: Authenticated<'_>) -> Role {
    match auth {
        Authenticated::Key(entry) => entry.role,
        // Anonymous is deliberately the least privileged role. With RBAC off,
        // the permission check is skipped entirely, so this does not restrict
        // the default deployment.
        Authenticated::Anonymous => Role::ReadOnly,
        Authenticated::Denied => Role::ReadOnly,
    }
}

/// The tenant bound to this caller's key, if any.
pub fn tenant_of<'a>(auth: Authenticated<'a>) -> Option<&'a str> {
    match auth {
        Authenticated::Key(entry) => entry.tenant.as_deref(),
        _ => None,
    }
}

/// Map a request to the permission it requires.
///
/// Returns `None` for paths that need no permission at all (the liveness
/// probe). **An unrecognised path returns [`Permission::ManageRules`]** — the
/// most privileged capability — so a future route is denied to non-admins
/// until it is deliberately classified here.
pub fn required_permission(method: &str, path: &str) -> Option<Permission> {
    // The liveness and readiness probes stay reachable so orchestrators can
    // probe without holding a key (subject to `acl.require_key_for_health`).
    // A readiness probe that required a key would be useless: the load
    // balancer does not have one.
    if path == "/health" || path == "/ready" {
        return None;
    }

    let method = method.to_ascii_uppercase();

    // Scan family.
    if path == "/api/v1/scan" || path == "/api/v1/scan/batch" {
        return Some(Permission::Scan);
    }
    if path == "/api/v1/scan/async" || path.starts_with("/api/v1/scan/async/") {
        return Some(Permission::Scan);
    }
    if path == "/api/v1/scan/cdr" {
        return Some(Permission::Cdr);
    }

    // Observability.
    if path == "/metrics" {
        return Some(Permission::ReadMetrics);
    }
    if path == "/api/v1/status" || path == "/api/v1/openapi.json" {
        return Some(Permission::ReadStatus);
    }

    // Feedback: reading is a report read, writing is its own capability.
    if path == "/api/v1/feedback" {
        return Some(if method == "POST" {
            Permission::WriteFeedback
        } else {
            Permission::ReadReports
        });
    }

    // Reports.
    if path.starts_with("/api/v1/report/") {
        return Some(Permission::ReadReports);
    }

    // Rule-set mutation — and the fail-closed default for anything unknown.
    Some(Permission::ManageRules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(k: &str, role: Role, tenant: Option<&str>) -> ApiKeyEntry {
        ApiKeyEntry {
            key: k.to_string(),
            role,
            tenant: tenant.map(|t| t.to_string()),
            note: String::new(),
        }
    }

    fn cfg() -> RbacConfig {
        RbacConfig {
            enabled: true,
            keys: vec![
                key("admin-key", Role::Admin, None),
                key("op-key", Role::Operator, Some("acme")),
                key("scan-key", Role::Scanner, Some("acme")),
                key("ro-key", Role::ReadOnly, None),
            ],
            allow_anonymous: false,
        }
    }

    // ── Role / permission matrix ────────────────────────────────────────

    /// Positive: admin holds every permission.
    #[test]
    fn admin_holds_every_permission() {
        for p in [
            Permission::Scan,
            Permission::Cdr,
            Permission::ReadStatus,
            Permission::ReadMetrics,
            Permission::ReadReports,
            Permission::WriteFeedback,
            Permission::ManageRules,
        ] {
            assert!(role_allows(Role::Admin, p), "admin should hold {p:?}");
        }
    }

    /// Negative: a scanner cannot mutate rules, read reports or write
    /// feedback — the whole point of the role split.
    #[test]
    fn scanner_cannot_manage_rules_or_read_reports() {
        assert!(!role_allows(Role::Scanner, Permission::ManageRules));
        assert!(!role_allows(Role::Scanner, Permission::ReadReports));
        assert!(!role_allows(Role::Scanner, Permission::WriteFeedback));
        assert!(!role_allows(Role::Scanner, Permission::ReadMetrics));
    }

    /// Positive: a scanner can do exactly what an integration proxy needs.
    #[test]
    fn scanner_can_scan_and_read_status() {
        assert!(role_allows(Role::Scanner, Permission::Scan));
        assert!(role_allows(Role::Scanner, Permission::Cdr));
        assert!(role_allows(Role::Scanner, Permission::ReadStatus));
    }

    /// Negative: even an operator cannot disable detection by replacing the
    /// rule set — that is admin-only by design.
    #[test]
    fn operator_cannot_manage_rules() {
        assert!(!role_allows(Role::Operator, Permission::ManageRules));
        assert!(role_allows(Role::Operator, Permission::ReadReports));
        assert!(role_allows(Role::Operator, Permission::WriteFeedback));
    }

    /// Negative: read-only cannot submit scans.
    #[test]
    fn readonly_cannot_scan() {
        assert!(!role_allows(Role::ReadOnly, Permission::Scan));
        assert!(!role_allows(Role::ReadOnly, Permission::Cdr));
        assert!(role_allows(Role::ReadOnly, Permission::ReadMetrics));
        assert!(role_allows(Role::ReadOnly, Permission::ReadStatus));
    }

    // ── Authentication ──────────────────────────────────────────────────

    /// Positive: a registered key authenticates and yields its role.
    #[test]
    fn registered_key_authenticates() {
        let c = cfg();
        match authenticate(Some("op-key"), &c) {
            Authenticated::Key(entry) => {
                assert_eq!(entry.role, Role::Operator);
                assert_eq!(entry.tenant.as_deref(), Some("acme"));
            }
            other => panic!("expected key, got {other:?}"),
        }
    }

    /// Negative: an unknown key is denied.
    #[test]
    fn unknown_key_is_denied() {
        assert_eq!(authenticate(Some("nope"), &cfg()), Authenticated::Denied);
    }

    /// Negative: a missing token is denied when anonymous access is off.
    #[test]
    fn missing_token_is_denied() {
        assert_eq!(authenticate(None, &cfg()), Authenticated::Denied);
    }

    /// Switch: with RBAC disabled, every caller is anonymous and therefore
    /// unrestricted (the permission check is skipped by the middleware).
    #[test]
    fn disabled_rbac_authenticates_anonymously() {
        let c = RbacConfig::default();
        assert!(!c.enabled);
        assert_eq!(authenticate(None, &c), Authenticated::Anonymous);
        assert_eq!(authenticate(Some("anything"), &c), Authenticated::Anonymous);
    }

    /// Switch: anonymous access can be enabled explicitly.
    #[test]
    fn anonymous_access_when_permitted() {
        let c = RbacConfig {
            allow_anonymous: true,
            ..cfg()
        };
        assert_eq!(authenticate(None, &c), Authenticated::Anonymous);
    }

    /// Boundary: an empty key list with RBAC on denies every identified caller.
    #[test]
    fn empty_key_list_denies() {
        let c = RbacConfig {
            enabled: true,
            keys: vec![],
            allow_anonymous: false,
        };
        assert_eq!(authenticate(Some("x"), &c), Authenticated::Denied);
    }

    /// Boundary: an anonymous caller gets the least privileged role, never a
    /// privileged one.
    #[test]
    fn anonymous_caller_is_least_privileged() {
        assert_eq!(role_of(Authenticated::Anonymous), Role::ReadOnly);
        assert_eq!(role_of(Authenticated::Denied), Role::ReadOnly);
    }

    /// Positive: a key's tenant binding is exposed so a header cannot override it.
    #[test]
    fn key_tenant_binding_is_exposed() {
        let c = cfg();
        assert_eq!(tenant_of(authenticate(Some("scan-key"), &c)), Some("acme"));
        assert_eq!(tenant_of(authenticate(Some("admin-key"), &c)), None);
        assert_eq!(tenant_of(Authenticated::Anonymous), None);
    }

    // ── Route mapping ───────────────────────────────────────────────────

    /// Positive: routes map to the expected permissions.
    #[test]
    fn routes_map_to_expected_permissions() {
        assert_eq!(required_permission("GET", "/health"), None);
        assert_eq!(
            required_permission("GET", "/ready"),
            None,
            "the readiness probe must need no key — a load balancer has none"
        );
        assert_eq!(
            required_permission("POST", "/api/v1/scan"),
            Some(Permission::Scan)
        );
        assert_eq!(
            required_permission("POST", "/api/v1/scan/cdr"),
            Some(Permission::Cdr)
        );
        assert_eq!(
            required_permission("GET", "/api/v1/status"),
            Some(Permission::ReadStatus)
        );
        assert_eq!(
            required_permission("GET", "/metrics"),
            Some(Permission::ReadMetrics)
        );
        assert_eq!(
            required_permission("POST", "/api/v1/feedback"),
            Some(Permission::WriteFeedback)
        );
        assert_eq!(
            required_permission("GET", "/api/v1/feedback"),
            Some(Permission::ReadReports)
        );
        assert_eq!(
            required_permission("POST", "/api/v1/rules/rollback"),
            Some(Permission::ManageRules)
        );
    }

    /// Fail-closed: an unrecognised path requires the most privileged
    /// capability, so a future route is not silently reachable.
    #[test]
    fn unknown_route_requires_manage_rules() {
        assert_eq!(
            required_permission("GET", "/api/v1/something-new"),
            Some(Permission::ManageRules)
        );
        assert_eq!(
            required_permission("POST", "/"),
            Some(Permission::ManageRules)
        );
    }

    /// Boundary: method matching is case-insensitive.
    #[test]
    fn method_matching_is_case_insensitive() {
        assert_eq!(
            required_permission("post", "/api/v1/feedback"),
            Some(Permission::WriteFeedback)
        );
    }

    /// Positive: roles and permissions have stable identifiers for logs and
    /// error messages.
    #[test]
    fn identifiers_are_stable() {
        assert_eq!(Role::Admin.as_str(), "admin");
        assert_eq!(Role::ReadOnly.as_str(), "readonly");
        assert_eq!(Permission::ManageRules.as_str(), "manage_rules");
    }
}
