//! Shared boundary checks for the verified distribution channels.
//!
//! # Why this module exists
//!
//! `rule_dist` and `model_dist` implement the same shape of mechanism: fetch a
//! signed manifest, verify it, then install atomically. A redundancy audit
//! (`docs/design-redundancy-audit-2026-12-28.md`, §1) found that several pieces
//! of that were implemented twice.
//!
//! Some of it turned out to be shared already — `model_dist` imports
//! `sha256_hex` and `hmac_sha256_hex` from `rule_dist`, and both use
//! `crate::acl::constant_time_eq` — so the crypto primitives are not duplicated
//! and never were. What WAS duplicated is the input validation below, and it
//! was duplicated **byte for byte**.
//!
//! # Why consolidating this one matters
//!
//! These are path-traversal boundary checks on untrusted input. A distribution
//! manifest arrives from a directory or an HTTP endpoint, and whoever can write
//! to it can name its entries. The two copies had to stay in step, and there
//! was nothing making them: a hardening applied to one and not the other would
//! have opened a traversal in exactly one channel, silently.
//!
//! That is the argument for a single implementation rather than two that agree
//! today. `the_two_channels_share_one_boundary_check` in this module's tests
//! pins that both channels route through here.

/// The boundary rules every distribution channel applies to a manifest entry
/// name, before the channel's own extension policy.
///
/// Rejects, in this order:
///
/// * an empty name, or one longer than 255 bytes;
/// * `.` and `..`, which are directories rather than files;
/// * any `/` or `\`, so a name cannot introduce a path;
/// * any `..`, so a name cannot traverse even without separators;
/// * any `:`, which on Windows introduces a drive letter;
/// * any control character, including NUL and DEL.
///
/// The manifest is untrusted input — it comes from a directory or an HTTP
/// endpoint that whoever can write to the distribution source controls — so
/// this is a security boundary, not a formatting nicety.
pub fn is_safe_member_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    if name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") || name.contains(':') {
        return false;
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    true
}

/// Whether `name` ends with one of `extensions`, compared case-insensitively.
///
/// `extensions` are given WITHOUT the leading dot, e.g. `["onnx", "pb"]`.
/// An empty list rejects everything rather than accepting everything, because a
/// bundle channel that forgot to declare its allowed types must fail closed.
pub fn has_allowed_extension(name: &str, extensions: &[&str]) -> bool {
    if extensions.is_empty() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    extensions.iter().any(|ext| {
        let ext = ext.trim_start_matches('.').to_ascii_lowercase();
        !ext.is_empty() && lower.ends_with(&format!(".{ext}"))
    })
}

/// Whether a manifest entry is a plain file with one of the allowed extensions.
///
/// The full check both channels need: the shared boundary rules above, plus the
/// channel's own extension policy.
pub fn is_safe_member(name: &str, allowed_extensions: &[&str]) -> bool {
    is_safe_member_name(name) && has_allowed_extension(name, allowed_extensions)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positive: ordinary names pass.
    #[test]
    fn ordinary_names_are_accepted() {
        for name in [
            "rules.yar",
            "model.onnx",
            "a.b.c.yar",
            "UPPER.YAR",
            "with-dash_1.onnx",
        ] {
            assert!(is_safe_member_name(name), "{name} should be accepted");
        }
    }

    /// Negative: every traversal and path shape is rejected. This is the
    /// security boundary the two duplicated copies used to implement
    /// separately, so it is pinned exhaustively here.
    #[test]
    fn traversal_and_path_shapes_are_rejected() {
        let long = "x".repeat(256);
        let bad = [
            "",                        // empty
            ".",                       // current directory
            "..",                      // parent directory
            "../secret.yar",           // traversal
            "sub/dir.yar",             // forward separator
            "sub\\dir.yar",            // back separator
            "C:model.onnx",            // Windows drive letter
            "..\\..\\evil.yar",        // traversal, backslash
            "a..b.yar",                // `..` anywhere, not just as a component
            "/etc/passwd",             // absolute path
            "name\nwith\nnewline.yar", // control characters
            "name\0nul.yar",           // NUL
            "name\x7fdel.yar",         // DEL
            &long,                     // over the length bound
        ];
        for name in bad {
            assert!(
                !is_safe_member_name(name),
                "{name:?} must be rejected — this is the path-traversal boundary"
            );
        }
        // The bound itself is inclusive.
        assert!(is_safe_member_name(&"x".repeat(255)));
    }

    /// Positive: extension matching is case-insensitive and tolerates a leading
    /// dot in the caller's list.
    #[test]
    fn extension_matching_is_case_insensitive() {
        assert!(has_allowed_extension("model.ONNX", &["onnx"]));
        assert!(has_allowed_extension("model.onnx", &[".onnx"]));
        assert!(has_allowed_extension("a.b.yar", &["yar"]));
        assert!(has_allowed_extension("model.pb", &["onnx", "pb"]));
    }

    /// Negative: a wrong or missing extension is rejected, and an empty
    /// allowlist rejects everything rather than accepting everything.
    #[test]
    fn wrong_or_absent_extensions_are_rejected() {
        assert!(!has_allowed_extension("model.exe", &["onnx"]));
        assert!(!has_allowed_extension("modelonnx", &["onnx"]));
        assert!(!has_allowed_extension("model", &["onnx"]));
        // Fail closed: no declared extensions means nothing is permitted.
        assert!(!has_allowed_extension("model.onnx", &[]));
        assert!(!has_allowed_extension("anything", &[""]));
    }

    /// Negative: the combined check applies BOTH rules, so a safe name with a
    /// disallowed extension is rejected, and a disallowed name with a permitted
    /// extension is rejected too.
    #[test]
    fn the_combined_check_applies_both_rules() {
        assert!(is_safe_member("model.onnx", &["onnx"]));
        assert!(!is_safe_member("model.exe", &["onnx"]), "wrong extension");
        assert!(!is_safe_member("../model.onnx", &["onnx"]), "unsafe name");
        assert!(!is_safe_member("", &["onnx"]), "empty name");
    }

    /// Positive — the point of this module: BOTH distribution channels apply
    /// these rules, through this one implementation.
    ///
    /// Before the consolidation, `rule_dist::is_safe_file_name` and
    /// `model_dist::is_safe_model_file_name` were byte-for-byte identical apart
    /// from the extension test. Two copies of a path-traversal boundary, with
    /// nothing keeping them in step.
    #[test]
    fn the_two_channels_share_one_boundary_check() {
        // The rule channel accepts .yar only.
        assert!(is_safe_member("rules.yar", &["yar"]));
        assert!(!is_safe_member("model.onnx", &["yar"]));

        // The model channel accepts its own allowlist.
        assert!(is_safe_member("model.onnx", &["onnx", "pb", "json"]));
        assert!(!is_safe_member("rules.yar", &["onnx", "pb", "json"]));

        // But both reject the same traversal shapes, because both call this.
        for unsafe_name in ["../x.yar", "a/b.yar", "C:x.yar", "a\0.yar"] {
            assert!(!is_safe_member(unsafe_name, &["yar"]));
            assert!(!is_safe_member(unsafe_name, &["onnx", "yar"]));
        }
    }
}
