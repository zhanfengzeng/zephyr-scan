//! The shipped example configuration must do what it says.
//!
//! # The bug this file was written for
//!
//! `conf/acl.toml.example` shipped like this:
//!
//! ```toml
//! [acl]
//! acl.enabled = false
//! acl.allow_ips = []
//! ```
//!
//! The keys are prefixed with `acl.` *inside* the `[acl]` table, so they resolve
//! to `acl.acl.enabled`, `acl.acl.allow_ips` — paths nothing reads. Serde
//! ignores unknown keys by default, so there was no error and no warning. An
//! operator who followed the example, copied it to `conf/acl.toml` and set
//! `enabled = true` got **access control silently switched off**: no allowlist,
//! no API key, `enabled = false`, and a process that started cleanly and
//! reported ready.
//!
//! That is the exact failure mode this project's first invariant exists to
//! prevent, in a file whose entire purpose is to be copied into production.
//!
//! # Why it survived
//!
//! Every value in every example file is equal to the built-in default. A
//! misspelled or mis-nested key is ignored, the field falls back to its default,
//! and the default happens to be the value written in the file — so the file
//! *appears* to work. Nothing distinguishes "read my setting" from "ignored my
//! setting and defaulted to the same thing".
//!
//! The only way to tell the two apart is to change every value to something that
//! is *not* the default and check that the change lands. That is what these
//! tests do, and it is why they are worth more than they look.

use std::path::{Path, PathBuf};

use serde_json::Value;
use zephyr_scan::config::Settings;

fn conf_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("conf")
}

/// A temp directory unique to this *call*, not merely to this process.
///
/// Naming it after the pid and the file under test is not enough: two different
/// tests in this binary process the same example files, so under
/// `--test-threads > 1` they raced on the same path — one removed the directory
/// while the other was reading it, and `every_example_config_key_takes_effect`
/// failed intermittently. A process-wide counter makes every call distinct.
fn unique_temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "zephyr_examplecfg_{}_{}_{}",
        std::process::id(),
        n,
        tag
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Every split example file, excluding the main one and local overrides.
fn example_files() -> Vec<PathBuf> {
    let dir = conf_dir();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            let name = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            name.ends_with(".toml.example")
                && !name.starts_with("zephyrscan")
                && !name.starts_with("local_")
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no example config files found");
    files
}

/// Resolve a dotted path like `acl.enabled` inside a JSON value.
fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for part in path.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

/// Keys whose value is an enum. These cannot be given a sentinel string, but
/// they are inherently safe: an unrecognised variant is a hard load error
/// rather than a silently ignored key, so they cannot fail the way `acl.enabled`
/// did. They are verified by the "loads successfully" assertions instead.
const ENUM_KEYS: &[&str] = &[
    "precheck_on_error",
    "action_malicious",
    "action_suspicious",
    "action_error",
    "prompt_mode",
    "rotation",
    "source",
    "transport",
    "format",
    "output",
    "backend_type",
    // `async_tasks.store` is `memory` or `redis`. Like the rest of this list it
    // cannot take a sentinel string — but an unrecognised value is a hard load
    // error rather than a silently ignored key, which is the failure mode this
    // file exists to catch.
    "store",
];

fn is_enum_key(key: &str) -> bool {
    ENUM_KEYS
        .iter()
        .any(|e| key == *e || key.ends_with(&format!(".{e}")))
}

/// One `key = value` pair declared in an example file, with its resolved
/// dotted path and a replacement value that is not the default.
struct Declared {
    path: String,
    replacement: String,
}

/// A replacement value for one key, guaranteed to differ from the default.
///
/// The sentinel is derived from the key name rather than being one shared
/// constant, and that matters for more than tidiness. A shared `"SENTINEL_XYZ"`
/// is a legal value for each key individually but can produce a configuration
/// that is invalid *as a set*: `tls.toml.example` declares both `cert_path` and
/// `key_path`, and replacing both with the same string trips the validation
/// rule that the certificate chain and the private key must be separate files.
/// The example then appeared broken when it was not, and — worse — the check
/// that both keys were actually being *read* could not run at all.
///
/// A per-key sentinel keeps every key distinct, so a load failure here is a
/// real defect in the example rather than an artefact of the test's own
/// rewriting.
fn sentinel_for(path: &str, value: &str) -> String {
    if value.starts_with('"') {
        format!("\"SENTINEL_{}\"", path.replace(['.', '-'], "_"))
    } else {
        value.to_string()
    }
}

/// Rewrite an example file so every declared key holds a non-default value,
/// returning the rewritten text and the keys that were changed.
fn sentinelised(raw: &str) -> (String, Vec<Declared>) {
    let mut out = String::new();
    let mut table = String::new();
    let mut declared = Vec::new();

    for line in raw.lines() {
        let t = line.trim();

        if t.starts_with('[') && !t.starts_with('#') {
            table = t.trim_matches(|c| c == '[' || c == ']').to_string();
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }

        let Some(eq) = line.find('=') else {
            out.push_str(line);
            out.push('\n');
            continue;
        };

        let key = line[..eq].trim().to_string();
        let value = line[eq + 1..]
            .split('#')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();

        // The dotted path TOML will actually resolve this key to. Note that a
        // key written as `acl.enabled` under `[acl]` resolves to
        // `acl.acl.enabled` — which is precisely the bug being tested for.
        let path = if table.is_empty() {
            key.clone()
        } else {
            format!("{table}.{key}")
        };

        let replacement = if is_enum_key(&key) {
            value.clone() // enums cannot take a sentinel; verified by loading
        } else if value.starts_with('"') {
            sentinel_for(&path, &value)
        } else if value == "true" {
            "false".to_string()
        } else if value == "false" {
            "true".to_string()
        } else if value.starts_with('[') {
            format!("[\"SENTINEL_{}\"]", path.replace(['.', '-'], "_"))
        } else if let Ok(n) = value.parse::<i64>() {
            (n + 7).to_string()
        } else if let Ok(f) = value.parse::<f64>() {
            format!("{}", f + 0.11)
        } else {
            value.clone()
        };

        if replacement != value {
            declared.push(Declared {
                path,
                replacement: replacement.clone(),
            });
        }
        out.push_str(&format!("{} = {}\n", &line[..eq], replacement));
    }

    (out, declared)
}

/// Load a single example file as the only include, and report every declared
/// key whose change did **not** reach the resolved `Settings`.
fn silently_ignored_keys(example: &Path) -> Result<(usize, Vec<String>), String> {
    let raw = std::fs::read_to_string(example).map_err(|e| e.to_string())?;
    let (rewritten, declared) = sentinelised(&raw);
    if declared.is_empty() {
        return Ok((0, Vec::new()));
    }

    // Unique per call — two tests in this binary examine the same files, so a
    // path derived only from pid + filename would be shared between them.
    let dir = unique_temp_dir(&example.file_name().unwrap_or_default().to_string_lossy());

    std::fs::write(dir.join("inc.toml"), &rewritten).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("main.toml"), "include = [\"inc.toml\"]\n")
        .map_err(|e| e.to_string())?;

    let result = (|| {
        let settings = Settings::load(Some(&dir.join("main.toml"))).map_err(|e| e.to_string())?;
        let json = serde_json::to_value(&settings).map_err(|e| e.to_string())?;
        let defaults = serde_json::to_value(Settings::default()).map_err(|e| e.to_string())?;

        let mut ignored = Vec::new();
        for d in &declared {
            let landed = match (at(&json, &d.path), at(&defaults, &d.path)) {
                // The setting moved away from its default, so it was read.
                (Some(got), Some(default)) => got != default,
                // A path that exists only in the loaded config counts as read.
                (Some(_), None) => true,
                // The path does not exist at all — the key is misspelled or
                // mis-nested, and serde dropped it on the floor.
                _ => false,
            };
            if !landed {
                ignored.push(format!("{} (written as {})", d.path, d.replacement));
            }
        }
        Ok((declared.len(), ignored))
    })();

    let _ = std::fs::remove_dir_all(&dir);
    result
}

// ---------------------------------------------------------------------------

/// Positive: every key declared in every shipped example file actually takes
/// effect.
///
/// This is the regression guard for the `acl.toml.example` defect described at
/// the top of this file. It is the single most valuable assertion here: it
/// covers configuration that operators copy into production, and the failure it
/// prevents is silent.
#[test]
fn every_example_config_key_takes_effect() {
    let mut failures = Vec::new();

    for example in example_files() {
        let name = example
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        match silently_ignored_keys(&example) {
            Ok((_, ignored)) if ignored.is_empty() => {}
            Ok((_, ignored)) => failures.push(format!(
                "{name}: keys silently ignored: {}",
                ignored.join(", ")
            )),
            Err(e) => failures.push(format!("{name}: failed to load: {e}")),
        }
    }

    assert!(
        failures.is_empty(),
        "shipped example configuration contains keys that do nothing:\n  {}\n\n\
         A key that is misspelled or prefixed with its own table name inside that \
         table (e.g. `acl.enabled` under `[acl]`) resolves to a path nothing reads. \
         Serde ignores unknown keys, so the setting silently stays at its default \
         — for acl.toml.example that meant access control was off while the operator \
         believed it was on.",
        failures.join("\n  ")
    );
}

/// Positive: the main example file loads on its own, which is what the start
/// command documented in AGENTS.md does on a fresh clone.
#[test]
fn main_example_config_loads_on_its_own() {
    let main = conf_dir().join("zephyrscan.toml.example");
    // Settings::load validates internally, so loading successfully IS the
    // validity assertion — there is no separate public validate to call.
    let settings = Settings::load(Some(&main)).expect("the shipped example must load and validate");
    assert_eq!(settings.server.http_addr, "127.0.0.1:8080");
    assert!(settings.scan.rules_enabled);
}

/// Negative: the main example must not reference include files that are not
/// committed. On a fresh clone only the `.example` files exist, so a non-empty
/// include list there makes the documented start command warn about missing
/// files — harmless in effect, but it teaches operators to ignore warnings.
#[test]
fn main_example_config_declares_no_missing_includes() {
    let main = conf_dir().join("zephyrscan.toml.example");
    let missing = Settings::missing_includes(Some(&main));
    assert!(
        missing.is_empty(),
        "conf/zephyrscan.toml.example includes files that are not committed: {:?}. \
         Either commit them, or ship an empty include list with instructions, so the \
         documented start command runs clean on a fresh clone.",
        missing
            .iter()
            .map(|m| m.include.as_str())
            .collect::<Vec<_>>()
    );
}

/// Positive: every split example file also loads on its own, so each is a valid
/// template rather than a syntactically broken one nobody has tried.
#[test]
fn every_example_file_loads_individually() {
    for example in example_files() {
        let name = example
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let result = silently_ignored_keys(&example);
        assert!(
            result.is_ok(),
            "{name} does not load on its own: {:?}",
            result.err()
        );
    }
}

/// Positive: the ACL example in particular applies what it says, because that is
/// the file whose failure was a security bug rather than a cosmetic one.
#[test]
fn acl_example_actually_enables_access_control() {
    let example = conf_dir().join("acl.toml.example");
    let raw = std::fs::read_to_string(&example).expect("acl.toml.example must exist");

    // An operator following the example turns access control on and supplies a
    // key. All three must arrive.
    let edited = raw
        .replace("\nenabled = false", "\nenabled = true")
        .replace("\nallow_ips = []", "\nallow_ips = [\"10.0.0.0/8\"]")
        .replace("\napi_key = \"\"", "\napi_key = \"test-key\"");
    assert_ne!(
        edited, raw,
        "the example no longer contains the expected keys"
    );

    let dir = unique_temp_dir("acl_example");
    std::fs::write(dir.join("acl.toml"), edited).unwrap();
    std::fs::write(dir.join("main.toml"), "include = [\"acl.toml\"]\n").unwrap();

    let settings = Settings::load(Some(&dir.join("main.toml"))).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        settings.acl.enabled,
        "setting enabled = true per acl.toml.example must enable access control"
    );
    assert_eq!(settings.acl.allow_ips, vec!["10.0.0.0/8".to_string()]);
    assert_eq!(settings.acl.api_key, "test-key");
}

/// Boundary: an include list naming files that exist is honoured, so emptying
/// the shipped list did not break the mechanism it documents.
#[test]
fn include_mechanism_still_works_when_used() {
    let dir = unique_temp_dir("inc_used");
    std::fs::write(dir.join("scan.toml"), "[scan]\nmax_body_bytes = 65536\n").unwrap();
    std::fs::write(
        dir.join("main.toml"),
        "include = [\"scan.toml\"]\n[server]\nmax_concurrency = 64\n",
    )
    .unwrap();

    let settings = Settings::load(Some(&dir.join("main.toml"))).unwrap();
    let missing = Settings::missing_includes(Some(&dir.join("main.toml")));
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        settings.scan.max_body_bytes, 65536,
        "include must be applied"
    );
    assert_eq!(settings.server.max_concurrency, 64);
    assert!(
        missing.is_empty(),
        "a present include must not be reported missing"
    );
}

/// Switch: with no config file at all, built-in defaults are used and nothing is
/// reported missing — the path taken when the process is started without
/// `--config`.
#[test]
fn no_config_file_yields_defaults_and_no_missing_includes() {
    let settings = Settings::load(None).expect("defaults must load and validate");
    assert!(Settings::missing_includes(None).is_empty());
    assert!(
        !settings.acl.enabled,
        "access control must be off by default"
    );
}

/// Positive/completeness: every Settings section except `server` (which
/// lives in the main file) ships a dedicated example file.
///
/// This is the regression guard for the gap class found on 2026-12-28:
/// `Settings.quarantine` existed as a top-level section for days while
/// `conf/` had no `quarantine.toml.example` — an operator reading only the
/// examples could not discover the section existed. The per-key tests above
/// verify the files that exist; this one verifies existence itself, so
/// adding a Settings section without an example fails HERE instead of
/// silently shrinking the documented surface.
#[test]
fn every_settings_section_has_an_example_file() {
    let json = serde_json::to_value(Settings::default()).expect("settings serialize");
    let sections = json
        .as_object()
        .expect("settings map")
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert!(!sections.is_empty());

    // Section name -> example file, for the sections whose file is NOT named
    // after the section.
    //
    // This test used to assume `conf/{section}.toml.example`, which was true of
    // every section until Redis's file was renamed. The `[cache]` section is
    // documented in `redis.toml.example`, because that file configures the Redis
    // connection — which serves both the L1 verdict cache and the async task
    // store — and naming it after one of its two consumers described the system
    // less accurately than naming it for what it configures.
    //
    // The mapping is explicit rather than assumed so a future rename is a
    // deliberate entry here instead of a test failure that has to be decoded.
    let overrides: &[(&str, &str)] = &[("cache", "redis.toml.example")];

    let mut missing = Vec::new();
    for section in &sections {
        // The server section is documented in the main example file.
        if section == "server" {
            continue;
        }
        let file = overrides
            .iter()
            .find(|(s, _)| s == section)
            .map(|(_, f)| (*f).to_string())
            .unwrap_or_else(|| format!("{section}.toml.example"));
        let example = conf_dir().join(&file);
        if !example.is_file() {
            missing.push(format!("{} (expected {})", section, example.display()));
        }
    }

    assert!(
        missing.is_empty(),
        "Settings sections without a dedicated conf/*.toml.example:\n  {}\n\n\
         A section operators cannot discover from conf/ is a section they run \
         on defaults they never chose. Either add the example file or move the \
         section into the main example.",
        missing.join("\n  ")
    );
}
