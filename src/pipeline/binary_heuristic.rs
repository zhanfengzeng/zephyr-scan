//! Stage 4.6 — Binary structural heuristics (L1.5 for binaries).
//!
//! Analyzes PE and ELF executables for structural anomalies that indicate
//! malware or packed/encrypted payloads. Uses `goblin` for header parsing.
//!
//! # Checks
//!
//! | Check | Config key | Description |
//! |---|---|---|
//! | Section entropy | `binary_heuristic_section_entropy_threshold` | High-entropy sections (packing indicator) |
//! | Suspicious imports | `binary_heuristic_detect_suspicious_imports` | Suspicious API combinations |
//! | RWX sections | `binary_heuristic_detect_rwx_sections` | Writable+executable sections |
//! | Overlay data | `binary_heuristic_detect_overlay` | Data appended after the binary |

use goblin::pe::PE;
use goblin::Object;

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Run binary heuristic analysis on raw bytes.
///
/// Returns detected anomalies. Empty when disabled or not an executable.
pub fn analyze(body: &[u8], cfg: &ScanConfig) -> Vec<Finding> {
    if !cfg.binary_heuristic_enabled {
        return vec![];
    }

    let mut findings = Vec::new();

    let object = match Object::parse(body) {
        Ok(obj) => obj,
        Err(_) => return findings, // Not a recognized binary
    };

    match object {
        Object::PE(pe) => analyze_pe(&pe, body, cfg, &mut findings),
        Object::Elf(elf) => analyze_elf(&elf, body, cfg, &mut findings),
        _ => {}
    }

    findings
}

/// Analyze PE (Windows executable) structural anomalies.
fn analyze_pe(pe: &PE, raw: &[u8], cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    // Check section entropy (packing indicator).
    if cfg.binary_heuristic_detect_packing {
        check_section_entropy_pe(pe, raw, cfg, findings);
        check_packer_section_names(pe, findings);
    }

    // Check RWX sections.
    if cfg.binary_heuristic_detect_rwx_sections {
        check_rwx_sections_pe(pe, findings);
    }

    // Check suspicious imports.
    if cfg.binary_heuristic_detect_suspicious_imports {
        check_suspicious_imports_pe(pe, findings);
    }

    // Check overlay data.
    if cfg.binary_heuristic_detect_overlay {
        check_overlay_pe(pe, raw, findings);
    }
}

/// Analyze ELF (Linux executable) structural anomalies.
fn analyze_elf(elf: &goblin::elf::Elf, raw: &[u8], cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    // Check section entropy.
    if cfg.binary_heuristic_detect_packing {
        check_section_entropy_elf(elf, raw, cfg, findings);
    }

    // Check RWX sections.
    if cfg.binary_heuristic_detect_rwx_sections {
        check_rwx_sections_elf(elf, findings);
    }
}

/// Detect high-entropy PE sections (packing/encryption indicator).
fn check_section_entropy_pe(pe: &PE, raw: &[u8], cfg: &ScanConfig, findings: &mut Vec<Finding>) {
    for section in &pe.sections {
        let name = section.name().unwrap_or("<unknown>").to_string();
        let data_start = section.pointer_to_raw_data as usize;
        let data_size = section.size_of_raw_data as usize;

        if data_start + data_size > raw.len() || data_size == 0 {
            continue;
        }

        let data = &raw[data_start..data_start + data_size];
        let entropy = shannon_entropy(data);

        if entropy > cfg.binary_heuristic_section_entropy_threshold {
            findings.push(Finding::new(
                Engine::Rule,
                "binary.high_entropy_section",
                Severity::Warn,
                format!(
                    "PE section '{name}' entropy {entropy:.2} exceeds threshold {:.2} (possible packing/encryption)",
                    cfg.binary_heuristic_section_entropy_threshold
                ),
            ));
        }
    }
}

/// Detect known packer section names.
fn check_packer_section_names(pe: &PE, findings: &mut Vec<Finding>) {
    const PACKER_SECTIONS: &[&str] = &[
        "UPX0", "UPX1", "UPX2", ".upx", ".aspack", ".adata", ".nsp0", ".nsp1", ".packed", "MEW",
        ".mpress1", ".mpress2", ".petite", ".rlpack",
    ];

    for section in &pe.sections {
        let name = section.name().unwrap_or("");
        if PACKER_SECTIONS.iter().any(|p| name.eq_ignore_ascii_case(p)) {
            findings.push(Finding::new(
                Engine::Rule,
                "binary.packer_section",
                Severity::Warn,
                format!("PE section '{name}' matches known packer signature"),
            ));
        }
    }
}

/// Detect writable+executable PE sections.
fn check_rwx_sections_pe(pe: &PE, findings: &mut Vec<Finding>) {
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

    for section in &pe.sections {
        let characteristics = section.characteristics;
        if characteristics & IMAGE_SCN_MEM_EXECUTE != 0
            && characteristics & IMAGE_SCN_MEM_WRITE != 0
        {
            let name = section.name().unwrap_or("<unknown>").to_string();
            findings.push(Finding::new(
                Engine::Rule,
                "binary.rwx_section",
                Severity::Warn,
                format!("PE section '{name}' is both writable and executable"),
            ));
        }
    }
}

/// Detect suspicious import combinations in PE files.
fn check_suspicious_imports_pe(pe: &PE, findings: &mut Vec<Finding>) {
    // Collect all imported function names.
    let imports: Vec<String> = pe
        .imports
        .iter()
        .map(|imp| imp.name.to_lowercase())
        .collect();

    // Suspicious combinations that indicate process injection, anti-debug, etc.
    let suspicious_combos: &[(&str, &[&str], &str)] = &[
        (
            "process_injection",
            &["virtualalloc", "writeprocessmemory", "createremotethread"],
            "process injection API combination (VirtualAlloc + WriteProcessMemory + CreateRemoteThread)",
        ),
        (
            "process_injection_nt",
            &["ntwritevirtualmemory", "ntcreatethread"],
            "native process injection API combination",
        ),
        (
            "anti_debug",
            &["isdebuggerpresent", "checkremotedebuggerpresent"],
            "anti-debugging API combination",
        ),
        (
            "anti_debug_timing",
            &["queryperformancecounter", "gettickcount"],
            "timing-based anti-debugging",
        ),
        (
            "keylogging",
            &["getasynckeystate", "getkeystate", "setwindowshookex"],
            "keylogging API combination",
        ),
        (
            "crypto_ransomware",
            &["cryptencrypt", "cryptdecrypt"],
            "crypto API combination (possible ransomware)",
        ),
    ];

    for (_name, required_apis, description) in suspicious_combos {
        let all_present = required_apis
            .iter()
            .all(|api| imports.iter().any(|imp| imp == *api));
        if all_present {
            findings.push(Finding::new(
                Engine::Rule,
                "binary.suspicious_imports",
                Severity::Warn,
                format!("suspicious import combination: {description}"),
            ));
        }
    }
}

/// Detect overlay data (data appended after the PE image).
fn check_overlay_pe(pe: &PE, raw: &[u8], findings: &mut Vec<Finding>) {
    // Calculate the end of the PE image based on section data.
    let max_section_end = pe
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);

    if max_section_end > 0 && max_section_end < raw.len() {
        let overlay_size = raw.len() - max_section_end;
        // Only flag significant overlays (> 1 KB).
        if overlay_size > 1024 {
            findings.push(Finding::new(
                Engine::Rule,
                "binary.overlay_data",
                Severity::Warn,
                format!(
                    "PE has {} bytes of overlay data appended after the image",
                    overlay_size
                ),
            ));
        }
    }
}

/// Detect high-entropy ELF sections.
fn check_section_entropy_elf(
    elf: &goblin::elf::Elf,
    raw: &[u8],
    cfg: &ScanConfig,
    findings: &mut Vec<Finding>,
) {
    for section in &elf.section_headers {
        let name = elf
            .shdr_strtab
            .get_at(section.sh_name)
            .unwrap_or("<unknown>")
            .to_string();
        let data_start = section.sh_offset as usize;
        let data_size = section.sh_size as usize;

        if data_start + data_size > raw.len() || data_size == 0 {
            continue;
        }

        let data = &raw[data_start..data_start + data_size];
        let entropy = shannon_entropy(data);

        if entropy > cfg.binary_heuristic_section_entropy_threshold {
            findings.push(Finding::new(
                Engine::Rule,
                "binary.high_entropy_section",
                Severity::Warn,
                format!(
                    "ELF section '{name}' entropy {entropy:.2} exceeds threshold {:.2} (possible packing/encryption)",
                    cfg.binary_heuristic_section_entropy_threshold
                ),
            ));
        }
    }
}

/// Detect writable+executable ELF sections.
fn check_rwx_sections_elf(elf: &goblin::elf::Elf, findings: &mut Vec<Finding>) {
    const SHF_WRITE: u64 = 0x1;
    const SHF_EXECINSTR: u64 = 0x4;

    for section in &elf.section_headers {
        let flags = section.sh_flags;
        if flags & SHF_WRITE != 0 && flags & SHF_EXECINSTR != 0 {
            let name = elf
                .shdr_strtab
                .get_at(section.sh_name)
                .unwrap_or("<unknown>")
                .to_string();
            findings.push(Finding::new(
                Engine::Rule,
                "binary.rwx_section",
                Severity::Warn,
                format!("ELF section '{name}' is both writable and executable"),
            ));
        }
    }
}

/// Compute Shannon entropy of a byte sequence (bits per byte).
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0f64;

    for &count in &freq {
        if count == 0 {
            continue;
        }
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }

    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ScanConfig {
        ScanConfig {
            binary_enabled: true,
            binary_heuristic_enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn disabled_returns_empty() {
        let cfg = ScanConfig {
            binary_heuristic_enabled: false,
            ..cfg()
        };
        let elf = [0x7F, 0x45, 0x4C, 0x46];
        assert!(analyze(&elf, &cfg).is_empty());
    }

    #[test]
    fn non_binary_returns_empty() {
        let data = b"<?xml version=\"1.0\"?><root/>";
        assert!(analyze(data, &cfg()).is_empty());
    }

    #[test]
    fn entropy_of_uniform_data_is_high() {
        let data: Vec<u8> = (0..=255).collect();
        assert!(shannon_entropy(&data) > 7.0);
    }

    #[test]
    fn entropy_of_constant_data_is_zero() {
        let data = vec![42u8; 100];
        assert!(shannon_entropy(&data) < 0.01);
    }

    #[test]
    fn entropy_of_english_text_is_moderate() {
        let text = b"The quick brown fox jumps over the lazy dog";
        let entropy = shannon_entropy(text);
        assert!(entropy > 3.0 && entropy < 5.0);
    }
}
