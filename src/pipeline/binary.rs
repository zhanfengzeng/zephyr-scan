//! Stage 2a — Binary format detection and routing.
//!
//! Detects whether a payload is a binary format (PE, ELF, archives, etc.)
//! and routes it to the appropriate analysis path. This runs before the
//! structured document parser.
//!
//! # Detection
//!
//! Uses `infer` for magic-byte detection, supplemented by custom checks
//! for archive formats. Detection is based on content, not declared
//! Content-Type, so callers cannot bypass it with mislabeled headers.
//!
//! # Routing
//!
//! | Detected type | Path |
//! |---|---|
//! | XML / HL7 / JSON / text | Structured path (existing pipeline) |
//! | PE / ELF / Mach-O | Binary heuristic analysis |
//! | ZIP / TAR / GZIP | Unpack, then recurse |
//! | 7z / RAR | Reject (fail-closed) |
//! | Unknown binary | Rule matching only |

use crate::config::ScanConfig;
use crate::pipeline::{Engine, Finding, Severity};

/// Detected binary format category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryType {
    /// Windows PE executable.
    Pe,
    /// Linux ELF executable.
    Elf,
    /// macOS Mach-O binary.
    MachO,
    /// ZIP archive.
    Zip,
    /// TAR archive.
    Tar,
    /// GZIP compressed stream.
    Gzip,
    /// 7z archive (rejected by default).
    SevenZ,
    /// RAR archive (rejected by default).
    Rar,
    /// OLE compound document (legacy Office: .doc/.xls/.ppt).
    Ole,
    /// PDF document.
    Pdf,
    /// RTF document (`{\rtf`) — an OLE-carrying attack vector in its own
    /// right (P2-2).
    Rtf,
    /// Microsoft cabinet archive (`MSCF`) — no unpacking support, rejected
    /// fail-closed (P2-2).
    Cab,
    /// Windows shell link (`.lnk`) — an executable launcher dressed as a
    /// document (P2-2).
    Lnk,
    /// Other binary format not specifically categorized.
    Other,
}

impl BinaryType {
    /// Returns `true` if this type should be unpacked and recursed.
    pub fn is_archive(&self) -> bool {
        // SevenZ belongs here: the recursive unpack path has a dedicated
        // `unpack_7z` arm that was unreachable while this gate excluded it,
        // so 7z payloads were never expanded (their entries never scanned).
        matches!(self, Self::Zip | Self::Tar | Self::Gzip | Self::SevenZ)
    }

    /// Returns `true` if this type is an executable format.
    pub fn is_executable(&self) -> bool {
        matches!(self, Self::Pe | Self::Elf | Self::MachO)
    }

    /// String representation for config matching.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
            Self::Ole => "ole",
            Self::Pdf => "pdf",
            Self::Rtf => "rtf",
            Self::Cab => "cab",
            Self::Lnk => "lnk",
            Self::Other => "other",
        }
    }
}

/// Result of binary format detection.
#[derive(Debug)]
pub enum DetectionResult {
    /// Payload is a structured document (XML/HL7/JSON/text).
    Structured,
    /// Payload is a binary file.
    Binary(BinaryType),
    /// Payload format could not be determined.
    Unknown,
}

/// Detect the format of a payload.
///
/// This is the primary entry point for format routing. It checks both
/// content-type headers and magic bytes to determine whether the payload
/// should follow the structured or binary analysis path.
pub fn detect(body: &[u8], content_type: Option<&str>) -> DetectionResult {
    if body.is_empty() {
        return DetectionResult::Unknown;
    }

    // 1. Check magic bytes directly first (fastest, most reliable).
    if body.len() >= 4 {
        let magic = &body[..4];
        match magic {
            // ZIP: PK\x03\x04
            [0x50, 0x4B, 0x03, 0x04] => return DetectionResult::Binary(BinaryType::Zip),
            // GZIP: \x1f\x8b
            [0x1F, 0x8B, _, _] => return DetectionResult::Binary(BinaryType::Gzip),
            // 7z: 7z\xbc\xaf
            [0x37, 0x7A, 0xBC, 0xAF] => return DetectionResult::Binary(BinaryType::SevenZ),
            // RAR: Rar!
            [0x52, 0x61, 0x72, 0x21] => return DetectionResult::Binary(BinaryType::Rar),
            // ELF: \x7fELF
            [0x7F, 0x45, 0x4C, 0x46] => return DetectionResult::Binary(BinaryType::Elf),
            // Mach-O (32-bit): \xfe\xed\xfa\xce
            [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE] => {
                return DetectionResult::Binary(BinaryType::MachO)
            }
            // Mach-O (64-bit): \xfe\xed\xfa\xcf
            [0xFE, 0xED, 0xFA, 0xCF] | [0xCF, 0xFA, 0xED, 0xFE] => {
                return DetectionResult::Binary(BinaryType::MachO)
            }
            // Microsoft cabinet: MSCF
            [0x4D, 0x53, 0x43, 0x46] => return DetectionResult::Binary(BinaryType::Cab),
            _ => {}
        }
    }

    // RTF: `{\rtf` (before the generic `{` structured guess below — RTF
    // carries embedded OLE objects and needs its own handling) (P2-2).
    if body.len() >= 5 && &body[..5] == b"{\\rtf" {
        return DetectionResult::Binary(BinaryType::Rtf);
    }

    // Windows shell link: 20-byte GUID header
    // 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46
    if body.len() >= 20
        && body[..20]
            == [
                0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ]
    {
        return DetectionResult::Binary(BinaryType::Lnk);
    }

    // 2. Check magic bytes via `infer`.
    if let Some(inferred) = infer::get(body) {
        let mime = inferred.mime_type();
        match mime {
            // Structured document types
            m if m.starts_with("text/") => return DetectionResult::Structured,
            m if m.contains("xml") => return DetectionResult::Structured,
            m if m.contains("json") => return DetectionResult::Structured,

            // Binary types
            m if m.contains("zip") || m.contains("java-archive") => {
                return DetectionResult::Binary(BinaryType::Zip);
            }
            m if m.contains("gzip") || m.contains("x-gzip") => {
                return DetectionResult::Binary(BinaryType::Gzip);
            }
            m if m.contains("x-tar") => {
                return DetectionResult::Binary(BinaryType::Tar);
            }
            m if m.contains("x-7z") => {
                return DetectionResult::Binary(BinaryType::SevenZ);
            }
            m if m.contains("x-rar") || m.contains("vnd.rar") => {
                return DetectionResult::Binary(BinaryType::Rar);
            }
            m if m.contains("x-dosexec") || m.contains("x-msdownload") => {
                return DetectionResult::Binary(BinaryType::Pe);
            }
            m if m.contains("x-elf") || m.contains("x-executable") => {
                return DetectionResult::Binary(BinaryType::Elf);
            }
            m if m.contains("x-mach-binary") => {
                return DetectionResult::Binary(BinaryType::MachO);
            }
            _ => {}
        }
    }

    // 3. Check PE signature (MZ header).
    if body.len() >= 2 && body[0] == 0x4D && body[1] == 0x5A {
        return DetectionResult::Binary(BinaryType::Pe);
    }

    // 4. Check TAR (ustar magic at offset 257).
    if body.len() >= 263 && &body[257..262] == b"ustar" {
        return DetectionResult::Binary(BinaryType::Tar);
    }

    // 5. Check OLE compound document (legacy Office: .doc/.xls/.ppt).
    //    Magic: D0 CF 11 E0 A1 B1 1A E1
    if body.len() >= 8
        && body[0] == 0xD0
        && body[1] == 0xCF
        && body[2] == 0x11
        && body[3] == 0xE0
        && body[4] == 0xA1
        && body[5] == 0xB1
        && body[6] == 0x1A
        && body[7] == 0xE1
    {
        return DetectionResult::Binary(BinaryType::Ole);
    }

    // 6. Check PDF signature (%PDF-).
    if body.len() >= 5 && &body[0..5] == b"%PDF-" {
        return DetectionResult::Binary(BinaryType::Pdf);
    }

    // 7. Content BEFORE every header claim (M7 + R13): the bytes win.
    //    `Content-Type: application/zip` over a JSON body routes by what
    //    the payload IS, and so does `application/json` over random binary
    //    (it falls through to Unknown here, not Structured) — matching the
    //    CDR contract: a caller cannot talk any layer into the wrong
    //    handler by relabelling.
    if looks_like_structured(body) {
        return DetectionResult::Structured;
    }

    // 8. Header claims, structured AND binary alike, apply only to content
    //    the sniff could not classify.
    if let Some(ct) = content_type {
        if crate::pipeline::parser::structured_kind_from_content_type(ct).is_some() {
            return DetectionResult::Structured;
        }
        let ct_lower = ct.to_ascii_lowercase();
        if ct_lower.contains("zip") {
            return DetectionResult::Binary(BinaryType::Zip);
        }
        if ct_lower.contains("gzip") || ct_lower.contains("x-gzip") {
            return DetectionResult::Binary(BinaryType::Gzip);
        }
        if ct_lower.contains("x-tar") {
            return DetectionResult::Binary(BinaryType::Tar);
        }
        if ct_lower.contains("octet-stream") {
            return DetectionResult::Binary(BinaryType::Other);
        }
    }

    DetectionResult::Unknown
}

/// Check if the payload looks like a structured document by content.
fn looks_like_structured(body: &[u8]) -> bool {
    // R6: the shared sniffer decides — the private copy here was the third
    // variant (512-byte window, no whitespace trim, `MSH` without the
    // field separator).
    !matches!(
        crate::pipeline::parser::sniff_structured_kind(body),
        crate::pipeline::parser::Format::Unknown
    )
}

/// Check if a binary type is allowed by the configuration.
pub fn is_allowed(binary_type: &BinaryType, cfg: &ScanConfig) -> bool {
    if !cfg.binary_enabled {
        return false;
    }

    if cfg.binary_allowed_types.is_empty() {
        return true; // Empty allowlist = all types allowed
    }

    cfg.binary_allowed_types
        .iter()
        .any(|t| t.eq_ignore_ascii_case(binary_type.as_str()))
}

/// Whether a RAR archive will actually be unpacked, rather than rejected.
///
/// True only when the `rar-support` cargo feature is compiled in **and**
/// `cfg.rar_unpack_enabled` is set. Either being false means a RAR cannot be
/// unpacked here, and an undecidable container must be rejected rather than
/// passed through — see [`should_reject`].
pub fn rar_unpack_available(cfg: &ScanConfig) -> bool {
    cfg!(feature = "rar-support") && cfg.rar_unpack_enabled
}

/// Check if a binary type should be rejected outright.
///
/// RAR is rejected because there is no usable pure-Rust RAR decompressor: the
/// `rar` crate can only read STORED entries, so real archives (NORMAL or better)
/// would return undecompressed bytes while reporting success. 7z is supported
/// via `sevenz-rust2`.
///
/// When the `rar-support` feature is compiled in and `rar_unpack_enabled` is
/// set, RAR is no longer undecidable and is unpacked instead — see
/// `unpack::unpack_rar`.
pub fn should_reject(binary_type: &BinaryType, cfg: &ScanConfig) -> Option<Finding> {
    if !cfg.binary_enabled {
        return None;
    }

    match binary_type {
        BinaryType::Rar if rar_unpack_available(cfg) => None,
        BinaryType::Rar => Some(Finding::new(
            Engine::Precheck,
            "binary.unsupported_archive",
            Severity::Critical,
            "RAR archive format is not supported for unpacking (fail-closed)",
        )),
        // P2-2: no safe in-memory CAB support — an undecidable container is
        // rejected, matching the RAR treatment.
        BinaryType::Cab => Some(Finding::new(
            Engine::Precheck,
            "binary.unsupported_archive",
            Severity::Critical,
            "CAB archive format is not supported for unpacking (fail-closed)",
        )),
        // P2-2: a shell link is an executable launcher, not a document; in a
        // content gateway it is malicious or misrouted.
        BinaryType::Lnk => Some(Finding::new(
            Engine::Precheck,
            "binary.launcher_document",
            Severity::Critical,
            "Windows shell link (.lnk) received where a document was expected (executable launcher)",
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_zip() {
        let zip = b"PK\x03\x04test";
        assert!(matches!(
            detect(zip, None),
            DetectionResult::Binary(BinaryType::Zip)
        ));
    }

    #[test]
    fn detects_gzip() {
        let gz = [0x1F, 0x8B, 0x08, 0x00];
        assert!(matches!(
            detect(&gz, None),
            DetectionResult::Binary(BinaryType::Gzip)
        ));
    }

    #[test]
    fn detects_elf() {
        let elf = [0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01];
        assert!(matches!(
            detect(&elf, None),
            DetectionResult::Binary(BinaryType::Elf)
        ));
    }

    #[test]
    fn detects_pe() {
        let pe = [0x4D, 0x5A, 0x90, 0x00];
        assert!(matches!(
            detect(&pe, None),
            DetectionResult::Binary(BinaryType::Pe)
        ));
    }

    #[test]
    fn detects_7z() {
        let sevenz = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
        assert!(matches!(
            detect(&sevenz, None),
            DetectionResult::Binary(BinaryType::SevenZ)
        ));
    }

    #[test]
    fn detects_rar() {
        let rar = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07];
        assert!(matches!(
            detect(&rar, None),
            DetectionResult::Binary(BinaryType::Rar)
        ));
    }

    #[test]
    fn detects_xml_as_structured() {
        let xml = b"<?xml version=\"1.0\"?><root/>";
        assert!(matches!(detect(xml, None), DetectionResult::Structured));
    }

    #[test]
    fn detects_json_as_structured() {
        let json = b"{\"key\": \"value\"}";
        assert!(matches!(detect(json, None), DetectionResult::Structured));
    }

    #[test]
    fn detects_hl7_as_structured() {
        let hl7 = b"MSH|^~\\&|SENDING|FACILITY";
        assert!(matches!(detect(hl7, None), DetectionResult::Structured));
    }

    #[test]
    fn empty_payload_is_unknown() {
        assert!(matches!(detect(b"", None), DetectionResult::Unknown));
    }

    #[test]
    fn binary_enabled_by_default() {
        let cfg = ScanConfig::default();
        assert!(is_allowed(&BinaryType::Zip, &cfg));
    }

    #[test]
    fn binary_enabled_allows_all_by_default() {
        let cfg = ScanConfig {
            binary_enabled: true,
            ..Default::default()
        };
        assert!(is_allowed(&BinaryType::Zip, &cfg));
        assert!(is_allowed(&BinaryType::Pe, &cfg));
    }

    #[test]
    fn binary_allowlist_restricts() {
        let cfg = ScanConfig {
            binary_enabled: true,
            binary_allowed_types: vec!["zip".into()],
            ..Default::default()
        };
        assert!(is_allowed(&BinaryType::Zip, &cfg));
        assert!(!is_allowed(&BinaryType::Pe, &cfg));
    }

    #[test]
    fn sevenz_is_not_rejected() {
        let cfg = ScanConfig {
            binary_enabled: true,
            ..Default::default()
        };
        // 7z is now supported via sevenz-rust2
        assert!(should_reject(&BinaryType::SevenZ, &cfg).is_none());
    }

    #[test]
    fn rar_is_rejected() {
        let cfg = ScanConfig {
            binary_enabled: true,
            ..Default::default()
        };
        let finding = should_reject(&BinaryType::Rar, &cfg);
        assert!(finding.is_some());
        assert_eq!(finding.unwrap().severity, Severity::Critical);
    }

    #[test]
    fn zip_is_not_rejected() {
        let cfg = ScanConfig {
            binary_enabled: true,
            ..Default::default()
        };
        assert!(should_reject(&BinaryType::Zip, &cfg).is_none());
    }

    #[test]
    fn is_archive_works() {
        assert!(BinaryType::Zip.is_archive());
        assert!(BinaryType::Tar.is_archive());
        assert!(BinaryType::Gzip.is_archive());
        assert!(!BinaryType::Pe.is_archive());
        // SevenZ IS an archive (P0-9): the recursive unpack path has a
        // dedicated `unpack_7z` arm, so excluding it here meant 7z payloads
        // were never expanded. The stale `!` assertion predates that fix and
        // contradicted the implementation — this test could never pass.
        assert!(BinaryType::SevenZ.is_archive());
    }

    #[test]
    fn is_executable_works() {
        assert!(BinaryType::Pe.is_executable());
        assert!(BinaryType::Elf.is_executable());
        assert!(BinaryType::MachO.is_executable());
        assert!(!BinaryType::Zip.is_executable());
    }
}
