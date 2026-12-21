//! 阶段 4 —— 规则匹配（L1）。
//!
//! 两个后端：
//!
//! * **yara-x** —— 真正的引擎。从规则目录加载每个 `*.yar` 文件，
//!   基于原始字节匹配。调用 [`init_global`] 后这是默认后端。
//!   支持热重载：调用 [`reload_global`] 可在不重启的情况下重新编译规则。
//! * **内置** —— 一小组静态签名，在未加载规则语料库时作为回退，
//!   让管线在测试和最小部署中仍有 L1 层。
//!
//! 匹配始终基于原始字节，所以即使解析器无法处理的载荷也会触发规则。

use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// 一组编译好的 YARA 规则。
pub struct RuleEngine {
    rules: yara_x::Rules,
    /// 编译的规则数，供状态端点使用。
    rule_count: usize,
    /// 贡献的文件，供诊断使用。
    sources: Vec<PathBuf>,
}

impl RuleEngine {
    /// 加载并编译 `dir` 中的每个 `*.yar` 文件。
    ///
    /// # 错误
    /// 当目录无法读取、不包含规则、或任一规则编译失败时返回错误。
    /// 规则语料库无法编译是部署错误 —— 调用方决定是启动失败还是
    /// 回退到内置规则集。
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "无法读取规则目录 {}：{e}",
                    dir.display()
                ))
            })?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yar"))
            })
            .collect();

        // 确定性排序，让编译错误可复现。
        entries.sort();

        if entries.is_empty() {
            return Err(Error::Other(anyhow::anyhow!(
                "在 {} 中未找到 .yar 文件",
                dir.display()
            )));
        }

        let mut compiler = yara_x::Compiler::new();
        let mut sources = Vec::new();

        for path in &entries {
            let source = std::fs::read_to_string(path).map_err(|e| {
                Error::Other(anyhow::anyhow!("无法读取 {}：{e}", path.display()))
            })?;

            compiler.add_source(source.as_str()).map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "规则编译失败，文件 {}：{e}",
                    path.display()
                ))
            })?;

            sources.push(path.clone());
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();

        Ok(Self {
            rules,
            rule_count,
            sources,
        })
    }

    /// 扫描原始字节，每条匹配的规则返回一个 [`Finding`]。
    pub fn scan(&self, body: &[u8]) -> Vec<Finding> {
        let mut scanner = yara_x::Scanner::new(&self.rules);

        let results = match scanner.scan(body) {
            Ok(results) => results,
            Err(err) => {
                // 扫描错误不能故障开放 —— 上报为 finding，
                // 让判定阶段决定。
                return vec![Finding::new(
                    Engine::Rule,
                    "rules.scan_error",
                    Severity::Warn,
                    format!("规则扫描失败：{err}"),
                )];
            }
        };

        results
            .matching_rules()
            .map(|rule| {
                let id = rule.identifier().to_owned();
                let severity = severity_of(&rule);
                let message = description_of(&rule).unwrap_or_else(|| format!("匹配规则 {id}"));
                Finding::new(Engine::Rule, id, severity, message)
            })
            .collect()
    }

    /// 编译的规则数。
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// 贡献此引擎的文件。
    pub fn sources(&self) -> &[PathBuf] {
        &self.sources
    }
}

/// 读取 `meta.severity`，缺失或无法识别时默认为 `warn`。
fn severity_of(rule: &yara_x::Rule) -> Severity {
    let Some(value) = rule.metadata().find_map(|(identifier, value)| match value {
        yara_x::MetaValue::String(s) if identifier == "severity" => Some(s),
        _ => None,
    }) else {
        return Severity::Warn;
    };

    match value.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "warn" | "warning" => Severity::Warn,
        "info" => Severity::Info,
        _ => Severity::Warn,
    }
}

/// 读取 `meta.description` 作为 finding 消息。
fn description_of(rule: &yara_x::Rule) -> Option<String> {
    rule.metadata().find_map(|(identifier, value)| match value {
        yara_x::MetaValue::String(s) if identifier == "description" => Some(s.to_owned()),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// 全局引擎
// ---------------------------------------------------------------------------

/// 全局规则引擎。`RwLock` 支持热重载 —— 调用 [`reload_global`] 可在运行时
/// 替换引擎，不中断扫描服务。
static ENGINE: OnceLock<RwLock<Option<RuleEngine>>> = OnceLock::new();

fn engine_slot() -> &'static RwLock<Option<RuleEngine>> {
    ENGINE.get_or_init(|| RwLock::new(None))
}

/// 安装进程级规则引擎。
///
/// 如果引擎已安装则返回错误。使用 [`reload_global`] 在运行时替换。
pub fn init_global(engine: RuleEngine) -> Result<()> {
    let slot = engine_slot();
    let mut guard = slot.write().map_err(|_| {
        Error::Other(anyhow::anyhow!("规则引擎锁中毒"))
    })?;
    if guard.is_some() {
        return Err(Error::Other(anyhow::anyhow!("规则引擎已初始化")));
    }
    *guard = Some(engine);
    Ok(())
}

/// 从 `dir` 重新编译规则并替换全局引擎。
///
/// 编译失败时保留旧引擎不变 —— 更新绝不能削弱现有防护。
/// 返回新引擎编译的规则数。
pub fn reload_global(dir: &Path) -> Result<usize> {
    let new_engine = RuleEngine::from_dir(dir)?;
    let count = new_engine.rule_count();
    let slot = engine_slot();
    let mut guard = slot.write().map_err(|_| {
        Error::Other(anyhow::anyhow!("规则引擎锁中毒"))
    })?;
    *guard = Some(new_engine);
    Ok(count)
}

/// 进程级引擎（如已安装）的规则数快照。
pub fn global_rule_count() -> Option<usize> {
    let slot = ENGINE.get()?;
    let guard = slot.read().ok()?;
    guard.as_ref().map(|e| e.rule_count())
}

/// 将所有规则与 `body` 匹配。
///
/// 已安装 yara-x 引擎时使用它，否则回退到内置签名集。
pub fn match_all(body: &[u8]) -> Vec<Finding> {
    if let Some(slot) = ENGINE.get() {
        if let Ok(guard) = slot.read() {
            if let Some(engine) = guard.as_ref() {
                return engine.scan(body);
            }
        }
    }
    builtin_match(body)
}

/// 已加载的规则数。由管理 API 暴露。
pub fn rule_count() -> usize {
    match global_rule_count() {
        Some(n) => n,
        None => BUILTIN_RULES.len(),
    }
}

/// 当前活跃的后端，供状态端点使用。
pub fn backend() -> &'static str {
    if ENGINE
        .get()
        .and_then(|s| s.read().ok())
        .map(|g| g.is_some())
        .unwrap_or(false)
    {
        "yara-x"
    } else {
        "builtin"
    }
}

// ---------------------------------------------------------------------------
// 内置回退
// ---------------------------------------------------------------------------

/// 单条字节签名规则。
struct Rule {
    id: &'static str,
    /// 小写模式串；匹配不区分大小写。
    needle: &'static [u8],
    severity: Severity,
    message: &'static str,
}

/// 内置规则。刻意保持精简 —— 真正的规则语料库在 `rules/*.yar` 中，
/// 由 yara-x 后端加载。
static BUILTIN_RULES: &[Rule] = &[
    Rule {
        id: "xml.xxe.external_entity",
        needle: b"<!entity",
        severity: Severity::Critical,
        message: "XML 实体声明（可能是 XXE / 实体扩展）",
    },
    Rule {
        id: "xml.xinclude.remote",
        needle: b"xi:include",
        severity: Severity::Warn,
        message: "XInclude 指令可能拉取外部内容",
    },
    Rule {
        id: "xml.xslt.script",
        needle: b"xsl:stylesheet",
        severity: Severity::Critical,
        message: "内嵌 XSLT 样式表",
    },
    Rule {
        id: "active.javascript_uri",
        needle: b"javascript:",
        severity: Severity::Critical,
        message: "载荷中的 javascript: URI 协议",
    },
    Rule {
        id: "active.script_tag",
        needle: b"<script",
        severity: Severity::Critical,
        message: "载荷中的 script 元素",
    },
    Rule {
        id: "active.iframe_tag",
        needle: b"<iframe",
        severity: Severity::Warn,
        message: "载荷中的 iframe 元素",
    },
    Rule {
        id: "hl7.command_injection",
        needle: b"$(",
        severity: Severity::Warn,
        message: "shell 风格的命令替换序列",
    },
    Rule {
        id: "eicar.test_file",
        needle: b"x5o!p%@ap[4\\pzx54(p^)7cc)7}$eicar-standard-antivirus-test-file!$h+h*",
        severity: Severity::Critical,
        message: "EICAR 标准反病毒测试文件",
    },
];

/// 将所有内置规则与 `body` 匹配。
fn builtin_match(body: &[u8]) -> Vec<Finding> {
    // 一次性转小写，而非每条规则都转。
    let haystack: Vec<u8> = body.iter().map(|b| b.to_ascii_lowercase()).collect();

    BUILTIN_RULES
        .iter()
        .filter(|rule| contains(&haystack, rule.needle))
        .map(|rule| Finding::new(Engine::Rule, rule.id, rule.severity, rule.message))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_payload_matches_nothing() {
        assert!(match_all(b"<patient><name>Alice</name></patient>").is_empty());
    }

    #[test]
    fn detects_script_tag_case_insensitively() {
        let hits = match_all(b"<SCRIPT>alert(1)</SCRIPT>");
        assert!(hits.iter().any(|f| f.rule_id == "active.script_tag"));
    }

    #[test]
    fn detects_entity_declaration() {
        let hits = match_all(b"<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>");
        assert!(hits.iter().any(|f| f.rule_id == "xml.xxe.external_entity"));
    }

    #[test]
    fn rule_count_is_nonzero() {
        assert!(rule_count() > 0);
    }

    #[test]
    fn builtin_backend_without_engine() {
        // 单元测试中未安装引擎，所以回退后端处于活跃状态。
        assert_eq!(backend(), "builtin");
    }

    #[test]
    fn detects_eicar() {
        let hits = match_all(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        );
        assert!(hits.iter().any(|f| f.rule_id == "eicar.test_file"));
    }

    #[test]
    fn from_dir_rejects_missing_directory() {
        assert!(RuleEngine::from_dir(Path::new("rules-does-not-exist")).is_err());
    }

    #[test]
    fn from_dir_loads_project_rules() {
        let engine =
            RuleEngine::from_dir(Path::new("rules")).expect("project rules should compile");
        assert!(engine.rule_count() > 0, "no rules compiled");
        assert!(!engine.sources().is_empty());
    }

    #[test]
    fn yara_engine_detects_script_tag() {
        let engine = RuleEngine::from_dir(Path::new("rules")).unwrap();
        let hits = engine.scan(b"<doc><script>alert(1)</script></doc>");
        assert!(
            hits.iter().any(|f| f.severity == Severity::Critical),
            "期望一个 critical 发现，实际得到 {hits:?}"
        );
    }

    #[test]
    fn yara_engine_ignores_clean_payload() {
        let engine = RuleEngine::from_dir(Path::new("rules")).unwrap();
        let hits = engine.scan(b"<patient><name>Alice</name></patient>");
        assert!(hits.is_empty(), "意外的发现：{hits:?}");
    }

    #[test]
    fn reload_replaces_engine() {
        let count = reload_global(Path::new("rules")).expect("reload should succeed");
        assert!(count > 0, "no rules compiled");
        // 重载后引擎应该能匹配已知威胁。
        let hits = match_all(b"<script>alert(1)</script>");
        assert!(!hits.is_empty(), "reload 后规则不匹配");
    }
}
