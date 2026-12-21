//! 扫描管线：对单个载荷进行分阶段分析。
//!
//! 各阶段按固定顺序执行，每个阶段都可能产出 [`Finding`]：
//!
//! 1. [`precheck`] —— 大小限制、类型嗅探、解压炸弹防护。
//! 2. [`parser`] —— XML / HL7 / JSON 结构化提取。
//! 3. [`analyzer`] —— AI 推理（L2）。
//! 4. [`rules`] —— 签名 / YARA 风格匹配（L1）。
//! 5. [`heuristic`] —— 启发式分析（L1.5）。
//! 6. [`verdict`] —— 融合所有发现，产出最终判定。

pub mod analyzer;
pub mod heuristic;
pub mod llm;
pub mod parser;
pub mod precheck;
pub mod rules;
pub mod verdict;

use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub use verdict::{Severity, Verdict};

/// 请求来自哪个前端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Icap,
    Http,
}

/// 交给管线处理的单个工作单元。
#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// 关联 ID，贯穿日志和缓存键。
    pub id: String,
    pub source: Source,
    /// 调用方声明的 Content-Type（如有）。
    pub content_type: Option<String>,
    /// 原始载荷。
    pub body: Bytes,
}

impl ScanRequest {
    pub fn new(source: Source, content_type: Option<String>, body: Bytes) -> Self {
        Self {
            id: uuid_v4(),
            source,
            content_type,
            body,
        }
    }

    pub fn len(&self) -> usize {
        self.body.len()
    }

    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }
}

/// [`Finding`] 由哪个子系统产出。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Precheck,
    Parser,
    Rule,
    Ai,
}

/// 关于载荷的一条具体发现。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub engine: Engine,
    /// 稳定标识符，例如 `xml.xxe.doctype` 或 `ai.classifier.v1`。
    pub rule_id: String,
    pub severity: Severity,
    /// 人类可读的原因说明。**绝不能**包含载荷字节 —— 参见
    /// `docs/architecture.md` 中的脱敏规则。
    pub message: String,
}

impl Finding {
    pub fn new(
        engine: Engine,
        rule_id: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
    ) -> Self {
        Self {
            engine,
            rule_id: rule_id.into(),
            severity,
            message: message.into(),
        }
    }
}

/// 一次完整管线运行的结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: String,
    pub verdict: Verdict,
    /// 综合置信度，范围 `0.0..=1.0`。
    pub score: f32,
    pub findings: Vec<Finding>,
    pub elapsed_ms: u64,
    /// 结果来自缓存而非重新计算时为 true。
    pub cached: bool,
}

impl ScanReport {
    /// 故障关闭辅助方法：任何非明确 clean 的结果都拦截。
    pub fn is_blocking(&self) -> bool {
        !matches!(self.verdict, Verdict::Clean)
    }

    /// 构建阶段出错时使用的报告。始终拦截。
    pub fn failed(id: impl Into<String>, reason: &str, elapsed_ms: u64) -> Self {
        Self {
            id: id.into(),
            verdict: Verdict::Error,
            score: 1.0,
            findings: vec![Finding::new(
                Engine::Precheck,
                "pipeline.error",
                Severity::Critical,
                reason,
            )],
            elapsed_ms,
            cached: false,
        }
    }
}

/// 按顺序执行所有阶段并融合结果。
///
/// 这是服务层唯一应该调用的入口。
pub fn run(req: &ScanRequest, cfg: &crate::config::ScanConfig) -> ScanReport {
    let started = Instant::now();
    let mut findings = Vec::new();

    // 阶段 1 —— 预检。此处拒绝即为终态。
    if cfg.precheck_enabled {
        if let Err(rejection) = precheck::check(req, cfg) {
            return ScanReport::failed(
                req.id.clone(),
                &rejection.to_string(),
                started.elapsed().as_millis() as u64,
            );
        }
    }

    // 阶段 2 —— 解析。解析失败会被记录但不致命：无法解析的载荷本身就可疑，
    // 但后续阶段仍可能基于字节匹配。
    let parsed_opt = match parser::parse(req) {
        Ok(parsed) => {
            // 阶段 3 —— AI 分析（L2）。未加载模型时为空操作。
            if cfg.ai_enabled {
                findings.extend(analyzer::analyze(&parsed));
            }
            // 启发式分析需要 parsed，所以先保留引用。
            let parsed_findings = parsed.findings.clone();
            findings.extend(parsed_findings);
            Some(parsed)
        }
        Err(err) => {
            findings.push(Finding::new(
                Engine::Parser,
                "parser.failed",
                Severity::Warn,
                format!("载荷无法解析：{err}"),
            ));
            None
        }
    };

    // 阶段 4 —— 规则匹配（L1）。无论解析结果如何，都基于原始字节执行。
    if cfg.rules_enabled {
        findings.extend(rules::match_all(&req.body));
    }

    // 阶段 4.5 —— 启发式分析（L1.5）。需要解析结果，未解析时跳过。
    if cfg.heuristic_enabled {
        if let Some(parsed) = &parsed_opt {
            findings.extend(heuristic::analyze(parsed, cfg));
        }
    }

    // 阶段 5 —— 判定融合。
    let (verdict, score) = verdict::fuse(&findings, cfg);

    ScanReport {
        id: req.id.clone(),
        verdict,
        score,
        findings,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cached: false,
    }
}

/// 启用 L3 LLM 分析的管线运行。
///
/// 先执行快路径（L1 + L2），然后 —— 若 `llm.enabled` —— 让配置的 LLM
/// 对提取的文本进行分类。LLM 的发现会与其他结果融合。
///
/// 这是唯一执行网络 I/O 的入口。热路径上的调用方应使用 [`run`]。
pub async fn run_deep(
    req: &ScanRequest,
    cfg: &crate::config::ScanConfig,
    llm_cfg: &crate::config::LlmConfig,
) -> ScanReport {
    let started = Instant::now();
    let mut report = run(req, cfg);

    if !llm_cfg.enabled {
        return report;
    }

    // 重新解析以获取提取的文本。快路径已经解析过一次，但 Parsed 不会
    // 保留在报告中。
    let Ok(parsed) = parser::parse(req) else {
        return report;
    };

    let analyzer = match llm::LlmAnalyzer::new(llm_cfg) {
        Ok(a) => a,
        Err(err) => {
            report.findings.push(Finding::new(
                Engine::Ai,
                "llm.init_error",
                Severity::Warn,
                format!("LLM 分析器不可用：{err}"),
            ));
            let (verdict, score) = verdict::fuse(&report.findings, cfg);
            report.verdict = verdict;
            report.score = score;
            report.elapsed_ms = started.elapsed().as_millis() as u64;
            return report;
        }
    };

    report.findings.extend(analyzer.analyze(&parsed).await);

    let (verdict, score) = verdict::fuse(&report.findings, cfg);
    report.verdict = verdict;
    report.score = score;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// 极简唯一 ID 生成器。避免为仅需进程内唯一的关联 ID 引入 `uuid`。
fn uuid_v4() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{nanos:x}-{n:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(body: &str) -> ScanRequest {
        ScanRequest::new(
            Source::Http,
            Some("application/xml".into()),
            Bytes::from(body.to_owned()),
        )
    }

    #[test]
    fn clean_payload_is_not_blocking() {
        let cfg = crate::config::ScanConfig::default();
        let report = run(&req("<patient><name>ok</name></patient>"), &cfg);
        assert_eq!(report.verdict, Verdict::Clean);
        assert!(!report.is_blocking());
    }

    #[test]
    fn failed_report_always_blocks() {
        let report = ScanReport::failed("x", "boom", 0);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.is_blocking());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let cfg = crate::config::ScanConfig {
            max_body_bytes: 8,
            ..Default::default()
        };
        let report = run(&req("<patient><name>too long</name></patient>"), &cfg);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.is_blocking());
    }
}
