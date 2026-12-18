//! 阶段 3 —— AI 分析（L2）。
//!
//! 对解析后的载荷运行 ONNX 分类器。模型契约固定（见 `models/README.md`）：
//!
//! | | |
//! |---|---|
//! | 输入 | `input_ids`，`int64`，形状 `[batch, 512]` |
//! | 输出 | `malicious_prob`，`float32`，形状 `[batch, 1]`，范围 `0..1` |
//!
//! 加载失败的模型**不能**故障开放 —— 管线记录失败，
//! 判定阶段将其视为降级信号。

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::pipeline::parser::Parsed;
use crate::pipeline::{Engine, Finding, Severity};
use crate::{Error, Result};

/// 模型期望的固定序列长度。
pub const MAX_TOKENS: usize = 512;

/// 已加载的 ONNX 分类器。
///
/// `Session::run` 需要 `&mut self`，所以 session 放在互斥锁后面 ——
/// 分析器在请求处理器之间共享。
pub struct Analyzer {
    session: Mutex<ort::session::Session>,
    /// 达到或超过此概率时标记载荷。
    threshold: f32,
}

impl Analyzer {
    /// 从磁盘加载模型。
    ///
    /// # 错误
    /// 当文件缺失、无法读取、或不是符合预期契约的有效 ONNX 模型时
    /// 返回错误。
    pub fn load(path: &Path, threshold: f32) -> Result<Self> {
        if !path.exists() {
            return Err(Error::Other(anyhow::anyhow!(
                "模型文件未找到：{}",
                path.display()
            )));
        }

        let environment = ort::init()
            .with_name("zephyr-scan")
            .build()
            .map_err(|e| Error::Other(anyhow::anyhow!("ort 环境初始化失败：{e}")))?;

        let session = ort::session::Session::builder(&environment)
            .map_err(|e| Error::Other(anyhow::anyhow!("ort session 构建失败：{e}")))?
            .commit_from_file(path)
            .map_err(|e| {
                Error::Other(anyhow::anyhow!(
                    "加载模型 {} 失败：{e}",
                    path.display()
                ))
            })?;

        Ok(Self {
            session: Mutex::new(session),
            threshold,
        })
    }

    /// 对解析后的载荷运行推理。
    ///
    /// 当恶意概率达到阈值时返回单条 [`Finding`]，否则返回空向量。
    pub fn analyze(&self, parsed: &Parsed) -> Vec<Finding> {
        let tokens = tokenize(&parsed.text);

        let input = match ort::value::Tensor::from_array(([1usize, MAX_TOKENS], tokens.clone())) {
            Ok(t) => t,
            Err(err) => {
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.input_error",
                    Severity::Warn,
                    format!("构建模型输入失败：{err}"),
                )];
            }
        };

        let mut session = match self.session.lock() {
            Ok(s) => s,
            Err(err) => {
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.lock_error",
                    Severity::Warn,
                    format!("分析器锁中毒：{err}"),
                )];
            }
        };

        let outputs = match session.run(ort::inputs![input]) {
            Ok(o) => o,
            Err(err) => {
                // 推理失败不能故障开放。
                return vec![Finding::new(
                    Engine::Ai,
                    "ai.inference_error",
                    Severity::Warn,
                    format!("模型推理失败：{err}"),
                )];
            }
        };

        let Ok((_shape, data)) = outputs[0].try_extract_tensor::<f32>() else {
            return vec![Finding::new(
                Engine::Ai,
                "ai.output_error",
                Severity::Warn,
                "模型输出无法读取为 float32",
            )];
        };

        let probability = data.first().copied().unwrap_or(0.0);

        if probability >= self.threshold {
            vec![Finding::new(
                Engine::Ai,
                "ai.classifier",
                Severity::Critical,
                format!("AI 分类器标记了载荷（p={probability:.3}）"),
            )]
        } else {
            Vec::new()
        }
    }

    /// 配置的决策阈值。
    pub fn threshold(&self) -> f32 {
        self.threshold
    }
}

/// 将文本转换为固定长度的 token-id 向量。
///
/// 这是**字节级**分词器：每个字节变成其数值，用零填充并截断到
/// [`MAX_TOKENS`]。它的存在是为了在真实词表训练好之前让管线可以运行。
///
/// 阶段 3.2 会替换为随训练模型一起发布的分词器。
pub fn tokenize(text: &str) -> Vec<i64> {
    let mut tokens: Vec<i64> = text.bytes().take(MAX_TOKENS).map(i64::from).collect();
    tokens.resize(MAX_TOKENS, 0);
    tokens
}

// ---------------------------------------------------------------------------
// 全局分析器
// ---------------------------------------------------------------------------

static ANALYZER: OnceLock<Analyzer> = OnceLock::new();

/// 安装进程级分析器。
///
/// 如果已安装则返回错误。
pub fn init_global(analyzer: Analyzer) -> Result<()> {
    ANALYZER
        .set(analyzer)
        .map_err(|_| Error::Other(anyhow::anyhow!("分析器已初始化")))
}

/// 进程级分析器（如已安装）。
pub fn global() -> Option<&'static Analyzer> {
    ANALYZER.get()
}

/// 对解析后的载荷运行 AI 分析。
///
/// 未加载模型时返回空向量 —— 管线将其视为"AI 层不可用"，
/// 而非"干净"。
pub fn analyze(parsed: &Parsed) -> Vec<Finding> {
    match ANALYZER.get() {
        Some(analyzer) => analyzer.analyze(parsed),
        None => Vec::new(),
    }
}

/// 当配置中启用了 AI 分析但没有加载模型时发出。
pub fn model_missing_finding() -> Finding {
    Finding::new(
        Engine::Ai,
        "ai.model_missing",
        Severity::Warn,
        "AI 分析已启用但未加载模型；降级运行",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::parser::Format;

    fn parsed_with_text(text: &str) -> Parsed {
        Parsed {
            format: Format::Xml,
            fields: vec!["a".into()],
            node_count: 1,
            max_depth: 1,
            findings: Vec::new(),
            text: text.to_owned(),
            values: Vec::new(),
        }
    }

    #[test]
    fn tokenize_pads_to_fixed_length() {
        let tokens = tokenize("hello");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert_eq!(tokens[0], i64::from(b'h'));
        assert_eq!(tokens[4], i64::from(b'o'));
        assert_eq!(tokens[5], 0);
    }

    #[test]
    fn tokenize_truncates_long_input() {
        let long = "x".repeat(MAX_TOKENS * 2);
        let tokens = tokenize(&long);
        assert_eq!(tokens.len(), MAX_TOKENS);
    }

    #[test]
    fn tokenize_handles_empty_input() {
        let tokens = tokenize("");
        assert_eq!(tokens.len(), MAX_TOKENS);
        assert!(tokens.iter().all(|&t| t == 0));
    }

    #[test]
    fn load_rejects_missing_file() {
        let err = Analyzer::load(Path::new("models/does-not-exist.onnx"), 0.5);
        assert!(err.is_err());
    }

    #[test]
    fn analyze_without_model_returns_nothing() {
        // 单元测试中未安装分析器。
        let parsed = parsed_with_text("hello");
        assert!(analyze(&parsed).is_empty());
    }

    #[test]
    fn placeholder_model_loads_and_runs() {
        let path = Path::new("models/zephyrscan-v1.onnx");
        if !path.exists() {
            // 占位模型由 scripts/make_placeholder_model.py 生成，
            // 已被 gitignore；缺失时跳过。
            return;
        }

        let analyzer = Analyzer::load(path, 0.5).expect("占位模型应能加载");
        assert_eq!(analyzer.threshold(), 0.5);

        // 占位模型计算 sigmoid(mean(bytes)/1000)。高字节值的载荷
        // 应超过 0.5 阈值。
        let high = parsed_with_text(&"\u{00ff}".repeat(100));
        let findings = analyzer.analyze(&high);
        assert!(
            findings.iter().any(|f| f.rule_id == "ai.classifier"),
            "期望分类器触发，实际得到 {findings:?}"
        );
    }
}
