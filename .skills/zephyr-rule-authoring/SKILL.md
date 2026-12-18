---
name: zephyr-rule-authoring
description: 为 ZephyrScan 编写或修改检测规则 —— rules/*.yar 中的 YARA 规则和 src/pipeline/rules.rs 中的内置特征。适用于添加检测覆盖、调优严重度，或调试载荷为何被标记或未被标记。
version: 1.0.0
---

# 编写 ZephyrScan 检测规则

## 两个规则层

| 层 | 位置 | 状态 |
|---|---|---|
| YARA 规则库 | `rules/xml_rules.yar`、`rules/hl7_rules.yar` | **生效中** —— 由 yara-x 在启动时编译 |
| 内置特征 | `src/pipeline/rules.rs` | 未加载规则库时的回退 |

yara-x 引擎在启动时编译 `scan.rules_dir` 中的每个 `*.yar` 文件。如果编译失败，扫描器记录警告并回退到内置规则集 —— 它不会拒绝启动。查看 `GET /api/v1/status` → `rules_backend` 可了解当前生效的是哪个。

保持两者同步：只存在于内置规则集中的规则不会在生产环境触发，反之亦然。

## 内置规则格式

```rust
Rule {
    id: "xml.xxe.external_entity",       // 稳定、点分隔、带命名空间
    needle: b"<!entity",                  // 小写；匹配不区分大小写
    severity: Severity::Critical,
    message: "XML 实体声明（可能的 XXE / 实体扩展）",
}
```

规则位于 `src/pipeline/rules.rs` 的 `RULES` 静态切片中。

**匹配不区分大小写** —— 干草堆在所有规则运行前被转为小写一次。请用小写编写 needle。

**匹配针对原始字节**，因此即使解析器无法处理载荷，规则也会触发。这是刻意的：破坏解析器的载荷仍然值得扫描。

## 严重度约定

| 严重度 | 含义 | 效果 |
|---|---|---|
| `critical` | 确认的恶意构造 | 始终拦截，无论分数 |
| `warn` | 可疑，计入分数 | 1 个 warn = suspicious，2 个 warn = malicious |
| `info` | 仅信息性 | 3 个 info = suspicious |

`critical` 保留给在文档载荷中没有良性解释的构造 —— XXE 实体声明、嵌入式 XSLT、`<script>` 标签、`javascript:` URI、SQL 注入序列。

`warn` 用于可疑但可能合法出现的内容 —— `<iframe>`、`xi:include`、shell 替换序列。

## 规则 id 命名空间

`<format>.<category>.<specifics>`：

- `xml.xxe.external_entity`
- `xml.xslt.stylesheet`
- `xml.active_content`
- `hl7.sql_injection`
- `active.javascript_uri`

id 是稳定标识符 —— 它们出现在 API 响应和日志中。不要随意重命名。

## YARA 规则格式

```yara
rule xml_external_entity
{
    meta:
        severity = "critical"
        description = "XML 实体声明，XXE 和实体扩展攻击的载体"
        reference = "CWE-611"

    strings:
        $entity = "<!ENTITY" nocase
        $doctype = "<!DOCTYPE" nocase

    condition:
        $entity and $doctype
}
```

始终填写 `meta.severity` —— 加载器会将其映射为 `Severity`。

## 添加规则 —— 检查清单

1. 将 `Rule` 条目添加到 `src/pipeline/rules.rs` 的 `RULES`。
2. 将等价的 YARA 规则添加到相应的 `rules/*.yar`。
3. 在 `tests/test_rules.rs` 中添加测试，验证规则在正样本上触发。
4. 添加测试验证它**不**在干净样本上触发 —— 误报是主要风险。
5. 如果规则针对新的攻击类别，向 `tests/test_samples/malicious/` 添加样本。

## 调试"为什么没被标记？"

1. 检查 API 响应中的判定 —— `findings` 列出所有触发的规则。
2. 如果 `findings` 为空，没有规则匹配。针对原始字节测试 needle —— 记住匹配是针对字节，而非解析后的结构。
3. 如果判定是 `error`，预检在规则运行前拒绝了载荷。检查 `findings[0].rule_id == "pipeline.error"`。
4. 如果判定是 `clean` 但你预期 `suspicious`，查看 `zephyr-architecture` 技能中的分数阶梯。

## 误报纪律

在合法临床文档上触发的规则比缺失的规则更糟糕 —— 它会训练操作员忽略扫描器。添加 `critical` 规则前，先问：*这个构造会出现在有效的 HL7/CDA 文档中吗？*

如果会，它是 `warn`，而非 `critical`。
