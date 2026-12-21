# 测试文档

## 测试结构

```
zephyr-scan/
├── src/                          # 单元测试（与代码同处）
│   ├── pipeline/
│   │   ├── precheck.rs           # 19 个预检测试
│   │   ├── parser.rs             # 18 个解析器测试
│   │   ├── rules.rs              # 11 个规则引擎测试
│   │   ├── verdict.rs            # 5 个判定融合测试
│   │   ├── analyzer.rs           # 6 个 AI 分析测试
│   │   ├── heuristic.rs          # 13 个启发式分析测试
│   │   └── mod.rs                # 3 个管线编排测试
│   ├── config/mod.rs             # 8 个配置加载测试
│   ├── util/logger.rs            # 6 个日志测试
│   └── server/
│       ├── http.rs               # 4 个 HTTP API 测试
│       └── icap.rs               # 2 个 ICAP 协议测试
│
└── tests/                        # 集成测试
    ├── test_parser.rs            # 22 个端到端管线测试
    ├── test_rules.rs             # 16 个规则引擎集成测试
    └── test_samples/              # 测试样本
        ├── clean/                # 良性样本
        │   ├── adt_a01.hl7       # HL7 ADT^A01 入院消息
        │   ├── cda_summary.xml   # CDA 临床文档
        │   ├── oru_r01.hl7       # HL7 ORU^R01 检验结果
        │   └── patient.json      # FHIR Patient 资源
        └── malicious/            # 恶意样本
            ├── billion_laughs.xml    # XML 实体扩展炸弹
            ├── eicar.txt             # EICAR 标准测试文件
            ├── hl7_script.hl7        # HL7 脚本注入
            ├── hl7_sql_injection.hl7 # HL7 SQL 注入
            ├── json_injection.json   # JSON 注入（SQL/XSS）
            ├── xslt_exfil.xml        # XSLT 数据外泄
            └── xxe_passwd.xml        # XXE 文件读取
```

## 测试覆盖范围

### 单元测试

| 模块 | 测试数 | 覆盖内容 |
|---|---|---|
| `precheck.rs` | 19 | 大小限制、类型嗅探、炸弹防护、总开关、类型白名单、超时预算、失败策略、格式检测 |
| `parser.rs` | 18 | XML/HL7/JSON 解析、字段提取、深度限制、节点限制、实体检测 |
| `rules.rs` | 11 | YARA 加载、内置回退、大小写不敏感、EICAR、热重载 |
| `verdict.rs` | 5 | 阈值判定、critical 强制拦截、评分归一化 |
| `analyzer.rs` | 6 | ONNX 加载、推理、阈值判定 |
| `heuristic.rs` | 13 | 嵌套深度、节点数、熵值、字段长度、控制字符、编码内容、开关控制 |
| `mod.rs` | 3 | 管线编排、clean 不拦截、错误报告 |
| `config/mod.rs` | 8 | 默认值、阈值校验、缺失文件回退、include 引入、优先级覆盖 |
| `logger.rs` | 6 | 初始化幂等、无效级别回退、轮转文件名、目录创建、gzip 压缩 |
| `http.rs` | 4 | 健康检查、状态查询、扫描端点、规则重载 |
| `icap.rs` | 2 | OPTIONS 响应、RESPMOD 扫描 |

### 集成测试

| 文件 | 测试数 | 覆盖内容 |
|---|---|---|
| `test_parser.rs` | 22 | 端到端管线、测试样本验证、启发式分析、预检增强 |
| `test_rules.rs` | 16 | 规则匹配、判定融合、阈值配置 |

## 测试样本说明

### 良性样本（clean/）

| 样本 | 格式 | 说明 |
|---|---|---|
| `adt_a01.hl7` | HL7 v2 | 标准入院消息（ADT^A01），包含 MSH/EVN/PID/NK1/PV1 段 |
| `cda_summary.xml` | XML | CDA 临床文档摘要，包含患者信息和诊断 |
| `oru_r01.hl7` | HL7 v2 | 检验结果消息（ORU^R01），包含血常规数据 |
| `patient.json` | JSON | FHIR Patient 资源，包含基本人口学信息 |

### 恶意样本（malicious/）

| 样本 | 格式 | 攻击类型 | 预期检测 |
|---|---|---|---|
| `billion_laughs.xml` | XML | 实体扩展炸弹 | 预检拒绝 + 规则匹配 |
| `eicar.txt` | 文本 | EICAR 标准测试 | 规则匹配（critical） |
| `hl7_script.hl7` | HL7 | 脚本注入 | 规则匹配（critical） |
| `hl7_sql_injection.hl7` | HL7 | SQL 注入 | 规则匹配（critical） |
| `json_injection.json` | JSON | SQL/XSS 注入 | 规则匹配（critical） |
| `xslt_exfil.xml` | XML | XSLT 数据外泄 | 规则匹配（critical） |
| `xxe_passwd.xml` | XML | XXE 文件读取 | 预检拒绝 + 规则匹配 |

## 运行测试

```bash
# 所有测试
cargo test

# 单个模块
cargo test --lib pipeline::precheck
cargo test --lib pipeline::heuristic

# 集成测试
cargo test --test test_parser
cargo test --test test_rules

# 带输出
cargo test -- --nocapture
```

## 测试编写规范

1. **单元测试放在 `#[cfg(test)] mod tests` 中**，与被测代码同文件
2. **集成测试调用公开入口**（`pipeline::run`），不依赖内部实现
3. **每个安全相关功能必须有正负样本测试** —— 正样本验证检测，负样本验证不误报
4. **测试样本使用真实格式**，不是随意构造的字符串
5. **配置相关测试覆盖默认值和自定义值**
6. **开关相关测试覆盖开启和关闭两种状态**

## 新增功能时的测试清单

- [ ] 新增 `#[test]` 覆盖正向行为（应该检测到的）
- [ ] 新增 `#[test]` 覆盖负向行为（不应该误报的）
- [ ] 新增 `#[test]` 覆盖开关关闭时的行为
- [ ] 新增 `#[test]` 覆盖边界条件（空输入、超大输入）
- [ ] 新增测试样本到 `tests/test_samples/`
- [ ] 更新本文档中的测试数量和覆盖范围
