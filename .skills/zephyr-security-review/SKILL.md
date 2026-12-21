---
name: zephyr-security-review
description: 审查 ZephyrScan 变更中的安全回归。适用于审查 diff、审计新的管线阶段、检查 fail-closed 行为是否保持，或验证日志是否泄露载荷内容。
version: 1.0.0
---

# ZephyrScan 安全审查清单

ZephyrScan 本身就是一个安全控制。此处的回归会静默地禁用其后方所有内容的防护。请以此为前提进行审查。

## 1. Fail-closed 是否保持

最重要的属性。检查每条错误路径。

- [ ] 新阶段是否返回 `Result` 而非吞掉错误？
- [ ] 出错时，管线是否产生 `Verdict::Error`（即拦截）？
- [ ] `ScanReport::is_blocking()` 是否仍对任何非明确 `Clean` 的结果返回 `true`？
- [ ] 缓存失败是否降级为重新扫描，而非降级为缓存答案？
- [ ] 缺失/失败的 AI 模型是否产生 `warn` 发现，而非静默放行？

**危险信号：** 在决定是否拦截的路径上出现任何 `unwrap_or_default()`、`unwrap_or(false)` 或 `Ok(default)`。

## 2. 日志中无载荷内容

载荷携带患者数据。检查每个 `tracing::` 调用和每个 `Finding::message`。

- [ ] 日志事件中无 `body`、`payload`、`content` 或 `text` 字段
- [ ] 无 `ScanRequest` 或 `Bytes` 的 `Debug` 格式化进入日志
- [ ] 被记录的错误消息不嵌入载荷字节
- [ ] `Finding::message` 描述的是*构造*，而非*内容*

**危险信号：** `tracing::info!(body = ?req.body, ...)` 或 `format!("failed to parse: {text}")`。

## 3. 资源上限是否完好

- [ ] `scan.max_body_bytes` 仍在解析前强制执行
- [ ] `MAX_NODES` 和 `MAX_DEPTH` 仍在解析器中强制执行
- [ ] 对载荷字节的新循环是有界的
- [ ] 无由攻击者控制的长度派生的无界分配

**危险信号：** `vec![0u8; attacker_supplied_length]` 且无上限。

## 4. 解析器保持非验证型

- [ ] 无外部实体解析
- [ ] 无远程 schema 获取
- [ ] 解析器无网络调用
- [ ] 需要这两者的构造变为 `Finding`

## 5. 判定逻辑

- [ ] 单个 `critical` 仍强制 `malicious`
- [ ] `suspect_threshold <= block_threshold` 仍在配置加载时校验
- [ ] 分数归一化仍钳制到 `0.0..=1.0`
- [ ] 新严重度在 `fuse()` 中被处理 —— match 必须是穷尽的

## 6. 规则变更

- [ ] 新的 `critical` 规则在有效文档中没有良性解释
- [ ] 每条新规则都有正样本和负样本测试
- [ ] 规则 id 稳定 —— 重命名会破坏 API 消费者

## 7. 依赖

- [ ] 无未经论证的新依赖
- [ ] `cargo clippy --all-targets --all-features` 干净
- [ ] 无 `unsafe` 且没有解释不变量的注释

## 8. 测试

- [ ] 新行为有测试（正向 + 负向 + 开关 + 边界）
- [ ] 安全相关变更有在属性回归时会失败的测试
- [ ] 新增测试样本到 `tests/test_samples/`
- [ ] 更新 `docs/testing.md`（测试数量、覆盖范围）
- [ ] `cargo test` 通过

## 快速验证

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

然后冒烟测试 fail-closed 路径：

```bash
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example &
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/malicious/xxe_passwd.xml
# 预期："verdict":"error"（预检拒绝，fail-closed）
```
