---
name: zephyr-dev
description: 构建、测试、静态检查和运行 ZephyrScan Rust 项目。适用于编译、运行测试、修复 clippy 警告、格式化代码、本地启动服务，或排查本机 Rust 工具链问题。
version: 2.0.0
---

# ZephyrScan 开发工作流

## 工具链设置（每个 shell 都需要）

本机上 Rust **不在**默认 PATH 中。每个 cargo 命令前都要加上：

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"
```

`$USERPROFILE` 展开为 Windows 风格的 `C:\Users\admin`，bash 无法在 `PATH` 中解析它。始终使用上面的 POSIX 形式。

工具链：`stable-x86_64-pc-windows-msvc`（rustc 1.100.1），含 clippy 和 rustfmt。
VS Build Tools 2022 17.14 提供 MSVC 链接器。

## 常用命令

```bash
export PATH="/c/Users/admin/.cargo/bin:$PATH"

cargo build                    # debug 构建
cargo build --release          # release 构建
cargo test                     # 所有测试（单元 + 集成）
cargo test test_parser         # 单个集成测试文件
cargo clippy --all-targets --all-features   # 静态检查 —— 必须干净
cargo fmt --all                # 格式化
cargo fmt --all -- --check     # 验证格式化（CI 会执行）
```

## 提交前

三项都必须通过 —— CI 使用 `RUSTFLAGS: -D warnings` 运行它们：

```bash
cargo fmt --all -- --check     # 格式化检查（等同 Prettier）
cargo clippy --all-targets --all-features   # 静态检查（等同 ESLint）
cargo test                     # 测试
```

### Rust 工具链与 Node.js 对照

| Rust | Node.js | 说明 |
|---|---|---|
| `cargo clippy` | ESLint | 静态分析、代码规范检查 |
| `cargo fmt` | Prettier | 代码格式化 |
| `cargo check` | TypeScript `tsc --noEmit` | 类型检查（不生成产物） |
| `cargo test` | Jest / Mocha | 单元测试 |
| `cargo build` | webpack / vite | 构建 |
| `cargo doc` | TypeDoc | 文档生成 |

**`cargo clippy` 是 Rust 的 ESLint** —— 检查代码质量、潜在 bug、不规范写法。`--all-targets` 包含测试代码，`--all-features` 包含所有 feature 组合。`RUSTFLAGS: -D warnings` 将警告视为错误。

## 本地运行

```bash
cargo build
# 复制配置文件（首次）
cp conf/zephyrscan.toml.example conf/zephyrscan.toml
cp conf/*.toml.example conf/  # 然后重命名去掉 .example

./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml
```

### 扫描测试

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/clean/cda_summary.xml
```

### ICAP 测试

```python
import socket
s = socket.create_connection(('127.0.0.1', 1344), timeout=5)
s.sendall(b'OPTIONS icap://localhost/respmod ICAP/1.0\r\nHost: localhost\r\n\r\n')
print(s.recv(4096).decode())
```

### 报表测试

```bash
# 命令行报表
./target/debug/zephyr-scan.exe report
./target/debug/zephyr-scan.exe report --recent 50
./target/debug/zephyr-scan.exe report --json

# HTTP 报表（需 report.api_enabled = true）
curl http://localhost:8080/api/v1/report/summary
curl http://localhost:8080/api/v1/report/recent?limit=20
```

### 规则导入

```bash
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## 环境约束

- **无管理员权限。** 需要提权的安装需要用户批准 UAC 提示。优先使用用户级安装。
- **Git 凭据助手损坏。** 每次 `git push` 都会打印
  `git-credential-manager.exe: No such file or directory`。推送仍然成功 —— 这是外观问题，不是失败。
- **未安装 Docker。** Dockerfile 和 docker-compose.yml 存在，但无法在本地构建或运行。

## 测试布局

| 路径 | 内容 |
|---|---|
| `src/**/*.rs` `#[cfg(test)]` | 单元测试，与代码同处 |
| `tests/test_parser.rs` | 集成：解析 + 端到端管线 + 启发式 + 预检 + 流式 |
| `tests/test_rules.rs` | 集成：规则引擎 + 判定融合 |
| `tests/test_samples/clean/` | 良性 XML/HL7/JSON 样本 |
| `tests/test_samples/malicious/` | XXE、XSLT、脚本注入、EICAR、炸弹样本 |

集成测试调用**公开**管线入口（`pipeline::run`），而非内部实现 —— 因此它们能在解析器实现变更后继续工作。

完整测试文档见 `docs/testing.md`。

## 代码变更时的测试更新要求

**修改代码后必须同步更新测试和文档。** 具体要求：

1. **新增功能** —— 添加单元测试 + 集成测试 + 测试样本（如需要）
2. **修改功能** —— 更新对应的单元测试和集成测试
3. **修复 Bug** —— 添加回归测试（先写失败的测试，再修复）
4. **删除功能** —— 删除对应的测试和样本
5. **更新 `docs/testing.md`** —— 测试数量、覆盖范围、样本说明

每个新增功能至少需要：

| 测试类型 | 数量 | 说明 |
|---|---|---|
| 正向测试 | ≥1 | 验证功能按预期工作 |
| 负向测试 | ≥1 | 验证不误报 |
| 开关测试 | ≥1 | 验证开关关闭时的行为 |
| 边界测试 | ≥1 | 空输入、超大输入等 |

## 添加依赖

项目简介禁止不必要的依赖。添加前先检查标准库或现有依赖是否已覆盖。`tower-http` 正是因此被移除的。
