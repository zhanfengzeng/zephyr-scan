---
name: zephyr-dev
description: 构建、测试、静态检查和运行 ZephyrScan Rust 项目。适用于编译、运行测试、修复 clippy 警告、格式化代码、本地启动服务，或排查本机 Rust 工具链问题。
version: 1.0.0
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
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

## 本地运行

```bash
cargo build
./target/debug/zephyr-scan.exe --config conf/zephyrscan.toml.example
```

然后：

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @tests/test_samples/clean/cda_summary.xml
```

ICAP 监听 `1344` 端口。用原始 socket 测试：

```python
import socket
s = socket.create_connection(('127.0.0.1', 1344), timeout=5)
s.sendall(b'OPTIONS icap://localhost/respmod ICAP/1.0\r\nHost: localhost\r\n\r\n')
print(s.recv(4096).decode())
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
| `tests/test_parser.rs` | 集成：解析 + 端到端管线 |
| `tests/test_rules.rs` | 集成：规则引擎 + 判定融合 |
| `tests/test_samples/clean/` | 良性 XML/HL7 样本 |
| `tests/test_samples/malicious/` | XXE、XSLT、脚本注入样本 |

集成测试调用**公开**管线入口（`pipeline::run`），而非内部实现 —— 因此它们能在解析器实现变更后继续工作。

## 添加依赖

项目简介禁止不必要的依赖。添加前先检查标准库或现有依赖是否已覆盖。`tower-http` 正是因此被移除的。
