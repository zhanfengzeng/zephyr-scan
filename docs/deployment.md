# 部署指南

## Docker（推荐）

```bash
docker compose up -d
```

这会在端口 `8080`（HTTP）和 `1344`（ICAP）上启动 ZephyrScan，并附带一个用于结果缓存的 Redis 实例。

验证：

```bash
curl -sS http://localhost:8080/health
curl -sS http://localhost:8080/api/v1/status | jq
```

## 从源码构建

### 环境要求

- Rust 1.80+（Windows 上使用 MSVC 工具链，其他平台使用默认工具链）
- Redis 6+（可选 —— 仅在 `cache.enabled = true` 时需要）

### 构建

```bash
cargo build --release
```

二进制文件位于 `target/release/zephyr-scan`。

### 运行

```bash
cp conf/zephyrscan.toml.example conf/zephyrscan.toml
./target/release/zephyr-scan --config conf/zephyrscan.toml
```

## 配置

配置是分层的 —— 内置默认值、TOML 文件、环境变量。完整的优先级规则见 `docs/api.md`，每个配置项见 `conf/zephyrscan.toml.example`。

### 生产检查清单

| 配置项 | 推荐值 | 原因 |
|---|---|---|
| `logging.format` | `json` | 机器可解析，便于日志采集 |
| `logging.level` | `info` | `debug` 过于冗长，可能泄露时序细节 |
| `cache.enabled` | `true` | 避免重复扫描相同载荷 |
| `scan.max_body_bytes` | 在流量允许范围内尽量低 | 限制最坏情况内存占用 |
| `server.max_concurrency` | 按 CPU 核数设置 | 防止负载下队列崩溃 |

## 在代理后方运行

ZephyrScan 设计为部署在 Squid 或类似支持 ICAP 的代理之后。Squid 配置片段见 `docs/api.md`。

如果直接暴露 HTTP API，请将其置于 TLS 和认证之后 —— API 本身不实现这两者。

## 资源限制

扫描器受以下限制约束：

- `scan.max_body_bytes` —— 载荷大小硬上限（默认 32 MiB）
- `MAX_NODES = 200_000` —— 解析器节点数上限
- `MAX_DEPTH = 128` —— 解析器嵌套深度上限
- `server.max_concurrency` —— 在途扫描数上限

这些是防御 zip 炸弹、XML 炸弹和深度嵌套文档的手段。如果流量更受限，可以调低这些值。

## 监控

| 端点 | 用途 |
|---|---|
| `GET /health` | 存活探针 |
| `GET /api/v1/status` | 就绪检查 + 配置内省 |

日志为结构化 JSON。每次扫描发出一条 `scan complete`（或 `icap scan complete`）事件，携带 `id`、`verdict`、`score`、`findings`、`bytes` 和 `elapsed_ms`。载荷内容永不记录。

### 日志轮转

传统部署（`logging.output = "file"` 或 `"both"`）支持自动轮转：

```toml
[logging]
output = "both"

[logging.file]
path = "/var/log/zephyr-scan/zephyr-scan.log"
rotation = "daily"        # daily | hourly | size
max_size_mb = 100         # rotation = "size" 时生效
max_files = 30            # 保留历史文件数
max_age_days = 90         # 保留天数
compress = true           # gzip 压缩历史日志
```

容器部署推荐使用 `output = "stdout"`，由容器运行时（Docker/Kubernetes）收集日志。

## 升级

```bash
docker compose pull
docker compose up -d
```

配置仅在启动时读取 —— 修改后需重启进程才能生效。
