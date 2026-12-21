# API 参考

## HTTP API

基础 URL：`http://<host>:8080`

### `GET /health`

存活探针。进程存活时返回 `200`。

```json
{ "status": "ok" }
```

### `GET /api/v1/status`

引擎状态与配置摘要。

```json
{
  "version": "0.1.0",
  "rules_enabled": true,
  "ai_enabled": false,
  "rules_loaded": 7,
  "max_body_bytes": 33554432,
  "cache_enabled": false
}
```

### `POST /api/v1/scan`

扫描一份原始载荷。

**请求**

| 请求头 | 是否必需 | 说明 |
|---|---|---|
| `Content-Type` | 推荐 | 驱动格式检测。`application/xml`、`application/hl7-v2`、`application/json`、`text/plain` |
| body | 是 | 载荷原文 |

**响应** —— 扫描完成时始终返回 `200`，即使是拦截判定。调用方检查 `verdict` 字段。传输层失败使用 4xx/5xx。

```json
{
  "id": "18f3a1c0b2d4e5f6-1",
  "verdict": "malicious",
  "score": 1.0,
  "findings": [
    {
      "engine": "rule",
      "rule_id": "active.script_tag",
      "severity": "critical",
      "message": "script element in payload"
    }
  ],
  "elapsed_ms": 2,
  "cached": false
}
```

**判定值**

| 值 | 含义 | 是否拦截 |
|---|---|---|
| `clean` | 没有引擎产生可操作发现 | 否 |
| `suspicious` | 有可疑之处，但未达拦截阈值 | 是 |
| `malicious` | 确认为恶意 | 是 |
| `error` | 管线自身失败 | 是（fail-closed） |

**引擎值**：`precheck`、`parser`、`rule`、`ai`

**严重度值**：`info`、`warn`、`critical`

**错误**

| 状态码 | 原因 |
|---|---|
| `413` | 请求体超过 `scan.max_body_bytes` |
| `400` | 请求格式错误 |
| `500` | 内部错误 |

**示例**

```bash
curl -sS -X POST http://localhost:8080/api/v1/scan \
  -H 'Content-Type: application/xml' \
  --data-binary @sample.xml | jq
```

### `POST /api/v1/rules/reload`

热重载 YARA 规则。从 `scan.rules_dir` 重新编译所有 `.yar` 文件。编译失败时保留旧引擎不变 —— 更新绝不能削弱现有防护。

**响应**

```json
{
  "status": "ok",
  "rules_loaded": 42
}
```

**示例**

```bash
# 导入社区规则后重载
python scripts/import_rules.py https://github.com/Yara-Rules/rules
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## ICAP

ZephyrScan 在 `server.icap_addr`（默认 `1344`）上实现 RFC 3507。

### `OPTIONS`

能力通告。

```
ICAP/1.0 200 OK
Methods: RESPMOD, REQMOD
Allow: 204
Preview: 1024
Service: ZephyrScan
ISTag: "zephyrscan-0.1"
Max-Connections: 256
Options-TTL: 3600
Transfer-Encoding: chunked
```

### `RESPMOD` / `REQMOD`

扫描封装的 HTTP 请求体。ZephyrScan 不作为 HTTP 代理，也从不重写封装的消息。

| 响应 | 含义 |
|---|---|
| `204 No Modifications` | 干净 —— 转发原始消息 |
| `403 Forbidden` | 拦截判定 —— 不要转发 |
| `400 Bad Request` | ICAP 请求格式错误 |
| `405 Method Not Allowed` | 不支持的方法 |

**响应头：**

| 头 | 说明 |
|---|---|
| `X-Scan-Verdict` | 判定结果（`clean` / `suspicious` / `malicious` / `error`） |
| `X-Infection-Found` | 威胁详情（仅 403 响应） |
| `Encapsulated` | `null-body=0`（204）或 `res-body=0`（403） |

### Preview 模式（流式）

调用方通过 `Preview: N` 头自行决定，无需服务端配置：

| 调用方行为 | 服务端行为 |
|---|---|
| 发送 `Preview: 1024` | 读 1KB → 早期判定 → 命中直接返回 204/403；未命中回 `100 Continue` 继续接收 |
| 不发送 `Preview` | 读完完整封装体 → 完整扫描 |

**示例：调用方声明预览**

```
RESPMOD icap://server/respmod ICAP/1.0
Preview: 1024
Encapsulated: req-hdr=0, res-hdr=137, res-body=274
[前 1024 字节]
```

**服务端早期命中：**

```
ICAP/1.0 403 Forbidden
X-Infection-Found: Type=0; Resolution=2; Threat=xml.xxe.external_entity
Encapsulated: res-body=0
{"verdict":"Malicious","score":1.0,"threats":["xml.xxe.external_entity"]}
```

**服务端未命中，继续接收：**

```
ICAP/1.0 100 Continue
```

### Squid 集成

```
icap_enable on
icap_send_client_ip on
icap_service zephyr_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod
adaptation_access zephyr_resp allow all
```

`bypass=0` 是刻意的：如果 ZephyrScan 不可达，Squid 会 fail-closed，而非转发未扫描的内容。

## 配置

分层加载，优先级从低到高：

1. 内置默认值
2. 引入的外部配置文件（通过 `include` 键）
3. 主 TOML 文件（`--config <path>` 或 `ZEPHYR_CONFIG`）
4. 以 `ZEPHYR_` 为前缀的环境变量，`__` 作为嵌套分隔符

### 引入外部配置文件

在主配置文件中通过 `include` 键引入其他 TOML 文件：

```toml
# 路径相对于主配置文件，或绝对路径
include = ["cache.toml", "logging.toml"]
```

引入的文件优先级低于主文件 —— 主文件中的同名键会覆盖引入文件。适合将不同职责的配置拆分到不同文件。

### 环境变量覆盖

```bash
ZEPHYR_SCAN__AI_ENABLED=true
ZEPHYR_CACHE__ENABLED=true
ZEPHYR_CACHE__URL=redis://redis:6379
```

每个配置项及其默认值见 `conf/zephyrscan.toml.example`。
