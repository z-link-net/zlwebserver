# 16 — 对外 HTTP 接口参考

> 读者：调用方 / 前端 / 运维。本文只描述**外部可观察行为**（响应字节、状态码、头、约束）。
> 代码扩展接口见 [13](13-api-extension.md)，协议合规性见 [14](14-protocol-compliance.md)。
> 核对源：[router/router_gen.zig](../../src/router/router_gen.zig)、[handler/static.zig](../../src/handler/static.zig)、[handler/proxy.zig](../../src/handler/proxy.zig)、[pipeline/pipeline.zig](../../src/pipeline/pipeline.zig)、[filter/](../../src/filter/)。

## 1. 监听入口

| 入口 | 默认 | 开关 | 说明 |
|------|------|------|------|
| HTTP/1.1 + HTTP/2 | `:8080` | `port` / `ZLWEBSERVER_PORT` | 明文；H2 仅 prior knowledge（无 h2c Upgrade） |
| HTTPS（TLS 1.3，ALPN h2/http1.1） | `:8443` | `[tls].enabled` + `port` + `cert_file/key_file` | 实际出示配置证书；未配置或不可读时启动被 `validate()` 阻断，见 [20](20-security-hardening.md) §3 |
| HTTP/3（QUIC） | `:9443`（仓库 toml） | 编译期 `-Dhttp3` | 由 zlquic 承载；端口仅用于 Alt-Svc 通告 |
| Alt-Svc 通告 | `h3=":<quic_port>"; ma=86400; persist=1` | `quic_port` | 只注入在路由模板响应上（见 §3） |

## 2. 路由总表

| 优先级 | 匹配 | 命中行为 | 适用协议 |
|--------|------|----------|----------|
| 1 | 精确 `/` | 200 `Hello Final` | H1 / H2 / H3 |
| 1 | 精确 `/api/status` | 200 `UP-AND-OK` | H1 / H2 / H3 |
| 1 | 精确 `/echo` | 200 回显请求体（空则 `echo`） | H1 / H2 / H3 |
| 2 | `[proxy].path_prefix`（默认 `/api`）**且按 `/` 段边界命中** | H1：异步建桥转发；H2/H3：同步 **502** | H1 完整；H2/H3 仅 502 |
| 3 | 静态根下存在的文件 | 200 文件内容 | H1：`StaticHandler` 流式；H2/H3：`getFileData` 整块 |
| 4 | 其余 | 404 | H1 / H2 / H3 |

段边界规则：`/api/users` 命中 `/api` 前缀；`/apifile` **不命中**（防前缀劫持）。

## 3. 逐接口响应契约（HTTP/1.1 精确字节）

### 3.1 `GET /`（任何方法均命中，见 §5）

```http
HTTP/1.1 200 OK
Content-Length: 11
Alt-Svc: h3=":9443"; ma=86400; persist=1

Hello Final
```

### 3.2 `GET /api/status`

```http
HTTP/1.1 200 OK
Content-Length: 9
Alt-Svc: h3=":9443"; ma=86400; persist=1

UP-AND-OK
```

### 3.3 `POST /echo`（任意 body）

```http
HTTP/1.1 200 OK
Content-Type: text/plain
Content-Length: <body 长度>
Connection: keep-alive | close

<原样回显 body>
```

body 为空时回 `echo`（4 字节）。`Connection` 由请求决定。H1 下 body 超过 tx 缓冲（约 4KB）时，头部留在 `tx_buffer`、body 经 `tx_file_data` 分片发送，不再返回 413 或静默丢弃；请求体上限仍受 `max_body_bytes`（默认 1MB）约束。

### 3.4 静态文件（路由未命中且文件存在）

```http
HTTP/1.1 200 OK
Content-Type: text/html | text/css | application/javascript | application/octet-stream
Content-Length: <size>
ETag: "<mtime_hex>-<size_hex>"
Cache-Control: public, max-age=3600
Connection: keep-alive | close

<文件内容>
```

- **不带 `Alt-Svc`**（与路由模板不同，客户端不会从静态响应获知 H3 端口）。
- MIME 仅识别 `.html` / `.css` / `.js`，其余全为 `application/octet-stream`。
- 无 `Last-Modified`，**不支持条件请求（不会返回 304）**；`ETag` 仅作标识。

### 3.5 404 两种形态

| 场景 | 响应 | 带 Alt-Svc |
|------|------|-----------|
| 静态根已启用、文件不存在 | `HTTP/1.1 404 Not Found` + `Content-Length: 0` | ❌ |
| 静态根为空 / 路径畸形（空或非 `/` 开头） | `HTTP/1.1 404 Not Found` + `Content-Length: 0` + `Alt-Svc: …` | ✅ |

### 3.6 安全与错误响应

| 状态 | 精确响应 | 触发 |
|------|----------|------|
| 403 | `HTTP/1.1 403 Forbidden` / `Content-Length: 9` / `Connection: close` / body `forbidden` | `[firewall]` 命中且对端 IP 已知 |
| 429 | `HTTP/1.1 429 Too Many Requests` / `Content-Length: 12` / `Connection: close` / body `rate limited` | `[guard]` 令牌桶耗尽 |
| 413 | `HTTP/1.1 413 Payload Too Large` / `Content-Length: 0` / `Connection: close` | 头部 > 16KB 或请求体 > `max_body_bytes`（1MB） |
| 411 | `HTTP/1.1 411 Length Required` / `Content-Length: 0` / `Connection: close` | 出现非 chunked 或重复 `Transfer-Encoding`（精确 chunked 已支持） |
| 417 | `HTTP/1.1 417 Expectation Failed` / `Content-Length: 0` / `Connection: close` | `Expect` 值不是 `100-continue` |
| 400 | `HTTP/1.1 400 Bad Request` / `Content-Length: 0` / `Connection: close` | 其他解析错误：obs-fold 折行头、多 `Content-Length` 值不一致、TE+CL 并存、重复/非法 `Host`、非法字段名、绝对 URI 目标、方法/路径含控制字符 |
| 502 | `HTTP/1.1 502 Bad Gateway` / `Content-Type: text/plain` / `Content-Length: 11` / `Connection: close` / body `Bad Gateway` | 代理全节点失败、连接超时、请求缓存超限、H2/H3 命中代理前缀 |

H1 拒绝响应一律 `Connection: close`；H2/H3 为帧内状态码（403 `forbidden` / 429 `rate limited`），无 `Connection` 头概念。

## 4. 状态码全集

| 码 | 是否会出现 | 说明 |
|----|-----------|------|
| 200 | ✅ | 路由 / 静态命中 |
| 400 | ✅ | 其他解析失败（obs-fold / CL 冲突 / TE+CL / 非法字符）；H2 协议错误不降级为 400，而是 RST/GOAWAY |
| 411 | ✅ | 非 chunked / 重复 `Transfer-Encoding`；精确 chunked 正常解析 |
| 403 | ✅ | 防火墙（需 posix 后端或 H3 透传身份） |
| 404 | ✅ | 未命中 |
| 413 | ✅ | 超限 |
| 417 | ✅ | 未知 `Expect`（仅支持 `100-continue`） |
| 429 | ✅ | 限流 |
| 502 | ✅ | 代理失败 / H2·H3 代理前缀 |
| 500 / 503 / 304 / 101（主动） | ❌ | 代码中无生成路径；101 仅在代理透传上游响应时出现 |

## 5. 请求约束（实测）

| 约束 | 值 | 越界行为 |
|------|-----|----------|
| 请求行 + 头部总长 | 16KB（`max_header_bytes`） | 413 |
| 请求体 | 1MB（顶层 `max_body_bytes`，SIGHUP 可热更） | 413 |
| 请求体定界 | `Content-Length` 与精确 `chunked` | 非 chunked/重复 TE → **411**；TE+CL 并存 → 400 |
| 头折行 | 禁止（obs-fold） | 400 |
| 多 `Content-Length` 不一致 | 禁止 | 400 |
| 方法 | **任意方法均按 path 路由** | `HEAD /` 会返回 body；`CONNECT` 无隧道；无 405 |
| 版本 | 不校验请求行版本 | 响应恒 `HTTP/1.1` |
| Keep-Alive | `Connection: close` 关闭（大小写不敏感） | `keepalive.max_requests` 达上限后关闭 |
| Pipelining | 顺序处理 | 无并行 |

## 6. 三协议差异对照

| 维度 | HTTP/1.1 | HTTP/2 | HTTP/3 |
|------|----------|--------|--------|
| 路由 | 3 精确 + 代理 + 静态 | 3 精确 + 代理(502) + 静态(整块) | 同 H2 |
| 静态大文件 | `StaticHandler` 零拷贝流式 | `getFileData` 整块进响应体 | 同 H2 |
| 代理 | 异步建桥，完整转发 | 同步 502 | 同步 502 |
| 安全拒绝 | 明文 403/429 + 关连接 | 帧内 403/429 | 帧内 403/429 |
| `Alt-Svc` | 路由模板带；静态响应不带 | 不注入 | handler 未给头时由 adapter 默认模板注入 |
| `ETag`/`Cache-Control` | 静态响应带 | 不经过 `StaticHandler`，**无此二头** | 同 H2 |
| 并发流 | 1 请求/连接（KA 复用） | 16（`h2_max_streams`） | `max_concurrent_streams`（默认 16384） |

## 7. 与客户端/CDN 的兼容性提醒

1. **无 `Date` / `Server` / `Vary` 头**：依赖这些头的缓存层需自行补齐。
2. **无 304**：静态资源每次返回全量 body（`Cache-Control: max-age=3600` 仍可让客户端本地缓存）。
3. **HEAD 与 GET 返回相同 body**：部分客户端/探针会读到 body，需注意。
4. **静态响应无 `Alt-Svc`**：H3 发现依赖先访问路由路径。
5. **H2/H3 不支持反向代理**：网关型用法必须走 H1（或前置 L7 代理）。

## 8. 验证命令

```bash
curl -s  localhost:8080/                      # Hello Final
curl -si localhost:8080/ | grep -i alt-svc    # h3=":9443"
curl -s  localhost:8080/api/status            # UP-AND-OK
curl -s -d ping localhost:8080/echo           # ping
curl -si localhost:8080/style.css             # 200 + ETag + Cache-Control，无 Alt-Svc
curl -si localhost:8080/missing.zzz           # 404，无 Alt-Svc
curl -sI localhost:8080/                      # HEAD 仍带 body 长度
curl --http2-prior-knowledge -s localhost:8080/echo -d x
```

## 相关页面

[Home](Home.md) ｜ [07-路由与业务处理器](07-routing-handlers.md) ｜ [09-过滤器与安全](09-filters-security.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md) ｜ [17-故障排查手册](17-troubleshooting.md)
