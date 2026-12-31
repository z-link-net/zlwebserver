# 16 — 对外 HTTP 接口参考

> 读者：调用方 / 前端 / 运维。本文只描述**外部可观察行为**（响应字节、状态码、头、约束）。
> 代码扩展接口见 [13](13-api-extension.md)，协议合规性见 [14](14-protocol-compliance.md)。
> 核对源：[router/router_gen.zig](../../src/router/router_gen.zig)、[handler/static.zig](../../src/handler/static.zig)、[handler/proxy.zig](../../src/handler/proxy.zig)、[pipeline/pipeline.zig](../../src/pipeline/pipeline.zig)、[filter/](../../src/filter/)。

## 1. 监听入口

| 入口 | 默认 | 开关 | 说明 |
|------|------|------|------|
| HTTP/1.1 + HTTP/2 | `:8080` | `port` / `ZLWEBSERVER_PORT` | 明文；H2 支持 prior knowledge 与 h2c Upgrade（无请求体 + `HTTP2-Settings`） |
| HTTPS（TLS 1.3，ALPN h2/http1.1） | `:8443` | `[tls].enabled` + `port` + `cert_file/key_file` | 实际出示配置证书；未配置或不可读时启动被 `validate()` 阻断，见 [20](20-security-hardening.md) §3 |
| HTTP/3（QUIC） | `:9443`（仓库 toml） | 编译期 `-Dhttp3` | 由 zlquic 承载；端口仅用于 Alt-Svc 通告 |
| Alt-Svc 通告 | `h3=":<quic_port>"; ma=86400; persist=1` | `quic_port` | 只注入在路由模板响应上（见 §3） |

## 2. 路由总表

| 优先级 | 匹配 | 命中行为 | 适用协议 |
|--------|------|----------|----------|
| 1 | 精确 `/` | 200 `Hello Final` | H1 / H2 / H3 |
| 1 | 精确 `/api/status` | 200 `UP-AND-OK` | H1 / H2 / H3 |
| 1 | 精确 `/echo` | 200 回显请求体（空则 `echo`） | H1 / H2 / H3 |
| 1 | 精确 `/api/trailers` | 200 `trailers-ok` + 响应 trailers（H1 chunked 尾块 / H2 trailing HEADERS） | H1 / H2 / H3 |
| 2 | `[[routes]]` 动态路由（radix，`:name` 段参数） | 配置的静态状态/正文 | H1 / H2 / H3 |
| 2 | `[[redirects]]` 前缀重定向 | 3xx + `Location` | H1 / H2 / H3 |
| 3 | `[proxy].path_prefix`（默认 `/api`）或 `[[sites]].proxy_prefix` **且按 `/` 段边界命中** | H1：异步字节桥（支持 H1/TLS H1/H2/H2C 上游）；H2：流级异步回源（支持 H1/TLS H1/H2C/TLS H2 上游 + `h3://` QUIC 上游，H2/H2C/TLS H2 走会话池 + 建连合并）；H3：流级异步回源（H1/TLS H1/H2C/TLS H2 + `h3://`，H2/H2C/TLS H2 走会话池 + 建连合并，响应流式写回并转发 trailers、支持响应压缩）；H1 另有代理桥 + `h3://` 非阻塞 H3 任务（合成响应分块写出） | H1 / H2 / H3 均完整（H1/TLS H1 上游每流一条连接；`h3://` 仅 IPv4、worker 内会话池按节点复用 QUIC 连接） |
| 4 | 静态根下存在的文件 | 200 文件内容（条件请求 304、单段 Range 206/416、压缩协商） | H1：`StaticHandler` 零拷贝流式；H2/H3：mmap `FileMeta` + `body_stable` 分片流式 |
| 5 | 其余 | 404 | H1 / H2 / H3 |

段边界规则：`/api/users` 命中 `/api` 前缀；`/apifile` **不命中**（防前缀劫持）。优先顺序：精确路由 → 动态路由 → 重定向 → 代理 → 静态 → 404。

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

### 3.4 `GET /api/trailers`（响应 trailers 样例）

H1（`curl --http1.1 --raw -D-`，chunked 尾块是 trailers 的唯一合法 H1 表达）：

```http
HTTP/1.1 200 OK
content-type: text/plain
Transfer-Encoding: chunked
Connection: keep-alive

b
trailers-ok
0
x-checksum: abc123
x-duration-ms: 42

```

H2/H3 走 trailing HEADERS(END_STREAM)：`HEADERS(:status 200)` → `DATA("trailers-ok")` → `HEADERS(x-checksum, x-duration-ms)`。实现见 [response_write.zig](../../src/protocol/http1/response_write.zig)：`trailers` 非空即强制 chunked，HEAD 只回头部但 framing 与 GET 等价，头名/头值经 CRLF 注入校验。

### 3.5 静态文件（路由未命中且文件存在）

```http
HTTP/1.1 200 OK
Date: <HTTP-date>
Server: zlwebserver
ETag: "<mtime>-<size>"
Last-Modified: <HTTP-date>
Cache-Control: public, max-age=<static_cache_max_age_secs>
Accept-Ranges: bytes
Content-Type: <按扩展名>
Content-Length: <size 或 Range 区间长度>
[Content-Encoding: gzip | br | zstd]
[Content-Range: bytes <start>-<end>/<total>]
Vary: Accept-Encoding
[[[headers]] 注入头]
Connection: keep-alive | close

<文件内容（HEAD/304 为空，416 为空体）>
```

- **Alt-Svc**：H1 静态响应不带；H2/H3 统一静态路径（`fillStaticHeaders`）带 `alt-svc`，并带相同实体头（date/server/etag/last-modified/cache-control/accept-ranges/vary）。
- MIME 覆盖 `.html/.htm/.css/.js/.mjs/.json/.map/.xml/.txt/.svg/.png/.jpg/.jpeg/.gif/.webp/.ico/.woff/.woff2/.ttf/.wasm/.pdf/.mp4` 等，未知回落 `application/octet-stream`。
- **条件请求 / Range**（三协议一致）：`If-None-Match` 优先，其次 `If-Modified-Since` → **304**；单段 `Range: bytes=` → **206**（带 `Content-Range`）或 **416**（`Content-Range: bytes */<size>`，空体）。覆盖静态资源、H2/H3 内置/动态路由与 H1 内置 `/`、`/api/status`、`/echo`、`/api/trailers`；代理路径把 `Range` 原样转发上游并透传 206，不对流式代理响应二次切片。
- **压缩**：按 `Accept-Encoding` 优先发送已有预压缩 sidecar（`.gz/.br/.zst`）；`static_runtime_compress=true` 时 sidecar 未命中可现场编码 br/zstd/gzip（同时接受多种时优先 br→zstd→gzip，大小区间/MIME 白名单、跳过 Range、每线程 4 槽 LRU 缓存按编码分别缓存）；br/zstd 依赖运行期动态库，缺失时自动跳过；`Content-Length` 与 `ETag` 按所选表示计算。H2/H3 下游代理的 200 定长可压缩响应按同一压缩引擎在响应体收齐后压缩并改写响应头；H1 透明字节桥不压缩。
- **方法语义**：静态命中时非 GET/HEAD → **405** + `Allow`；`OPTIONS`（含 `OPTIONS *`）→ `Allow`（静态 OPTIONS 为 204）。内置路由同样按方法分派：`/`、`/echo` 允许 GET/HEAD/POST/OPTIONS（保留既有 POST `/` 兼容），`/api/status`、`/api/trailers` 允许 GET/HEAD/OPTIONS；非法方法 → **405** + `Allow`，`OPTIONS` → **204** + `Allow`。
- 静态根下文件不存在 → 404；静态根为空或路径畸形时走旧式 404 模板（带 Alt-Svc）。

### 3.5.1 404 形态

| 场景 | 响应 | 带 Alt-Svc |
|------|------|-----------|
| H1 静态根已启用、文件不存在 | `HTTP/1.1 404 Not Found` + `Content-Length: 0` | ❌ |
| H1 静态根为空 / 路径畸形（空或非 `/` 开头） | `HTTP/1.1 404 Not Found` + `Content-Length: 0` + `Alt-Svc: …` | ✅ |
| H2/H3 未命中静态文件 | `404` + body `Not Found`（默认模板头含 alt-svc） | ✅ |

### 3.6 安全与错误响应

| 状态 | 精确响应 | 触发 |
|------|----------|------|
| 403 | `HTTP/1.1 403 Forbidden` / `Content-Length: 9` / `Connection: close` / body `forbidden` | `[firewall]` 命中且对端 IP 已知 |
| 429 | `HTTP/1.1 429 Too Many Requests` / `Content-Length: 12` / `Connection: close` / body `rate limited` | `[guard]` 令牌桶耗尽 |
| 413 | `HTTP/1.1 413 Payload Too Large` / `Content-Length: 0` / `Connection: close` | 头部 > 16KB 或请求体 > `max_body_bytes`（1MB） |
| 411 | `HTTP/1.1 411 Length Required` / `Content-Length: 0` / `Connection: close` | 出现非 chunked 或重复 `Transfer-Encoding`（精确 chunked 已支持） |
| 417 | `HTTP/1.1 417 Expectation Failed` / `Content-Length: 0` / `Connection: close` | `Expect` 值不是 `100-continue` |
| 400 | `HTTP/1.1 400 Bad Request` / `Content-Length: 0` / `Connection: close` | 其他解析错误：obs-fold 折行头、多 `Content-Length` 值不一致、TE+CL 并存、重复/非法 `Host`、非法字段名、绝对 URI 目标、方法/路径含控制字符 |
| 502 | `HTTP/1.1 502 Bad Gateway` / `Content-Type: text/plain` / `Content-Length: 11` / `Connection: close` / body `Bad Gateway` | 代理全节点失败、连接超时、请求缓存超限、H3 上游响应/入队失败 |

H1 拒绝响应一律 `Connection: close`；H2/H3 为帧内状态码（403 `forbidden` / 429 `rate limited`），无 `Connection` 头概念。

## 4. 状态码全集

| 码 | 是否会出现 | 说明 |
|----|-----------|------|
| 101 | ✅ | h2c Upgrade 切换、代理透传上游 WebSocket 101 |
| 200 | ✅ | 路由 / 静态命中 |
| 204 | ✅ | 静态 `OPTIONS` |
| 206 | ✅ | 单段 Range（静态 / H2/H3 内置与动态 / H1 内置路由；代理透传上游 206） |
| 304 | ✅ | 静态条件请求 |
| 400 | ✅ | 其他解析失败（obs-fold / CL 冲突 / TE+CL / 非法字符）；H2 协议错误不降级为 400，而是 RST/GOAWAY |
| 403 | ✅ | 防火墙（需 posix 后端或 H3 透传身份） |
| 404 | ✅ | 未命中 |
| 405 | ✅ | 静态非 GET/HEAD |
| 411 | ✅ | 非 chunked / 重复 `Transfer-Encoding`；精确 chunked 正常解析 |
| 413 | ✅ | 超限 |
| 416 | ✅ | Range 越界（同上） |
| 417 | ✅ | 未知 `Expect`（仅支持 `100-continue`） |
| 429 | ✅ | 限流 |
| 502 | ✅ | 代理失败（含 H3 上游失败） |
| 500 / 503 | ❌ | 代码中无生成路径 |

## 5. 请求约束（实测）

| 约束 | 值 | 越界行为 |
|------|-----|----------|
| 请求行 + 头部总长 | 16KB（`max_header_bytes`） | 413 |
| 请求体 | 1MB（顶层 `max_body_bytes`，SIGHUP 可热更） | 413 |
| 请求体定界 | `Content-Length` 与精确 `chunked` | 非 chunked/重复 TE → **411**；TE+CL 并存 → 400 |
| 头折行 | 禁止（obs-fold） | 400 |
| 多 `Content-Length` 不一致 | 禁止 | 400 |
| 方法 | 内置精确路由与静态资源均实现 405/`Allow`/OPTIONS 语义（`/`、`/echo` 保留 POST 兼容）；动态路由按 path 路由 | `HEAD` 三协议只回头部（保留 `Content-Length`）；`CONNECT` 无隧道（authority-form 400） |
| 版本 | 不校验请求行版本 | 响应恒 `HTTP/1.1` |
| Keep-Alive | `Connection: close` 关闭（大小写不敏感） | `keepalive.max_requests` 达上限后关闭 |
| Pipelining | 顺序处理 | 无并行 |

## 6. 三协议差异对照

| 维度 | HTTP/1.1 | HTTP/2 | HTTP/3 |
|------|----------|--------|--------|
| 路由 | 精确 + 动态 + 重定向 + 代理 + 静态 | 同左 | 同左（代理仍回 502） |
| 静态大文件 | `StaticHandler` 零拷贝流式 | mmap `FileMeta` + `body_stable` 按流控分片 | 同 H2（native 引擎按 64 KiB 窗口分片写回） |
| 代理 | 异步字节桥，支持 H1/TLS H1/H2/H2C 上游 | 流级异步回源，支持 H1/TLS H1/H2C/TLS H2 + `h3://`（H2/H2C/TLS H2 会话池 + 建连合并） | 流级异步回源（H2/H2C/TLS H2 会话池 + 建连合并；`h3://` 会话池；响应 trailers/压缩） |
| 安全拒绝 | 明文 403/429 + 关连接 | 帧内 403/429 | 帧内 403/429 |
| `Alt-Svc` | 路由模板带；静态响应不带 | 统一静态路径带；handler 未给头时默认模板含 alt-svc | handler 未给头时由 adapter 默认模板注入；静态头带 alt-svc |
| `ETag`/`Last-Modified`/`Cache-Control`/`304`/`Range` | 静态响应带 | 静态响应带（同语义） | 静态响应带（同语义） |
| 并发流 | 1 请求/连接（KA 复用） | 16（`h2_max_streams`） | `max_concurrent_streams`（默认 16384） |

## 7. 与客户端/CDN 的兼容性提醒

1. **内置精确路由（`/`、`/api/status`、`/echo`）为手写模板**，不带 `Date`/`Server`/`Vary`/`ETag`/`Last-Modified`；静态响应带全套实体头。
2. **304 / Range 覆盖静态与内置/动态路由**：304 仅静态条件请求；单段 Range 206/416 覆盖静态、H2/H3 内置/动态与 H1 内置路由；代理路径透传上游 206，不二次切片。
3. **HEAD 三协议均只回头部**：`Content-Length`（或 trailers 时的 chunked framing）与 GET 等价，但无 body。
4. **H1 静态响应不带 `Alt-Svc`**；H2/H3 静态响应与 H1 路由模板带 `Alt-Svc`，H3 发现可先访问路由路径。
5. **代理能力**：H1/H2/H3 下游均已支持反向代理（支持 H1/TLS H1/H2C/TLS H2 上游，以及 `h3://` QUIC 上游，仅 IPv4、响应流式回源（支持 >1 MiB 与响应 trailers）、worker 内按节点复用 QUIC 会话）；H2 与 H3 下游 → H2/H2C/TLS H2 上游复用回源会话池并参与同节点建连合并，H1/TLS H1 上游每流一条连接；H3 下游响应流式写回（有界待发缓冲背压，支持 >1 MiB、响应 trailers 与小定长可压缩响应压缩），并支持 RFC 9220 扩展 CONNECT WebSocket 隧道（仅 native QUIC 引擎；H1/H2/H3 下游均可回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游，`h3://` 隧道复用 worker 级 QUIC 会话池）。
6. **压缩**：静态 sidecar（`.gz/.br/.zst`）三协议一致；`static_runtime_compress` 开启后 sidecar 未命中可现场编码 br/zstd/gzip（优先 br→zstd→gzip，含每线程 LRU 缓存；br/zstd 依赖运行期动态库，缺失时自动跳过）。

## 8. 验证命令

```bash
curl -s  localhost:8080/                      # Hello Final
curl -si localhost:8080/ | grep -i alt-svc    # h3=":9443"
curl -s  localhost:8080/api/status            # UP-AND-OK
curl -s -d ping localhost:8080/echo           # ping
curl -si localhost:8080/style.css             # 200 + ETag/Last-Modified/Date/Server/Vary，无 Alt-Svc
curl -si -H 'Range: bytes=0-3' localhost:8080/style.css   # 206 + Content-Range
curl -si -H 'If-None-Match: "<etag>"' localhost:8080/style.css # 304
curl -si -H 'Accept-Encoding: gzip' localhost:8080/style.css  # 命中 sidecar 或运行期 gzip
curl -s --compressed -H 'Accept-Encoding: br' localhost:8080/style.css   # 运行期 br
curl -s --compressed -H 'Accept-Encoding: zstd' localhost:8080/style.css # 运行期 zstd
curl -si localhost:8080/missing.zzz           # 404
curl -sI localhost:8080/                      # HEAD 只回头部，Content-Length 与 GET 一致
curl --http2-prior-knowledge -s localhost:8080/echo -d x
```

## 相关页面

[Home](Home.md) ｜ [07-路由与业务处理器](07-routing-handlers.md) ｜ [09-过滤器与安全](09-filters-security.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md) ｜ [17-故障排查手册](17-troubleshooting.md)
