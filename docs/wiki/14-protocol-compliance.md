# 14 — 协议合规矩阵与实现边界

> 口径：本页只记录 **zlwebserver 自身实现**的协议行为，每项给出源码位置或「未实现」结论。
> HTTP/3 的 QUIC 帧与 QPACK 编解码在 zlquic，本仓库只有适配层（§4），其合规性以平台层文档为准。
> 三档标注：**已实现**（生产路径 + 测试）/ **部分实现**（有明确限制）/ **未实现**。

## 1. 总体声明

本仓库**不声称任何协议的完整合规**。实测结论：HTTP/1.1 与 HTTP/2 的核心帧/报文路径已实现且带回归测试；HTTP/2 的 server push、priority 树未实现（请求/响应 trailers 已支持），h2c Upgrade 已支持；HTTP/3 只做适配；TLS 1.3 已支持服务端会话恢复与可选 0-RTT（stateful 票据缓存，`[tls].enable_0rtt`），客户端认证（mTLS）已支持 TCP/TLS 与 HTTP/3/QUIC。选型时请按 §6 汇总表评估。

## 2. HTTP/1.1（RFC 9110 / 9112）

| 项 | 状态 | 实测证据与限制 |
|----|------|----------------|
| 报文头部边界 | 已实现 | `\r\n\r\n` SIMD 搜索，半包返回「等待更多数据」（[parser_gen.zig](../../src/protocol/http1/parser_gen.zig) `parse`） |
| 常见方法快速路径 | 已实现 | GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS 走 SIMD 分支（`matchKnownMethod`） |
| 其他方法 | 部分实现 | `slowParse` 对首行做通用切分，任意 token 均被接受（测试 `parser_gen: parser falls back to slowParse for unknown methods`）；**无方法白名单校验** |
| 方法语义 | 部分实现 | 静态资源非 GET/HEAD 回 **405** + `Allow`，`OPTIONS`（含 `OPTIONS *`）回 `Allow`（[static.zig](../../src/handler/static.zig) `handle`、[router_gen.zig](../../src/router/router_gen.zig) `notFoundHandler`）；H1 `HEAD` 经 pipeline `trimBodyForHead` 只回头部并保留 `Content-Length`（三协议一致）；精确路由仍只看 path（不按方法分派），`CONNECT` 无隧道（authority-form 在解析期 400） |
| 协议版本 | 部分实现 | 请求行版本不校验；响应模板恒为 `HTTP/1.1` |
| 请求目标形式 | 已实现 | 仅接受 origin-form（`/...`）与 `OPTIONS *`；绝对 URI/authority-form/CONNECT → **400** |
| 头部字段名 | 已实现 | 按 RFC 9110 tchar 校验；空字段名、名称内含空格/冒号 → **400**（抑制跨中间件解析差异） |
| `Host` | 部分实现 | 参与 `[[sites]]` 路由（根目录/代理前缀/证书）；重复 Host 或值含空白/控制字符 → **400**；仍不强制 HTTP/1.1 必带 Host |
| 请求体定界 | 已实现 | `setRequestFraming` 四条走私防护规则见下表 |
| `Transfer-Encoding: chunked` | **已实现（H1）** | 仅接受精确 `chunked`；解码后交给 handler，原始分帧保留给代理透传；trailer 接受但丢弃；非 chunked/重复 TE → **411** |
| `Expect: 100-continue` | **已实现（H1）** | 请求体未收齐时回 `HTTP/1.1 100 Continue` 再继续收；未知 Expect → **417**；TLS/H1 同样生效 |
| `Upgrade` / `101` | 部分实现 | h2c Upgrade 已支持：无请求体、`Connection: Upgrade` + `HTTP2-Settings`，101 后把原请求注入 H2 stream 1；`HTTP2-Settings` 仅校验存在，窗口参数以客户端后续 SETTINGS 为准；带体升级拒绝。WebSocket 在 H1 下游支持 `Upgrade: websocket` 代理隧道（回源 H1/TLS H1/H2C/TLS H2 与 `h3://`，经 `h3://` 时合成 101 并重算 `Sec-WebSocket-Accept`），H2/H3 下游分别使用 RFC 8441 / RFC 9220 扩展 CONNECT（[07](07-routing-handlers.md) §5） |
| Trailers | 部分实现（请求/响应代理链均透传） | 请求侧：H1 chunked trailer 解析后不暴露 H1 handler（H1 代理桥按原始字节透传）；H2 请求 trailers 接受并以 END_STREAM 结束流，暴露到 `HttpRequest.trailers`，并由 `proxy_request.buildH1Request` 编码为 H1 chunked 请求的 trailer 段（逐跳/定界字段过滤）；H2/H2C 上游由 `client_session.decodeChunkedRequest` 还原为 trailing HEADERS(END_STREAM)。响应侧：H2/H3 经 `HttpResponse.trailers` 发 trailing HEADERS；H1 业务响应经 [response_write.zig](../../src/protocol/http1/response_write.zig) 以 `Transfer-Encoding: chunked` + `0\r\n` 尾块发出（内置 `/api/trailers` 为端到端样例）；代理链路 H2 上游→H1 chunked、H1 上游→H2 trailing HEADERS 均已透传 |
| Keep-Alive | 已实现 | `Connection: close` 大小写不敏感、close-wins（`applyConnectionHeader`）；`keepalive.max_requests` 限请求数 |
| Pipelining | 部分实现 | 同一 rx 缓冲内顺序解析后续请求；无并行处理 |
| 响应头 | 部分实现 | 静态响应已带 `Date` / `Server: zlwebserver` / `Vary: Accept-Encoding` / `ETag` / `Last-Modified` / `Accept-Ranges`，并支持 `[[headers]]` 前缀注入；内置路由（`/`、`/api/status`）仍为手写模板 |
| 内容编码（压缩） | 已实现（静态 sidecar + 可选运行期 br/zstd/gzip） | 解析 `Accept-Encoding`（含 `q=`/`*`），按优先级 gzip→br→zstd 选择已存在的预压缩 sidecar（`<file>.gz`/`.br`/`.zst`），回 `Content-Encoding` 与 `Vary`；三协议一致。sidecar 缺失时可由 `static_runtime_compress` 开启运行期编码（支持 br/zstd/gzip，同时接受多种时按 br→zstd→gzip 选择；限定大小区间与可压缩 MIME、跳过 Range、`HEAD` 与 GET 同表示，压缩后不小于原文则回落 identity；`ETag`/`Content-Length` 按压缩表示计算；每线程 4 槽 LRU 缓存压缩结果，键含文件映射地址/大小/mtime/编码，文件更新自动失效）。运行期 br/zstd 经动态加载 `libbrotlienc.so.1`/`libzstd.so.1` 调用，动态库缺失时对应编码自动跳过；gzip 用 `std.compress.flate`。**代理响应不做压缩**。见 [static_encoding.zig](../../src/handler/static_encoding.zig)、[static_fs.zig](../../src/handler/static_fs.zig)、[runtime_compress.zig](../../src/handler/runtime_compress.zig) |
| 条件请求 / Range | 已实现（静态） | 静态资源支持 `If-None-Match` / `If-Modified-Since` → **304**，单段 `Range: bytes=` → **206/416**，三协议语义一致（H2 经 `emitResponseHeadersEx` 的 HPACK 字面量编码发送响应头，H3 透传）。仅限静态资源；代理/内置路由不适用。见 [static_meta.zig](../../src/handler/static_meta.zig)、[static.zig](../../src/handler/static.zig)、[session_response.zig](../../src/protocol/http2/session_response.zig) |

走私防护四规则（[parser_gen.zig](../../src/protocol/http1/parser_gen.zig) 测试固化）：

| 规则 | 触发条件 | 处置 |
|------|----------|------|
| 折行头 | 头部行以空格/Tab 开头（obs-fold） | `InvalidRequest` → **400** |
| CL 冲突 | 多个 `Content-Length` 值不一致 | `ConflictingContentLength` → **400** |
| TE+CL 歧义 | 同时出现 `Transfer-Encoding` 与 `Content-Length` | `AmbiguousRequestFraming` → **400** |
| TE 不支持 | 非 chunked 或重复 `Transfer-Encoding`（含 TE 列表） | `UnsupportedTransferEncoding` → **411** |
| 超限 | 头 > 16 KiB / 体 > `max_body_bytes` | `RequestTooLarge` → **413** |

状态码映射源：[pipeline.zig](../../src/pipeline/pipeline.zig) `rejectParseError`（除上述错误外均落 `else` → 400）；H2/TLS 路径不回 H1 文本，直接关连接。

## 3. HTTP/2（RFC 7540 / RFC 7541）

### 3.1 连接建立

| 项 | 状态 | 说明 |
|----|------|------|
| 连接前体 PREFACE | 已实现 | 明文路径强制比对 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`（[session.zig](../../src/protocol/http2/session.zig) `PREFACE` 常量、`consumePreface`） |
| TLS 下前体 | 部分实现 | 若首段字节不匹配 PREFACE 前缀，则按帧头直接处理（`consumePreface` 的 TLS 容错分支），即允许省略前体 |
| 协商方式 | 部分实现 | 仅「prior knowledge」与 TLS ALPN=`h2` |
| `h2c` Upgrade | 已实现 | 明文 HTTP/1.1 带 `Connection: Upgrade` + `Upgrade: h2c` + `HTTP2-Settings` 且无请求体时回 `101`，并把原请求注入 H2 stream 1（[upgrade.zig](../../src/protocol/http2/upgrade.zig)）；带请求体的升级拒绝 |
| 未知帧类型 | 已实现 | 按 RFC 7540 §4.1 安全丢弃（`processHttp2` 帧分发默认分支） |

### 3.2 帧类型矩阵（0x00–0x09 全覆盖）

| 类型 | 帧 | 处理 | 违规处置 | 位置 |
|------|----|------|----------|------|
| 0x00 | DATA | 流级数据、END_STREAM、PADDED(0x08) 校验 | 流 0 上的 DATA → 连接级 `PROTOCOL_ERROR`；pad 越界 → 连接级错误 | `handleDataFrame` |
| 0x01 | HEADERS | 头块解码、END_STREAM/END_HEADERS/PADDED/PRIORITY(0x20) 标志 | 流槽位满 → `RST_STREAM(REFUSED_STREAM)`；头数超限 → 流级 `PROTOCOL_ERROR` | `handleHeadersFrame` |
| 0x02 | PRIORITY | 正常消费，不维护优先级树 | — | `processHttp2`（仅消费） |
| 0x03 | RST_STREAM | 关闭对应流 | 负载 ≠ 4 字节 → 连接级 `FRAME_SIZE_ERROR` | `handleRstStreamFrame` |
| 0x04 | SETTINGS | 6 字节倍数校验、ACK、应用 `INITIAL_WINDOW_SIZE` | 残段/非法值 → 连接级 `PROTOCOL_ERROR` | `handleSettingsFrame` |
| 0x05 | PUSH_PROMISE | **服务器收到即拒绝** | 连接级 `PROTOCOL_ERROR` + GOAWAY（§6.6/§8.2） | `processHttp2`（拒绝分支） |
| 0x06 | PING | 非 ACK 回 ACK | 非 ACK 且负载 ≠ 8 字节 → 连接级 `FRAME_SIZE_ERROR` | `handlePingFrame` |
| 0x07 | GOAWAY | 置 `Close` 并结束 | — | `processHttp2`（GOAWAY 分支） |
| 0x08 | WINDOW_UPDATE | 4 字节负载、窗口增量 | 负载 ≠ 4 字节 → `FRAME_SIZE_ERROR`；增量 0 宽容（warn）；超 2^31-1 → `FLOW_CONTROL_ERROR` | `handleWindowUpdateFrame` |
| 0x09 | CONTINUATION | 续接头块，END_HEADERS 后整体解码派发 | 头部块未结束却收到非 0x09 帧 → 协议错误 | `handleContinuationFrame`（`dispatchHeaderBlock` 前置校验） |

### 3.3 SETTINGS 通告（服务端 → 客户端）

[SERVER_SETTINGS](../../src/protocol/http2/session_constants.zig)（comptime 派生块）：`length=18`，共 3 项。

| 参数 | id | 值 | 说明 |
|------|----|-----|------|
| `MAX_CONCURRENT_STREAMS` | 3 | `h2_max_streams`（comptime 派生，实测 **16**） | 与 [context.zig](../../src/pipeline/context.zig) 流槽位数恒一致，避免通告值与实际容量失配 |
| `INITIAL_WINDOW_SIZE` | 4 | **65535** | 流级初始发送窗口 |
| `SETTINGS_ENABLE_CONNECT_PROTOCOL` | 8 | **1** | RFC 8441 扩展 CONNECT（`:protocol`）支持 |

未通告 `MAX_FRAME_SIZE`、`HEADER_TABLE_SIZE`、`ENABLE_PUSH`：接收方向按默认 16384 校验；出向 DATA 帧按对端 `SETTINGS_MAX_FRAME_SIZE`（默认 16384，上限 2^24-1）放大；HPACK 动态表大小不主动调优。

### 3.4 流控与错误码

| 项 | 实测值/行为 |
|----|-------------|
| 窗口上限 | `WINDOW_MAX = 2^31-1`；越界 `FLOW_CONTROL_ERROR`（连接级） |
| 接收确认阈值 | `RX_ACK_THRESHOLD = 16384`，累计到阈值就回 WINDOW_UPDATE |
| 最大帧 | `MAX_FRAME_SIZE = 16384`，超限帧在循环入口即连接级 `PROTOCOL_ERROR`（`processHttp2` 帧循环入口） |
| 流槽位 | `h2_max_streams=16`；满则新流 `REFUSED_STREAM`（`dispatchHeaderBlock` 槽位满分支；测试 `session: HTTP/2 refuses stream beyond capacity with REFUSED_STREAM`） |
| HPACK 失败 | 连接级 `COMPRESSION_ERROR` + GOAWAY（`dispatchHeaderBlock`）；**fail-closed**，绝不降级为 GET |
| 错误码常量 | `0x1 PROTOCOL` / `0x3 FLOW_CONTROL` / `0x5 REFUSED_STREAM` / `0x6 FRAME_SIZE` / `0x7 CANCEL` / `0x9 COMPRESSION`（`ERR_PROTOCOL` 等常量） |
| 安全拒绝 | 帧内 403/429（[session.zig](../../src/protocol/http2/session.zig) `respondStream`；测试见 `session_test.zig` 的 firewall/guard 用例），不塞 H1 文本 |

### 3.5 HTTP/2 未实现清单

server push（收到 PUSH_PROMISE 直接判协议错误）、优先级依赖树、`HEADER_TABLE_SIZE` 动态调整；回源侧（作为客户端）已实现多流复用：奇号流 ID 递增、连接级 HPACK 解码器共享（保证动态表跨流同步）、`SETTINGS_MAX_CONCURRENT_STREAMS` 限制并发、连接级接收窗口按 32 KiB 批量归还（避免 13 字节小帧与后续请求互相拖住）、流级接收窗口仅在继续收数据时归还、`RST_STREAM` 只收敛单流、`GOAWAY` 后续开流被拒且 `last_stream_id` 之上的流按中止收尾；客户端请求 trailers 已按 RFC 7540 §8.1 接受（须携带 END_STREAM、不得含伪头），并暴露到 `HttpRequest.trailers` 且透传到上游（H2/H2C；H1 侧 chunked 表达）；服务端响应 trailers 已通过 `HttpResponse.trailers` 以 trailing HEADERS(END_STREAM) 发送；代理链路两侧的响应 trailers 已可透传（H1 上游 chunked → H2 trailing HEADERS；H2 上游 → H1 chunked）；H1 业务响应由 `HttpResponse.trailers` 驱动 `protocol/http1/response_write.zig` 输出 chunked 尾块（`trailers` 非空即强制 chunked，HEAD 只回头部但 framing 与 GET 等价）。

## 4. HTTP/3 与 QPACK（本仓仅适配层）

| 项 | 状态 | 说明 |
|----|------|------|
| QUIC 传输 | 平台层 | 由 zlquic（native 纯 Zig 引擎为默认，hybrid/ngtcp2 可选）实现；本仓 [adapter.zig](../../src/protocol/http3/adapter.zig) 只接收已解码请求 |
| QPACK | 平台层 | 本仓**不实现** QPACK 编解码；adapter 消费 zlquic 解码后的头；端到端用例见 `adapter: Http3Adapter end-to-end full frame pipeline with QPACK` |
| 请求映射 | 已实现 | `Request` → `HttpRequest`（method/path/version=http3/headers/body，见 `dispatch` 的请求映射）；`:protocol` 透传为 `Request.protocol` |
| 安全顺序 | 已实现 | firewall 403 → guard 429 → `dispatchUnified`（`dispatch` 内安全顺序），均为帧内状态码 |
| 响应头 | 部分实现 | handler 未给头时用默认模板（`content-type` + `alt-svc`），最多复制 `g_custom_resp_headers` 容量 |
| 头数量 | 部分实现 | threadlocal 头缓冲：请求 64 条 / 响应 32 条 |
| Alt-Svc | 已实现 | `h3=":quic_port"`，启动期 `setAltSvcPort` 动态渲染；当 `enable_http3 = false` 时通告端口置 0，完全消除 `Alt-Svc` 头部 |
| RFC 9220 扩展 CONNECT / WebSocket 隧道 | 已实现（仅 native QUIC 引擎） | zlquic 服务端 SETTINGS 通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL(0x8)=1`；`:protocol` 只能随 CONNECT 且扩展 CONNECT 必须带 `:scheme`/`:path`；首帧 HEADERS 齐备即派发（不等 FIN），DATA 帧增量交付（`Http3Dispatcher.tunnel` 回调），FIN/RESET 传播；adapter 对未知 `:protocol` 与传统 CONNECT 回 501；回源支持 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游（后者经 `upstream_client.Session` 扩展 CONNECT 隧道，H1/H2/H3 下游通用）；hybrid/ngtcp2 不支持 |
| 0-RTT / 连接迁移 / QUIC 版本协商 | 平台层 | 本仓无相关代码，以 zlquic 文档为准 |
| TLS 1.3 强绑定校验 | 已实现 | RFC 9000/9001 规定 QUIC 无明文；若开启 HTTP/3 但未开启 TLS 1.3 或证书缺失，启动期与热更期 Fail-Fast 阻断 |

### 4.1 工业界最佳实践与设计推荐矩阵

| 协议特性 | HTTP/2 (h2 / h2c) | HTTP/3 (h3) | 推荐处理策略 |
| :--- | :--- | :--- | :--- |
| **标准模式** | 支持 h2 (TLS) 和 h2c (Cleartext) | 仅支持 TLS 1.3 (无明文模式) | 差异化对待 |
| **浏览器行为** | 强制要求 TLS (走 ALPN) | 强制要求 TLS 1.3 | 针对公网外网必须上 TLS |
| **内网/微服务** | 普遍使用 h2c (gRPC / Service Mesh) | 暂无主流明文形态 | H2 需保障内网连通性 |
| **TLS 缺失时的推荐策略** | 允许启动，自动走 h2c 明文模式 | 禁止启动，给出明确友好的配置报错 | 彻底消除配置黑盒 |

注意：H3 未命中路由时由 `dispatchUnified` 内的 `getFileData` 同步查文件缓存返回（[router_gen.zig](../../src/router/router_gen.zig) `dispatchUnified` 的 `getFileData` 回退），**不是** H1 的 `StaticHandler` 流式发送路径；大文件会整块进入响应体。

## 5. TLS 1.3（RFC 8446）

| 项 | 状态 | 说明 |
|----|------|------|
| 实现形态 | 已实现 | 纯 Zig 服务端栈（zlcore `impl/tls/sw_engine`），OpenSSL 已移除（[02](02-build-deploy.md) §3） |
| 分片 | 已实现 | `NUM_SHARDS=64`；单条记录线上上限 `MAX_RECORD_WIRE = 16384 + 2048`（[tls_engine.zig](../../src/protocol/tls/tls_engine.zig) `MAX_RECORD_WIRE`） |
| 大响应分片 | 已实现 | P1-fix：按 16384B 明文逐条加密分片（`encryptAndSend`），修复 >16KB 响应截断 |
| ALPN | 已实现 | 服务端识别 `h2` / `h3`，否则回落 `http_1_1`（zlcore `tls_handshake.zig` 的 ALPN 扩展解析） |
| WebSocket 代理隧道（RFC 8441 / RFC 9220） | 已实现（H1/H2/H3 下游，回源 H1 / TLS H1 / H2 / H2C / `h3://`） | H2 通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`（H3 控制流同样由 native 引擎通告），扩展 CONNECT 校验 `:scheme`/`:path` 与 `:protocol` 约束，未知 `:protocol` 与传统 CONNECT 回 501；H2 下游 101→200、H3 下游 101→200（RFC 9220 `:status 200`）、DATA↔字节流双向隧道与 END_STREAM/RST 关闭语义；H2/H2C 上游经 `client_session` 扩展 CONNECT 客户端回源（可复用会话池）；`h3://` 上游经 zlquic `upstream_client.Session` 扩展 CONNECT 隧道（HEADERS 不置 END_STREAM，双向 DATA 受流控/帧上限，2xx 后清除请求超时；上游 2xx 响应合成 H1 101 并按下游 key 重算 `Sec-WebSocket-Accept`），H1/H2/H3 下游通用；H1 下游 `Upgrade: websocket` 回源 H2/H2C 上游由单流客户端 `client.zig` 的 tunnel 模式支持 |
| 套件 | 已实现（5 个） | 见下表 |
| 会话恢复 / PSK | **已实现（需 TCP/TLS）** | 握手完成后以应用流量密钥发送加密 `NewSessionTicket`；zlwebserver `TlsEngine` 维护 256 槽有界票据缓存（默认 24h），下次 ClientHello 的 `pre_shared_key` 经 `psk_key_exchange_modes=psk_dhe_ke` + binder 校验（HKDF `res binder`）命中后走 PSK+ECDHE 恢复握手（ServerHello `pre_shared_key`，省略 Certificate/CertificateVerify）；**票据单次消费**：binder 校验通过后由 `accept_fn` 原子核销（清零 PSK 并置失效），重放或并发第二连接回落完整握手；mTLS 下禁用 PSK 回落完整握手；`sw_engine` 门面自身仍未接缓存 |
| 0-RTT | **已实现（可选，默认关闭）** | `[tls].enable_0rtt=true` 时票据携带 `early_data` 扩展（上限 `[tls].max_early_data`，钳制 ≤65535）；ClientHello 带 `early_data` 且票据命中并单次核销成功时接受早期数据：派生 `c e traffic` 密钥解密 early 记录（`EndOfEarlyData` 兼容），明文缓存至握手完成后交 HTTP 管线；**严格单次票据防重放**：同一票据再次携带 early_data 会被拒绝 PSK 并回落完整握手（带早期记录时 fail-closed 断连），无 early_data 的重放回落完整握手正常服务；票据缓存为进程内存、按 worker 独立，重启即全失效；公网仍建议仅对幂等请求开启 |
| 客户端认证（mTLS） | **已实现（需配置）** | TCP/TLS 与 HTTP/3/QUIC 均支持 `[tls].client_auth = "require"` + `client_ca_file`：服务端发送 CertificateRequest 并校验客户端 Certificate/CertificateVerify/Finished（QUIC 侧在 EE 后追加 CertificateRequest，`zlquic` 累积多消息客户端握手飞行并交由 `QuicTlsHandshakeProvider` 校验；握手失败连接收敛，不下发 HTTP/3 响应）；支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65 客户端证书（ML-DSA 需 CA 文件提供锚点）；回源 mTLS 通过 `[proxy].upstream_client_cert_file/key_file` 支持（TLS/H2 与 `h3://` QUIC 上游） |
| 服务端证书 | **由配置提供** | `[tls].cert_file/key_file` 经 `quic_credentials.create` 加载并在握手使用；未配置时 `validate()` 阻断（[20](20-security-hardening.md) §3） |
| `min_version` | **已移除** | [config.zig](../../src/core/config.zig) 不再解析；旧配置按未知键告警，实际恒为 TLS 1.3 |
| OCSP stapling | **已实现（需配置）** | `[tls].ocsp_file` 指定 DER 后由 zlcore `tls_cert.zig` 的 `statusRequestExtension` 随证书下发；未配置则不 staple |
| SNI 分流 / 多证书 | **已实现（需配置）** | `[[sites]]` 的 `cert_file`/`key_file`/`ocsp_file` 按 ClientHello SNI 选证（TCP/TLS 与 HTTP/3 均支持，未命中/无 SNI 回退 `[tls]` 默认证书）；HTTP/3 站点证书集合启动期确定，增删站点需重启 |

套件与配置名（code point 见 zlcore `tls_record.zig` 套件枚举）：

| 配置名 | 套件 | code point |
|--------|------|-----------|
| `aes_128_gcm`（默认） | TLS_AES_128_GCM_SHA256 | 0x1301 |
| `aes_256_gcm` | TLS_AES_256_GCM_SHA384 | 0x1302 |
| `chacha20_poly1305` | TLS_CHACHA20_POLY1305_SHA256 | 0x1303 |
| `sm4_gcm` | TLCP/TLS1.3 SM4-GCM-SM3 | 0x00C6 |
| `mlkem768_x25519` | TLS_MLKEM768_X25519_SHA256（抗量子混合） | 0xCCA8 |

## 6. 不支持项汇总（选型必读）

| 协议 | 不支持项 |
|------|----------|
| HTTP/1.1 | `CONNECT` 隧道（authority-form 解析期 400）；精确路由不按方法分派（静态已实现 405/OPTIONS，H1 `HEAD` 只回头部）；`Date`/`Server`（静态已带，内置路由未带）；H1 业务响应 trailers 已支持（`/api/trailers`，chunked 尾块） |
| HTTP/2 | server push、priority 树、SETTINGS 协商放大（trailers 已支持） |
| HTTP/3 | 本仓不实现 QPACK/QUIC 帧；0-RTT/迁移取决于 zlquic；hybrid/ngtcp2 引擎不支持 H3 WebSocket 隧道 |
| TLS 1.3 | `min_version` 已移除（恒为 TLS 1.3）；SNI 分流/多证书已通过 `[[sites]]` 支持；会话恢复/0-RTT 仅覆盖 TCP/TLS 服务端终止（0-RTT 默认关闭，无严格防重放） |
| 通用 | 运行时插件注册（动态路由已通过 `[[routes]]` 接入） |

## 7. 合规验证方法

```bash
# H1：走私防护与非分块定界
zig build test -Denable-zlstack=false            # protocol/http1 目录 12 个测试
# H1 冒烟
curl -s localhost:8080/ ; curl -s -d ping localhost:8080/echo
# H2：prior knowledge（明文 H2；h2c Upgrade 见 §2）
curl --http2-prior-knowledge -s localhost:8080/
# H2 帧级回归
zig build test -Denable-zlstack=false            # protocol/http2 目录 35 个测试（含 hpack/huffman）
# H3：ALPN + Alt-Svc（需 QUIC 链路）
curl --http3 -s localhost:9443/
```

帧级合规的权威验证以 [session.zig](../../src/protocol/http2/session.zig) 内联测试为准（含 REFUSED_STREAM、PING 长度、SETTINGS 残段、PUSH_PROMISE 拒绝、帧内 403/429）；协议一致性测试不依赖外部工具。

## 相关页面

[Home](Home.md) ｜ [06-协议栈](06-protocols.md) ｜ [13-开发者接口与扩展契约](13-api-extension.md) ｜ [15-限制与路线图](15-limitations-roadmap.md) ｜ [20-安全加固基线](20-security-hardening.md)
