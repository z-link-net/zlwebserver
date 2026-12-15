# 14 — 协议合规矩阵与实现边界

> 口径：本页只记录 **zlwebserver 自身实现**的协议行为，每项给出源码位置或「未实现」结论。
> HTTP/3 的 QUIC 帧与 QPACK 编解码在 zlquic，本仓库只有适配层（§4），其合规性以平台层文档为准。
> 三档标注：**已实现**（生产路径 + 测试）/ **部分实现**（有明确限制）/ **未实现**。

## 1. 总体声明

本仓库**不声称任何协议的完整合规**。实测结论：HTTP/1.1 与 HTTP/2 的核心帧/报文路径已实现且带回归测试；HTTP/2 的 server push、priority 树、trailers 未实现，h2c Upgrade 已支持；HTTP/3 只做适配；TLS 1.3 不提供服务端会话恢复与 0-RTT，客户端认证（mTLS）已支持（TCP/TLS）。选型时请按 §6 汇总表评估。

## 2. HTTP/1.1（RFC 9110 / 9112）

| 项 | 状态 | 实测证据与限制 |
|----|------|----------------|
| 报文头部边界 | 已实现 | `\r\n\r\n` SIMD 搜索，半包返回「等待更多数据」（[parser_gen.zig](../../src/protocol/http1/parser_gen.zig) `parse`） |
| 常见方法快速路径 | 已实现 | GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS 走 SIMD 分支（`matchKnownMethod`） |
| 其他方法 | 部分实现 | `slowParse` 对首行做通用切分，任意 token 均被接受（测试 `parser_gen: parser falls back to slowParse for unknown methods`）；**无方法白名单校验** |
| 方法语义 | 部分实现 | 静态资源非 GET/HEAD 回 **405** + `Allow`，`OPTIONS`（含 `OPTIONS *`）回 `Allow`（[static.zig](../../src/handler/static.zig) `handle`、[router_gen.zig](../../src/router/router_gen.zig) `notFoundHandler`）；精确路由仍只看 path：`HEAD /` 返回 body、`CONNECT` 无隧道，属后续项 |
| 协议版本 | 部分实现 | 请求行版本不校验；响应模板恒为 `HTTP/1.1` |
| 请求目标形式 | 已实现 | 仅接受 origin-form（`/...`）与 `OPTIONS *`；绝对 URI/authority-form/CONNECT → **400** |
| 头部字段名 | 已实现 | 按 RFC 9110 tchar 校验；空字段名、名称内含空格/冒号 → **400**（抑制跨中间件解析差异） |
| `Host` | 部分实现 | 参与 `[[sites]]` 路由（根目录/代理前缀/证书）；重复 Host 或值含空白/控制字符 → **400**；仍不强制 HTTP/1.1 必带 Host |
| 请求体定界 | 已实现 | `setRequestFraming` 四条走私防护规则见下表 |
| `Transfer-Encoding: chunked` | **已实现（H1）** | 仅接受精确 `chunked`；解码后交给 handler，原始分帧保留给代理透传；trailer 接受但丢弃；非 chunked/重复 TE → **411** |
| `Expect: 100-continue` | **已实现（H1）** | 请求体未收齐时回 `HTTP/1.1 100 Continue` 再继续收；未知 Expect → **417**；TLS/H1 同样生效 |
| `Upgrade` / `101` | 部分实现 | h2c Upgrade 已支持：无请求体、`Connection: Upgrade` + `HTTP2-Settings`，101 后把原请求注入 H2 stream 1；`HTTP2-Settings` 仅校验存在，窗口参数以客户端后续 SETTINGS 为准；带体升级拒绝。WebSocket 仍依赖反向代理裸字节桥透传（[07](07-routing-handlers.md) §5） |
| Trailers | 部分实现 | chunked 尾部 trailer 可解析并跳过，不暴露给 handler；Content-Length 请求无 trailer |
| Keep-Alive | 已实现 | `Connection: close` 大小写不敏感、close-wins（`applyConnectionHeader`）；`keepalive.max_requests` 限请求数 |
| Pipelining | 部分实现 | 同一 rx 缓冲内顺序解析后续请求；无并行处理 |
| 响应头 | 部分实现 | 静态响应已带 `Date` / `Server: zlwebserver` / `Vary: Accept-Encoding` / `ETag` / `Last-Modified` / `Accept-Ranges`，并支持 `[[headers]]` 前缀注入；内置路由（`/`、`/api/status`）仍为手写模板 |
| 内容编码（压缩） | 已实现（静态预压缩） | 解析 `Accept-Encoding`（含 `q=`/`*`），按优先级 gzip→br→zstd 选择已存在的预压缩 sidecar（`<file>.gz`/`.br`/`.zst`），回 `Content-Encoding` 与 `Vary`；三协议一致。**运行期不压缩**（保持零拷贝），需运维旁路生成；见 [static_encoding.zig](../../src/handler/static_encoding.zig)、[static_fs.zig](../../src/handler/static_fs.zig) |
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

[SERVER_SETTINGS](../../src/protocol/http2/session.zig)（comptime 派生块）：`length=12`，共 2 项。

| 参数 | id | 值 | 说明 |
|------|----|-----|------|
| `MAX_CONCURRENT_STREAMS` | 3 | `h2_max_streams`（comptime 派生，实测 **16**） | 与 [context.zig](../../src/pipeline/context.zig) 流槽位数恒一致，避免通告值与实际容量失配 |
| `INITIAL_WINDOW_SIZE` | 4 | **65535** | 流级初始发送窗口 |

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

server push（收到 PUSH_PROMISE 直接判协议错误）、优先级依赖树、`HEADER_TABLE_SIZE` 动态调整；客户端请求 trailers 已按 RFC 7540 §8.1 接受（须携带 END_STREAM、不得含伪头），服务端响应 trailers 已通过 `HttpResponse.trailers` 以 trailing HEADERS(END_STREAM) 发送（H1 响应 trailers 未实现）。

## 4. HTTP/3 与 QPACK（本仓仅适配层）

| 项 | 状态 | 说明 |
|----|------|------|
| QUIC 传输 | 平台层 | 由 zlquic（native 纯 Zig 引擎为默认，hybrid/ngtcp2 可选）实现；本仓 [adapter.zig](../../src/protocol/http3/adapter.zig) 只接收已解码请求 |
| QPACK | 平台层 | 本仓**不实现** QPACK 编解码；adapter 消费 zlquic 解码后的头；端到端用例见 `adapter: Http3Adapter end-to-end full frame pipeline with QPACK` |
| 请求映射 | 已实现 | `Request` → `HttpRequest`（method/path/version=http3/headers/body，见 `dispatch` 的请求映射） |
| 安全顺序 | 已实现 | firewall 403 → guard 429 → `dispatchUnified`（`dispatch` 内安全顺序），均为帧内状态码 |
| 响应头 | 部分实现 | handler 未给头时用默认模板（`content-type` + `alt-svc`），最多复制 `g_custom_resp_headers` 容量 |
| 头数量 | 部分实现 | threadlocal 头缓冲：请求 64 条 / 响应 32 条 |
| Alt-Svc | 已实现 | `h3=":quic_port"`，启动期 `setAltSvcPort` 动态渲染；当 `enable_http3 = false` 时通告端口置 0，完全消除 `Alt-Svc` 头部 |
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
| 套件 | 已实现（5 个） | 见下表 |
| 会话恢复 / PSK | **未实现** | zlcore `sw_engine.zig` 的能力边界注释明示「不提供 PSK/会话恢复」「未实现会话票据缓存，恒无命中」 |
| 0-RTT | **未实现** | 同上 |
| 客户端认证（mTLS） | **已实现（需配置）** | TCP/TLS：`[tls].client_auth = "require"` + `client_ca_file` 发送 CertificateRequest 并校验 Certificate/CertificateVerify/Finished；支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65 客户端证书（ML-DSA 需 CA 文件提供锚点）；回源 mTLS 通过 `[proxy].upstream_client_cert_file/key_file` 支持；HTTP/3 mTLS 未接入 |
| 服务端证书 | **由配置提供** | `[tls].cert_file/key_file` 经 `quic_credentials.create` 加载并在握手使用；未配置时 `validate()` 阻断（[20](20-security-hardening.md) §3） |
| `min_version` | **已移除** | [config.zig](../../src/core/config.zig) 不再解析；旧配置按未知键告警，实际恒为 TLS 1.3 |
| OCSP stapling | **已实现（需配置）** | `[tls].ocsp_file` 指定 DER 后由 zlcore `tls_cert.zig` 的 `statusRequestExtension` 随证书下发；未配置则不 staple |
| SNI 分流 / 多证书 | **未实现** | 仅单证书，无 SNI 选择路径 |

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
| HTTP/1.1 | trailers 透传、`CONNECT` 隧道；精确路由按方法分派（静态已部分实现 405/OPTIONS）；`Date`/`Server`（静态已带，内置路由未带） |
| HTTP/2 | server push、priority 树、trailers、SETTINGS 协商放大 |
| HTTP/3 | 本仓不实现 QPACK/QUIC 帧；0-RTT/迁移取决于 zlquic |
| TLS 1.3 | 会话恢复/PSK、0-RTT、SNI 分流/多证书；`min_version` 已移除（恒为 TLS 1.3） |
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
