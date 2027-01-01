# 06 — 协议栈

状态：CURRENT（2026-12-31 源码核查；§4.2 已核对 `tx_pending`）

> 核对源：[protocol/http1/](../../src/protocol/http1/)、[protocol/http2/](../../src/protocol/http2/)、[protocol/http3/](../../src/protocol/http3/)、[protocol/tls/](../../src/protocol/tls/)。测试分布实测：protocol 目录命名测试 58 个（http1=12、http2=35、http3=9、tls=2）。

## 1. HTTP/1.1

### 1.1 编译期解析器（parser_gen.zig，492 行）

- C 层特化：方法识别用 SIMD 向量化搜索路径结尾空格，覆盖 GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS（`parser_gen.zig` 注释与 `matchKnownMethod` 实测）。
- 头部边界：[simd_parser.zig](../../src/protocol/http1/simd_parser.zig) `SimdParser.findHeaderDelim` 查找 `\r\n\r\n`（现实现委托 `std.mem.indexOf`，42 行门面）。
- 头部上限：`max_header_bytes = 16 * 1024`（编译期常量）；请求体上限 `max_body_bytes` 运行期变量，默认 1MB，由配置覆盖（H2 会话共用该值）。

### 1.2 Keep-Alive 与 Pipelining

响应完成后连接状态回到 `ReadRxBuffer`；残留字节直接驱动下一请求（粘包检测）。单连接上限由 `keepalive_max_requests`（0=不限）与 `idle_timeout` 控制。

**pipelining 合批（2026-12）**：[core/worker_ops_send.zig](../../src/core/worker_ops_send.zig) 的 `appendPipelinedResponses` 在**仅明文 H1、非 H2、非 TLS、未启用代理、无 Upgrade、无 body** 时，把已完整到达的简单 GET/HEAD 响应追加到当前 `tx_buffer`，由一次 send 批量发出。合并条件保守（单批上限 8、剩余空间 ≥512 字节、请求头不含 `content-length`/`transfer-encoding`/`close`/`upgrade`），状态机不匹配时回退为单响应发送并关闭连接。

HEAD 请求三协议均只回头部：H1 由 pipeline 的 `trimBodyForHead` 裁掉正文并保留 `Content-Length`（[context.zig](../../src/pipeline/context.zig)）；H2 响应路径按 `head_only` 处理（[session_frames.zig](../../src/protocol/http2/session_frames.zig)）；H3 适配层把 body 置空（[adapter.zig](../../src/protocol/http3/adapter.zig)）。

### 1.3 请求走私防护（实测 `parser_gen` 的 `setRequestFraming`）

| 防御 | 错误 |
|------|------|
| 过时折行头部（行首空格/Tab） | `error.InvalidRequest` |
| 重复且不一致的 Content-Length | `error.ConflictingContentLength` |
| Transfer-Encoding + Content-Length 并存 | `error.AmbiguousRequestFraming` |
| 非 chunked / 重复 Transfer-Encoding | `error.UnsupportedTransferEncoding`（仅接受精确 `chunked`） |
| 裸 LF/CR 混入 path | 防 access_log 落盘伪造（`parser_gen` 的 `validRequestTarget` 注释，access_log  以 `path={s}` 原样写入且行以 \n 结尾） |

错误 → H1 响应码映射（[pipeline.zig](../../src/pipeline/pipeline.zig) `rejectParseError`）：`UnsupportedTransferEncoding` → **411**；`UnsupportedExpectation` → **417**；chunked 体解码后交给 handler，原始分帧保留给代理透传；`RequestTooLarge`（头部 >16 KiB / 体超 `max_body_bytes`）→ **413**；其余三种 → **400**；均 `Connection: close`。H2/TLS 路径不塞 H1 文本，直接关连接。

## 2. HTTP/2（session.zig，1,309 行；hpack.zig 621 行；huffman.zig 470 行）

严格对齐 RFC 7540 / RFC 7541（session.zig 头注释与实现核对）：

- **连接前体**：`PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`，自动回服务端 SETTINGS + SETTINGS ACK。
- **流控接线**（§5.1/§6.9）：连接级 + 流级双窗口，窗口上限 `WINDOW_MAX = 2^31-1`；窗口不足时响应体滞留 `pend_tx`，由 WINDOW_UPDATE 到达驱动冲刷。
- **接收窗口归还**（§6.1）：累计未归还 DATA 达 `RX_ACK_THRESHOLD = 16384`（= `MAX_FRAME_SIZE`，SETTINGS_MAX_FRAME_SIZE 默认值）才发 WINDOW_UPDATE，保证小帧不触发额外控制帧。
- **流槽位治理**：槽位数为运行期 `server_ctx.h2_max_streams`，来源为 `[tuning].h2_max_streams`（默认 0 = 沿用编译期容量 `build_options.h2_max_streams`，该选项上限 128）；取值被钳制到 `[1, 编译期容量]`，并与 SETTINGS 通告的 MAX_CONCURRENT_STREAMS 一致；槽满新流回 `REFUSED_STREAM`(0x5)；RST_STREAM 立即回收槽位。
- **错误码**（§7）：PROTOCOL(0x1)、FLOW_CONTROL(0x3)、REFUSED_STREAM(0x5)、FRAME_SIZE(0x6)、CANCEL(0x7)、COMPRESSION_ERROR(0x9)。
- **扩展 CONNECT / WebSocket（RFC 8441）**：服务端 SETTINGS 通告 `SETTINGS_ENABLE_CONNECT_PROTOCOL(0x8)=1`；`CONNECT` + `:protocol: websocket` 会校验必须同时带 `:scheme`/`:path`（缺失即 `PROTOCOL_ERROR`），其它方法带 `:protocol` 同样是 `PROTOCOL_ERROR`；未知 `:protocol` 与不带 `:protocol` 的传统 CONNECT 一律回 `501`（不做任意主机隧道）。命中代理前缀时按双向隧道处理：立即派发（不等 END_STREAM）、下游 DATA ↔ 上游字节流互转，回源支持 H1/TLS H1 与 H2/H2C（后者走扩展 CONNECT 客户端）；H1 下游 Upgrade 回源 H2/H2C 由 `client.zig` tunnel 模式支持，见 [07](07-routing-handlers.md) §4。
- **HPACK/Huffman**：[hpack.zig](../../src/protocol/http2/hpack.zig) 编解码 + [huffman.zig](../../src/protocol/http2/huffman.zig) RFC 7541 §5.2 编码表；解压失败 = 连接级 COMPRESSION_ERROR。
- **安全预检**：请求派发前 firewall/guard 检查，命中回**帧内 403/429**（`emitResponseHeaders` 保持分帧正确；二进制帧不可塞 H1 明文）。
- 路由经 `router_gen.dispatchUnified`；H2 下游命中代理前缀时改走流级异步回源（H2 请求构造为 H1 请求字节，上游响应增量解析后翻译回 H2 帧，支持 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游，H2/H2C/TLS H2 经会话池复用并参与建连合并、`h3://` 经 worker 级 QUIC 会话池复用且响应流式回源（支持 >1 MiB 与响应 trailers），见 [07](07-routing-handlers.md) §4）；H3 下游经 `Response.deferred` + 引擎 `http3Respond`（分片+`fin`）走流级异步回源（`worker_ops_proxy_h3`，响应流式写回并支持 trailers 与小定长可压缩响应压缩；**H2/H2C/TLS H2 上游同样接入回源会话池与建连合并**，H1/TLS H1 每流一条连接；RFC 9220 扩展 CONNECT WebSocket 隧道由 zlquic native 引擎 `Http3Dispatcher.tunnel` 增量交付 DATA、`h3_proxy` 以 `:status 200` + DATA 帧透传，回源支持 H1/TLS H1/H2C/TLS H2 与 `h3://` 上游（`upstream_client.Session` 扩展 CONNECT，H1/H2/H3 下游通用））；H1 下游可回源 H1/TLS H1/H2/H2C 与 `h3://` 上游（后者由非阻塞 H3 任务合成响应分块写出）；静态回退使用文件缓存 mmap `FileMeta` + `body_stable` 借用切片，H2/H3 按流控分片流式写回（不整块拷贝）。H3 下游 native 服务端支持 0-RTT、服务端推送（`MAX_PUSH_ID` + `PUSH_PROMISE`）与 RFC 9218 `PRIORITY_UPDATE`。

## 3. HTTP/3 / QUIC（adapter.zig，315 行）

- QUIC 引擎由 zlcore 拉入（`-Dengine=native` 为默认纯 Zig 引擎；`hybrid` 可选链接 ngtcp2），Worker 持有 zlcore 的抽象引擎句柄 `QuicEngineV2` 与 `UdpTransport`。UDP 接收为**事件驱动**：peer ring / SHM sub-ring / epoll 事件触发 `drainUdpEvent`（[core/worker_ops_udp.zig](../../src/core/worker_ops_udp.zig)），按 `udp_budget` 排空，不再每轮盲目 `recvmmsg`。数据报跨 Worker 经 `udp_peer_ring` MPSC 对等派发：短头按 DCID 首字节（offset 1）、v1 Handshake 长头按 DCID 首字节（offset 6）定位 owner Worker，推送后按目标合并 `wakeWorker` 唤醒；`udp_pending` 门控 SHM sub-ring 扫描（详见 [03](03-architecture.md) §4 决策 7 与 [21](21-decoupled-adapter-internals.md)）。
- `Http3Adapter.dispatch`：RFC 9114 请求 → 统一 `HttpRequest` → `dispatchUnified` → 编码回 H3 响应；线协议层与业务层正交解耦。
- **P0 修复（2026-10-26）实测**：
  - 请求头直通：QPACK 解出的全部头部拷贝进 `HeaderView`（旧实现丢弃）；伪头 `:method/:path/:scheme/:authority` 按约定重建，默认上限 64 条（`[tuning].h3_max_request_headers` 可下调；threadlocal `g_req_entries` 容量 64，超出截断防御）。
  - 响应头取 handler 实际 `resp.headers`（旧实现无条件覆盖硬编码模板）；未提供时回退默认模板头（content-type + alt-svc，与 zlquic `isDefaultHeaders` 判定形状一致以保留预编码快路径）。
  - 缓冲必须 threadlocal/文件作用域：zlquic 引擎在 dispatch 返回后才消费 resp.headers，局部栈数组会悬垂。
- firewall `allowPeer(peer_ip4, peer_known)` 与 guard 全局/per-IP 检查已接线（`dispatch` 内，403/429 响应）；zlquic 侧透传对端地址（回归测试覆盖）。
- Alt-Svc 通告：`setAltSvcPort(quic_port)` 启动期注入；`AltSvcState` 编译期默认端口为 `9443`（与 `Config.quic_port` 默认一致）。zlquic `ResponseTemplate.ALT_SVC_STR` 默认仍为 8443，非 8443 端口会走重编码路径。
- 独立测试步骤：`zig build test-http3`（filter = `Http3Adapter`）。

## 4. TLS 1.3（tls_engine.zig，557 行）

**纯 Zig 实现**：OpenSSL 依赖已移除（build.zig 中 ssl/crypto linkSystemLibrary 全部注释）；密码学核心在 zlcore `impl/tls`（sw_engine），本项目 [tls_handshake.zig](../../src/protocol/tls/tls_handshake.zig) / [tls_record.zig](../../src/protocol/tls/tls_record.zig) / [sm_crypto.zig](../../src/protocol/tls/sm_crypto.zig) 为门面 re-export。

### 4.1 TlsEngine 结构

- 64 分片（`NUM_SHARDS = 64`，`TlsShard` 各持锁与连接表）；TLS 引擎指针收敛到 `core/server_context.zig`；pipeline 经 `ctx.server_ctx` + `tls_engine.engineFor` 访问，main 通过 `ServerInstance` 用 `setEngineFor(instance.ctx, engine)` 注入实例引擎；`currentEngine/setEngine` 仅保留进程级兼容入口。
- 生命周期 API（实测）：`setup / isTls / isEstablished / getAlpn / isPeerClosed / handleHandshake / decrypt / encryptAndSend / flushPendingTx / removeConn`。
- 入向记录上限 `MAX_RECORD_WIRE = 16384 + 2048`（RFC 8446 §5.2 明文上限 + legacy record 裕量），超限 `error.TlsRecordTooLarge`。

### 4.2 大响应分片与 `tx_pending` 滞留冲刷

`encryptAndSend` 按 `MAX_RECORD_PLAIN = 16384` 逐条 record 分片加密发送；旧实现整段一次性交给固定缓冲，明文 >16384B 时 `encryptRecord` 失败导致大 HTTPS 响应截断、连接中断。

2026-12-27（commit `f189af5`）起 `encryptAndSend` 返回 `SendOutcome{consumed, pending}`：每连接 `tx_pending` 至多滞留当前未写完的一条 TLS record 剩余密文（下次 `encryptAndSend` 先冲刷，期间不再追加新 record）：当底层 `write` 返回 `WouldBlock`/部分写时，剩余密文滞留而不是丢弃或报错；`send_ready` 事件与 TLS 响应写路径先调用 `flushPendingTx` 冲刷滞留密文，再继续新数据。已接入 `pipeline_tls`、`worker_ops_send`、`100 Continue`、流式文件与 H2 代理路径，避免 WouldBlock 导致 H2 连接关闭或 `drain_incomplete`。

2026-12-31（commit `0d4c80a`）为 TLS 连接新增 AES-GCM key schedule/GHASH 预计算缓存，减少连接切换/加解密切换时的重复密钥上下文准备。

### 4.3 密码套件（[zlcore tls_record.zig](../../../zlcore/src/impl/tls/tls_record.zig) 套件枚举实测）

| 配置名（toml） | 套件 | Code Point |
|----------------|------|-----------|
| `mlkem768_x25519`（默认） | TLS_MLKEM768_X25519_SHA256（后量子混合） | 0xCCA8 |
| `aes_128_gcm`（可选） | TLS_AES_128_GCM_SHA256 | 0x1301 |
| `aes_256_gcm` | TLS_AES_256_GCM_SHA384 | 0x1302 |
| `chacha20_poly1305` | TLS_CHACHA20_POLY1305_SHA256 | 0x1303 |
| `sm4_gcm` | TLCP/TLS1.3 SM4-GCM-SM3（国密，GB/T 38636-2020） | 0x00C6 |

`parseCipherSuite` 接受多种别名写法（大小写不敏感，如 `mlkem768`/`x25519_mlkem768`/全称，见 `parseCipherSuite`）。国密原语 `Sm3 / Sm4Gcm` 与后量子 `MlKem768` 及 SM3-HKDF 系列由 zlcore sm_crypto 提供；记录层 nonce 按 RFC 8446 §5.3（IV XOR seq_num）。服务端证书签名支持 ECDSA P-256 与实验性 ML-DSA-65（单张自签），可与后量子 KEX 独立组合。

### 4.4 边界与限制

- TLS 终止仅服务 TCP 明文端口之外的 `[tls].port`（默认 8443）；QUIC 的 TLS 由 zlquic 内部集成，不走 TlsEngine。
- 密码学套件未经外部审计，测试覆盖较薄（本目录命名测试 2 个：engine 生命周期 + parseCipherSuite；其余在 zlcore sw_engine 侧）。

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [09-过滤器与安全](09-filters-security.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md) ｜ [20-安全加固基线](20-security-hardening.md)
