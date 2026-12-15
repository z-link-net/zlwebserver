# 15 — 限制、已知问题与路线图

状态：CURRENT（2026-12-14 源码核查）

> 本页是本 Wiki 的「负面清单」：把**不可用、默认关闭、未接线、已漂移**的部分集中列出，避免读者按宣传语做技术选型。
> 判据：生产数据面是否存在调用方（grep 实测）、README 功能接入状态表、[docs/08_proxy_wiring_design.md](../08_proxy_wiring_design.md) 的既有裁决。

## 0. 本轮进展（P0/P1/P2/P4）

- **P0 静态协议**：条件请求 `304`、单段 `Range` `206/416`、`Date`/`Server`/`Vary`/`ETag`/`Last-Modified`/`Accept-Ranges`、静态 `405` 与 `OPTIONS`/`OPTIONS *` 的 `Allow`；H1/H2/H3 语义一致（H2 经 `emitResponseHeadersEx` HPACK 字面量编码发送响应头）。
- **P1**：负载均衡 `[proxy].lb`（round_robin 加权 / least_conn / ip_hash）+ `[[upstreams]].weight`；静态预压缩 sidecar 协商（`Accept-Encoding`/`Content-Encoding`/`Vary`）；指令化 `[[redirects]]`/`[[headers]]`/`[[rewrites]]`。
- **P2**：访问日志轮转（`max_size_bytes`/`keep_files`/`max_age_secs`）；`/metrics` Prometheus 文本（主 H1 监听 + allowlist，默认关闭）；`[logging].level` 运行期过滤（SIGHUP 热加载，编译期上限 info）；`[[sites]]` 按 Host 选静态根目录、站点级代理前缀与站点证书（TCP/TLS 与 HTTP/3 均按 SNI 选择）。
- **P2 续（证书热加载）**：SIGHUP 同时重载 TCP/TLS 与 HTTP/3 凭据。TCP 侧新握手立即生效，旧凭据按引用计数延迟到在途握手结束后释放；HTTP/3 侧各 Worker 在下一轮事件循环重建 provider，QUIC 引擎与连接状态不变。整引擎不替换，因此无需每连接引擎绑定，也无需 master-worker。
- **P3 续（chunked 上传与 100-continue）**：HTTP/1.1 精确 `chunked` 解码（支持 chunk 扩展、trailer 解析后跳过），原始分帧保留给代理透传；`Expect: 100-continue` 在请求体未收齐时回临时响应；TE+CL、非 chunked/重复 TE、chunk 语法错误、未知 Expect 仍显式拒绝。
- **动态路由（radix）**：`[[routes]]` 运行期注册路径→静态响应，支持 `:name` 段参数；H1/H2/H3 分发一致，优先于 redirects/代理/静态回退。
- **TLS / H2 回源（H1 下游）**：`[[upstreams]]` 支持 `tls://` / `https://`（TLS H1）、`h2://` / `grpcs://`（TLS + ALPN `h2`）、`h2c://` / `grpc://`（明文 H2）。纯 Zig 非阻塞 TLS 1.3 客户端接入代理桥；H2/H2C 模式把 H1 请求头/体翻译为 stream 1 的 HEADERS/DATA（含 chunked 请求 trailers → trailing HEADERS），并把上游 HEADERS/DATA/trailers 翻译回 H1（无 `Content-Length` 时 chunked）。握手期数据排队、证书链/主机名校验可配置；H2 模式强制要求 ALPN 协商到 `h2`。回源 mTLS 通过 `[proxy].upstream_client_cert_file/key_file` 出示客户端证书（服务端发送 CertificateRequest 时）。限制：下游 H2/H3 命中代理前缀仍 502；每条上游连接只服务一个请求（响应 `Connection: close`）；通告 `ENABLE_PUSH=0` 且不处理服务端推送（PUSH_PROMISE 忽略）；出向 DATA/HEADERS 分帧上限取上游 `SETTINGS_MAX_FRAME_SIZE`（默认 16384）；CA 在启动期预加载为信任库，握手只做内存校验。
- **h2c Upgrade**：HTTP/1.1 `Upgrade: h2c`（无请求体）→ 101 后注入 H2 stream 1，复用现有 H2 帧处理；`HTTP2-Settings` 仅校验存在。
- **mTLS（TCP/TLS）**：`[tls].client_auth = "require"` + `client_ca_file`，服务端发送 CertificateRequest 并校验客户端 Certificate/CertificateVerify/Finished。限制：仅 TCP/TLS（与 HTTP/3 互斥）；支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65 客户端证书（ML-DSA 走 CA 文件锚点）；CR 无 CA 名称提示；CA 启动期预加载。
- **P4**：编译期容量 `-Dstatic-path-max` / `-Dworker-flush-batch` / `-Dworker-buffer-pool` / `-Dworker-task-queue` / `-Dworker-udp-queue` / `-Ddecouple-conn-queue` / `-Ddecouple-listener-queue` / `-Ddecouple-event-queue`；`[tuning].idle_sleep_*` 运行期退避阈值（热加载）。
- **仍待做（均为 L/架构级）**：下游 H2/H3 → 上游 H2/H3 代理（端到端 gRPC）、P3 协议深度（H1/H2 trailers 透传、TLS 会话恢复）、运行期 on-the-fly 压缩。

## 1. 能力边界四象限

| 象限 | 含义 | 代表能力 |
|------|------|----------|
| ✅ 已接入（默认开） | 生产路径有调用方，测试覆盖 | HTTP/1.1、HTTP/2、静态服务、指标自报告 |
| ⚙️ 已接入（默认关） | 需显式配置开启，默认零影响 | 反向代理 `[proxy]`、限流 `[guard]`、防火墙 `[firewall]`、TLS/HTTP3、访问日志 `[access_log]` |
| 🚧 已实现未接线 | 有代码、无生产调用方；作为后续能力脚手架保留 | [io.zig](../../src/core/io.zig)、[logger_thread.zig](../../src/core/logger_thread.zig)、[sm_crypto.zig](../../src/protocol/tls/sm_crypto.zig)、[plugins.zig](../../src/filter/plugins.zig)、[task_pool.zig](../../src/core/task_pool.zig) |
| ❌ 未实现 | 无代码路径 | server push、TLS 会话恢复、下游 H2/H3 代理 |

## 2. 死配置与无效开关（实测）

| 配置/开关 | 位置 | 证据 | 实际行为 |
|-----------|------|------|----------|
| `ZLWEBSERVER_CLEANUP_INTERVAL_SECS`（历史） | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) | 字段已废弃；仅当 env 存在时启动告警一次 | 清理节拍改由 `[tuning].tcp_cleanup_interval_ms` / `quic_cleanup_interval_ms` 驱动（[worker_quic.zig](../../src/core/worker_quic.zig) `cleanupTcpIfDue`） |
| `[logging] level` | [main.zig](../../src/main.zig)、[log_level.zig](../../src/core/log_level.zig) | 运行期过滤（默认 `warn`）；编译期上限 `info`，`debug`/`trace` 未编入 | TOML `debug` 会被钳制为 `info` 并告警；其余 `[logging]` 键忽略 |
| `enable_http3`（TOML/env） | [config.zig](../../src/core/config.zig)、[worker_ops_init.zig](../../src/core/worker_ops_init.zig) | `initHttp3Resources` 受 `build_options.http3` 与 `cfg.enable_http3` 双重门控 | 配置开关生效；未用 `-Dhttp3=true` 构建时无 HTTP/3 路径 |
| `max_conns_per_worker`（TOML） | [config.zig](../../src/core/config.zig) | Worker 消费 TOML，环境变量优先 | 实际门限还受 worker 容量和 8192 缓冲池上限限制 |
| `[tls].cert_file` / `key_file` | [config.zig](../../src/core/config.zig) | [tls_engine.zig](../../src/protocol/tls/tls_engine.zig) `setup` → `quic_credentials.create`；握手使用 `credentials.cert_entries` | 配置生效（TCP/QUIC 均使用配置证书；EC 链 ≤7600B、ML-DSA 叶+CA 链 ≤12000B，文件需存在且可读） |
| TLS 混合 KEX `X25519MLKEM768` | zlcore [tls_handshake.zig](../../../zlcore/src/impl/tls/tls_handshake.zig) | Go/rustls 客户端在混合路径报 `bad record MAC` / `WrongGroupForKeyShare`；AES 套件现优先 X25519 | 混合仅在 `cipher_suite = "mlkem768_x25519"` 时启用；跨语言矩阵见 [tests/interop](../../../zlstack-sdk/tests/http_interop/README.md) |
| `[access_log] enabled`（新增） | [config.zig](../../src/core/config.zig)、[access_log.zig](../../src/filter/access_log.zig) | 启动读取并注入运行时开关 | 默认 `false`；开启后写 `/tmp/zlwebserver_access.log`，修改需重启 |
| `[tuning].zero_copy_tx` | [config_types.zig](../../src/core/config_types.zig)、[main_boot.zig](../../src/main_boot.zig) | 默认 **false**；`Net.setZeroCopyTx` 仅在 AF_XDP/DPDK 类后端可用 | 非 AF_XDP/DPDK 后端必须保持关闭；开启后无该方法的后端静默忽略 |
| `[tuning].h2_max_streams` | [config_types.zig](../../src/core/config_types.zig)、[main_boot.zig](../../src/main_boot.zig) | 默认 0 = 沿用编译期容量；取值钳制到 `[1, build_options.h2_max_streams]` | 编译选项 `-Dh2-max-streams` 上限 128，运行时只能调小、不能超过编译期容量 |
| 未知配置键（顶层/段内） | [config_parse.zig](../../src/core/config_parse.zig) `warnUnknownKey` | 告警并累加 `config.unknown_key_warnings`，**继续加载** | 已知键仍生效；未知段落/键整体忽略（`[logging]` 已支持 `level`） |

新增配置字段时按 [13](13-api-extension.md) §5 的「定义 → 解析 → env 覆盖 → 消费点 → 测试」五步走，缺第 4 步即产生死配置。完整的字段有效性审计表（哪些字段真生效）见 [08-配置参考](08-configuration.md) §12。

## 3. 未接线模块的影响面

| 模块 | 影响 | 现状 |
|------|------|------|
| [radix_router.zig](../../src/router/radix_router.zig) | 已接线动态路由（`[[routes]]`），支持 `:name` 段参数；内置精确路由仍用编译期 Wyhash 表 | 生产路径：`wireDynamicRoutes` → `matchFor`；H1/H2/H3 一致 |
| [plugins.zig](../../src/filter/plugins.zig) | 无 Auth / Compression 插件机制 | 演示代码，无调用方；保留作插件机制参考 |
| [task_pool.zig](../../src/core/task_pool.zig) | 慢路径无法异步剥离 | 骨架，功能单薄；保留作异步任务池基础；已纳入测试编译见证 |
| [io.zig](../../src/core/io.zig) | 简化 IO Engine 无调用方；Worker/event_loop 已覆盖同类能力 | 未接线（保留）；已纳入测试编译见证 |
| [logger_thread.zig](../../src/core/logger_thread.zig) | 异步日志门面未接入；当前使用 std.log + 定时器线程 | 未接线（保留）；已纳入测试编译见证 |
| [sm_crypto.zig](../../src/protocol/tls/sm_crypto.zig) | 应用层无直接 SM3/SM4/ML-KEM 调用；TLS 密码学在 zlcore 内完成 | 未接线（保留）；已纳入测试编译见证 |
| H2/H3 下游代理 | H2/H3 命中 `[proxy]` 前缀时 `dispatchUnified` 同步回 **502**，不建桥、不走 `ProxyConnecting` | [router_gen.zig](../../src/router/router_gen.zig) `dispatchUnified` 的 502 分支；H1 下游可回源 H1/H2/H2C 上游 |
| H2/H3 静态回退 | 走 `getFileData` 同步查缓存整块返回，非 H1 的 `StaticHandler` 流式发送 | 大文件内存压力高于 H1；H1 的零拷贝 `sendfile(2)` 仅 posix 明文路径可用 |

## 4. 已知限制与风险

### 4.1 协议层

- **HTTP/1.1 方法语义部分实现**：静态资源非 GET/HEAD 回 405、`OPTIONS`（含 `OPTIONS *`）回 `Allow`；但精确路由仍只看 path（`HEAD /` 返回 body、`CONNECT` 无隧道），属后续项。
- 静态条件请求 / Range 已三协议接线（`304` 与 `206/416`，含 `Content-Range`），但仅覆盖静态资源；代理/内置路由无 Range 语义。
- **压缩仅静态预压缩 sidecar**：按 `Accept-Encoding` 选择已存在的 `<file>.gz/.br/.zst` 并回 `Content-Encoding`；运行期不做 on-the-fly 压缩、不支持代理响应压缩，需运维旁路生成变体。
- **多站点 `[[sites]]` 已支持 Host→静态根目录、站点级代理前缀与站点证书（SNI）**：H1 走异步桥，H2/H3 代理仍回 502；TCP/TLS 与 HTTP/3 均按 SNI 选证，未命中回退默认证书。默认证书与 TCP/TLS 站点证书可 SIGHUP 热加载；HTTP/3 站点证书仅支持按原路径轮换内容，增删站点需重启。
- **chunked 上传与 `Expect: 100-continue` 已支持（H1）**；trailers 透传仍不支持，trailer 仅解析后丢弃（[14](14-protocol-compliance.md) §2）。
- **HTTP/2 明文支持 h2c Upgrade**（仅无请求体：`Connection: Upgrade` + `Upgrade: h2c` + `HTTP2-Settings`，否则 400），也接受 prior knowledge 与 TLS ALPN；h2c Upgrade 在本机终止，不参与反向代理。
- **HTTP/2 流并发默认 16，可运行时下调**：`[tuning].h2_max_streams`（0=沿用编译期容量 `-Dh2-max-streams`，默认 16，上限 128）；一旦调小，高并发多流场景会收到 `REFUSED_STREAM`。
- **HTTP/2 server push / priority / trailers 未实现**，PUSH_PROMISE 直接判协议错误。
- **TLS 无会话恢复/PSK/0-RTT**（zlcore `sw_engine.zig` 能力边界注释）；mTLS 已支持 TCP/TLS（见 §0）。

### 4.2 后端与数据面

- **zlstack 后端对端 IP 不可得**（`peer_known=false`）：firewall 默认放行；显式配置 `[firewall] enabled=true, unknown_peer="reject"` 时会拒绝未知来源，可能覆盖全部 zlstack 请求。无法表示为 IPv4 的来源（如 IPv6）同样按此策略处理；黑名单仍只支持已知 IPv4。per-IP 限流对未知来源仍不生效。安全相关验证必须在 posix 后端主测（[11](11-testing-validation.md) §4）。
- **代理连接占双份资源**：每条桥接连接 2 个 conn ctx + 2 对池缓冲，`max_conns_per_worker` 需按 2 倍核算（[docs/08](../08_proxy_wiring_design.md) §8 风险 1）。
- **`ConnectRequest` 由 `ctx.arena` 持有**：若下游在 `done` 前关闭，轮询方可能读到悬垂指针；缓解依赖 arena 释放时置 `done=true` + `Cancelled`（同 §8 风险 2）。
- **zlstack 主动外联依赖 owner worker 路由**：上游响应事件能否回到该 worker 仍需双机验证（同 §8 风险 3）。

### 4.3 运维与可观测性

- `observability/` 目录已有 27 个命名测试（计数隔离/零值/大值/并发/path_stage 与 timeout 双 seqlock 快照一致性/timeout ns_max 单调性与全零扫描/proc 文件内容/长度边界/EISDIR·ENOTDIR/EACCES 子进程/O_NOFOLLOW/FIFO 非阻塞）；真实 procfs 挂载点仍建议 e2e 观察（[11](11-testing-validation.md) §7）。
- **默认构建看不到每秒指标**：`=== DIAGNOSTIC METRICS ===` 与 `[LIFECYCLE_METRICS]` 均为 `std.log.info`，编译期 `.warn` 下被消除；默认可见的只有 `[WORKER_PATH_DIAG]`（warn）与 `ZLWEBSERVER_WATCHDOG|…`（warn）。线上取证依赖 proc 文件（[10](10-observability-operations.md) §1）。
- **zlstack 构建不能脱离 zlstackd 单独跑**：H3 的 QUIC 传输经 zlcore `QuicTransportProvider`（UDS）建立，无控制面时 Worker 初始化失败退出（见 [17](17-troubleshooting.md) §3、[02](02-build-deploy.md) §5 注）。
- 指标**格式**以 `[LIFECYCLE_METRICS]` 与 `=== DIAGNOSTIC METRICS ===` 为准（可见性受日志级别限制，见上条）；README 的 `[METRICS] 活跃连接: …` 是早期示意（[10](10-observability-operations.md) §1 注）。
- Watchdog 必须同时看 `rx/tx` 字节推进，否则桥接流量会被误判停滞（已修复，勿回退）。
- 热加载覆盖 `guard` / `firewall` / `max_body_bytes` / `max_header_bytes` / `[access_log]` / `[metrics]` / `[logging].level` / `[tuning]` 与 TCP/TLS 证书；监听、端口、套件、路由表、`[[upstreams]]`、`[[sites]]` 等仍须重启（[08](08-configuration.md) §11）。

### 4.4 验证覆盖

- HTTP/3 与 TLS 的线上级正确性依赖双机联调，本地只有单元/环回。
- WebSocket 端到端 `wscat` 验证归双机联调；本地仅验证 HTTP 回源与字节透传。
- 双机权威性能数据归联调口径，本地并发回归零失败不等价于生产容量。

## 5. 文档漂移清单（旧文档已过时处）

| 位置 | 过时陈述 | 代码事实 |
|------|----------|----------|
| 旧 `api-alignment.md`（已移除） | 「proxy 已实现，未接入路由器」 | P3 已接线：`notFoundHandler` → `proxy_mod.routeMatch` → `beginProxy`（[router_gen.zig](../../src/router/router_gen.zig) `notFoundHandler`） |
| 旧 `api-alignment.md`（已移除） | 「FirewallFilter 未接入流水线」 | 已接线：H1 pipeline `applyRequestGates`、H2 session `respondStream`、H3 adapter `dispatch` |
| 旧版 [README.md](../../README.md) 静态服务行 | 「H2/H3 统一分发暂不回退」 | `dispatchUnified` 已有 `getFileData` 回退（非流式路径） |
| 旧版 [README.md](../../README.md) 监控段 | `[METRICS] 活跃连接: …` | 实际输出为 10 项诊断指标 + 生命周期单行 |
| 旧版 [config.zig](../../src/core/config.zig) 注释 | 「最大并发 QUIC 流数，默认 100」 | 代码默认 `16384` |
| 旧 `01_guide.md`（已移除） FAQ | 「WebSocket 协议编解码库已实现（RFC 6455），尚无服务端处理器」 | 本仓无 RFC 6455 模块；WS 走代理桥裸字节透传 |
| 旧 `07_tuning.md`（已移除） | 「`worker.max_conns_per_worker` 默认 131072/worker」 | 字段是顶层 `max_conns_per_worker`，配置与 env 均生效，实际门限受 worker 容量和 8192 缓冲池限制（见 [18](18-performance-capacity.md) §2） |
| 旧 `07_tuning.md`（已移除） | `buffer_size=8192`、`pool_size=4096`、`RxPool = BufferPool(16384, 4096)` | 参数顺序与值均不符：实际 `BufferPool(4096, 8192)` → 4KiB × 8192 = 32 MiB/池，rx+tx 共 **64 MiB/Worker** |
| 旧 `07_tuning.md`（已移除） | 「路径参数最多 8 个（`params: [8]Param`）」 | `[[routes]]` 已支持 `:name` 段参数；参数仅参与匹配，不注入响应（不再有 8 个上限的对外语义） |
| 旧 `07_tuning.md`（已移除） | 「路由节点无硬限制（`std.StringHashMap`）」 | 内置精确路由仍是 3 条编译期 Wyhash 表；动态路由由 radix 树承载 |
| 旧 `07_tuning.md`（已移除） | 「请求行受 8192 字节限制」「头部无硬限制」 | 请求行+头部合计上限 **16 KiB**（`max_header_bytes`，[parser_gen.zig](../../src/protocol/http1/parser_gen.zig)），超限 413 |

> 本 Wiki 已按代码事实修正上述内容；旧文档仅作历史参考，冲突时以源码与本 Wiki 为准。逐项迁移写法（旧字段→现状字段/编译选项）见 [19-升级与迁移指南](19-migration-compatibility.md) §2。

## 6. 既有路线图（仅列有文档依据的项）

| 项 | 依据 | 性质 |
|----|------|------|
| 双机权威性能联调 | [README.md](../../README.md) 代理行、`zlstack/docs/dual-host-benchmark.md` | 验证缺口，非功能开发 |
| WebSocket `wscat` 端到端验证 | [README.md](../../README.md) WS 行 | 验证缺口 |
| 端到端 gRPC（H2 下游 → H2 上游） | [docs/08](../08_proxy_wiring_design.md) §6 | 上游 H2/H2C 已可用；H2/H3 下游代理仍搁置 |
| 插件机制 / 任务池 | 无计划文档 | **无既定计划**，勿假设 |

本 Wiki 不虚构路线图：仓库中不存在 TODO 列表或里程碑文件，上表之外的「计划」均无依据。

## 7. 选型与使用建议

| 场景 | 建议 |
|------|------|
| 纯静态站点 / 简单 API | 开箱可用；注意大文件在 H2/H3 下走整块缓存路径，H1 仅 posix 明文可用 `sendfile(2)` 零拷贝 |
| 需要反向代理（H1/H2/H2C 上游） | H1 下游可上线；H2/H2C 上游为单请求连接，需按 2 倍资源核算连接容量并跑 `scripts/proxy_e2e_check.sh`；H2/H3 下游代理仍不支持 |
| WebSocket | 可用代理桥透传；上线前补双机 `wscat` 验证 |
| 需要 mTLS / 会话恢复 / 0-RTT | mTLS 已支持 TCP/TLS（`client_auth = "require"`），含实验性 ML-DSA-65 客户端证书；HTTP/3 mTLS 仍不支持；会话恢复 / 0-RTT 仍**不满足**，需在 zlcore TLS 层扩展或前置网关 |
| 需要自定义 TLS 证书 / 私网 CA | 配置 `[tls].cert_file/key_file`；默认证书可 SIGHUP 热加载（TCP/TLS 与 HTTP/3），站点证书变更需重启；EC 链 ≤7600B、ML-DSA 链 ≤12000B；私钥为 EC P-256，或实验性 ML-DSA-65（单证书/CA 链 + `ocsp_file` staple；不支持真实/公共 CA 生态）；未配置或不可读时 `validate()` 阻断启动 |
| 需要 gRPC | H2/H2C 上游可回源，但下游 H2 代理仍回 502，端到端 gRPC 暂**不满足** |
| 需要路径参数路由 | 配置 `[[routes]]`（支持 `:name`）；仅返回静态状态/正文，不含自定义 handler |
| 安全敏感（IP 封禁/限流） | 必须使用 posix 后端；zlstack 后端拿不到对端 IP |

## 相关页面

[Home](Home.md) ｜ [01-项目概览](01-overview.md) ｜ [13-开发者接口与扩展契约](13-api-extension.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md)
