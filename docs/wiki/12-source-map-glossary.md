# 12 — 源码地图与术语表

状态：CURRENT（2026-12-31 源码核查）

> 行数实测（`wc -l`）；接线状态判据：生产数据面是否存在调用方（grep 实测），与 [01-项目概览](01-overview.md) §3 一致。
>
> 口径说明：本页逐文件行数为 2026-12-05 快照；最新总量为 **160 个 .zig 文件 / 54,401 行**（2026-12-31 源码核查，`find src -name '*.zig' | wc -l`），与各分节小计可能存在少量差异，以 Home 与概览页口径为准。

## 1. 全量源码地图（160 文件 / 54,401 行；分节为历史快照）

> 注：本页行数为当前源码全量重测（2026-12-05）。为打破循环依赖新增 `core/worker_base.zig` 与 `core/worker_ops_test.zig`；为控制文件规模将配置测试拆到 `core/config_test.zig`；为收敛 H1/H2/H3 重复预检新增 `filter/preflight.zig`；入口层 `main.zig` 拆为 `main_env.zig`（环境/配置）、`main_boot.zig`（启动装配）、`main_lifecycle.zig`（信号/主循环/关停）、`main_test.zig`（测试）；`pipeline.zig` 的采样/阶段时钟等冷辅助外提为 `pipeline_stats.zig`，测试外提为 `pipeline_test.zig`（热路径状态机不跨文件）。`io.zig`、`logger_thread.zig`、`sm_crypto.zig`、`plugins.zig`、`task_pool.zig` **保留为未接线模块**（无生产调用方；已纳入 `main.zig` 测试聚合的编译见证，见 §1.1 说明）。原 `comptime/dummy_zlquic.zig` 桩与未使用的 `build_options_witness.zig` 已删除，QUIC 凭证加载在 `core/quic_credentials.zig`。P3 进一步拆分：`config.zig` 的值类型外提为 `core/config_types.zig`；`tls_engine.zig` 的握手/记录层/测试分别外提为 `tls_engine_handshake.zig`、`tls_engine_io.zig`、`tls_engine_test.zig`；`pipeline_test.zig` 与 `worker_test.zig` 共用 `core/test_mock_net.zig`。随后 P0/P1 继续拆分：解耦 accept/出站、UDP 路由、HTTP/2 session（constants/stream/response/frames）与 pipeline 的 TLS/H2 冷分支外提。

### 1.1 src 根与编译期门面（6 文件 / 1,240 行）

| 文件 | 行数 | 状态 | 说明 |
|------|-----|------|------|
| [main.zig](../../src/main.zig) | 109 | 生产 | 进程入口：`std_options`/信号安装/驱动选择/测试聚合 |
| [main_env.zig](../../src/main_env.zig) | 229 | 生产 | CLI（`-c/--config`、`-d/--config-dir`）/环境变量/配置路径、运行时长/排空超时/绑定延迟解析（env 覆盖表驱动） |
| [main_boot.zig](../../src/main_boot.zig) | 322 | 生产 | 启动装配：静态/过滤/代理/调优接线、Worker/TLS/监听器/健康检查 |
| [main_lifecycle.zig](../../src/main_lifecycle.zig) | 366 | 生产 | 运行期：信号/热加载/排空/watchdog/关停回收 |
| [main_test.zig](../../src/main_test.zig) | 199 | 测试 | 入口层 14 个单测（配置路径/env 覆盖/解析回退/worker 计数/watchdog 判定） |
| [verify_proxy_dns.zig](../../src/verify_proxy_dns.zig) | 109 | 工具 | 代理 DNS 解析验证工具（独立可执行） |

### 1.2 core/ —— 调度与框架层（53 文件 / 10,668 行）

| 文件 | 行数 | 说明 |
|------|-----|------|
| [worker.zig](../../src/core/worker.zig) | 684 | `Worker(comptime Net)` 泛型：主循环/资源池/薄转发+re-export（Phase1/2/4 拆分；引擎句柄已改持 zlcore.quic 的 EngineDriver） |
| [worker_dispatch.zig](../../src/core/worker_dispatch.zig) | 17 | 事件分发门面：re-export 任务队列与事件路由 |
| [worker_dispatch_tasks.zig](../../src/core/worker_dispatch_tasks.zig) | 117 | 跨 Worker 任务队列 drain 与节拍测试 |
| [worker_dispatch_events.zig](../../src/core/worker_dispatch_events.zig) | 396 | accept/UDP/TCP/桥接事件路由、晚接受补偿与 conn_map miss 处置 |
| [worker_wait.zig](../../src/core/worker_wait.zig) | 187 | 空闲自适应退避、QUIC deadline 超时计算、busy 控制面节拍（含 2 个退避档位测试） |
| [worker_quic.zig](../../src/core/worker_quic.zig) | 223 | 维护收尾：TCP/QUIC 清理节拍（配置驱动）、代理诊断、QUIC 排空/到期/重传与 TX 观测（含 2 个节流/刷新测试） |
| [decouple_adapter.zig](../../src/core/decouple_adapter.zig) | 240 | `DecoupledSocketAdapter` 门面：保留全部 trait 方法与同名薄转发 |
| [decouple_adapter_state.zig](../../src/core/decouple_adapter_state.zig) | 162 | 全局堆表分配/批量初始化/释放（globalInit/globalDeinit） |
| [decouple_adapter_control.zig](../../src/core/decouple_adapter_control.zig) | 246 | Worker/监听器注册、listen/accept、同步与异步外联、事件投递 |
| [decouple_adapter_io.zig](../../src/core/decouple_adapter_io.zig) | 288 | send/recv/recvZc/close、TX 缓冲、零拷贝释放、批量发送与 reap |
| [decouple_adapter_dispatch.zig](../../src/core/decouple_adapter_dispatch.zig) | 257 | waitOn 编排、底层事件收割、休眠唤醒竞态防护与事件路由（accept/出站已外提） |
| [decouple_adapter_accept.zig](../../src/core/decouple_adapter_accept.zig) | 248 | pending listener 批量 accept、known listener 节流探测、owner 分配与跨 shard 投递 |
| [decouple_adapter_outgoing.zig](../../src/core/decouple_adapter_outgoing.zig) | 115 | 按 shard 消费出站队列（send/close/release_zc/connect）与 leftover 续发 |
| [worker_test.zig](../../src/core/worker_test.zig) | 659 | Worker 单测（Bridge Mock 复用 `core/test_mock_net.zig`） |
| [worker_ops_test.zig](../../src/core/worker_ops_test.zig) | 619 | 操作群集成测试（依赖真实 Worker 类型，集中放置以保持生产 import 无环） |
| [config.zig](../../src/core/config.zig) | 384 | Config 结构 + 加载 + 严格校验（值类型与 TOML 解析已外提；已移除 3 个死键） |
| [config_parse.zig](../../src/core/config_parse.zig) | 312 | TOML 段落状态、表驱动键值赋值与各 `[section]` 解析 |
| [config_types.zig](../../src/core/config_types.zig) | 264 | 各 `[section]` 配置结构体、QUIC 枚举与上游 node 解析（自 config.zig 拆出，config.zig re-export） |
| [server_context.zig](../../src/core/server_context.zig) | 227 | 服务上下文：静态根、反代路由/参数、上游表、静态缓存、Alt-Svc、TLS 引擎；RequestContext/Worker/HealthChecker 可注入独立实例 |
| [server_instance.zig](../../src/core/server_instance.zig) | 120 | 多实例编排入口：创建 ServerContext、绑定 Worker/HealthChecker、初始化/释放静态缓存 |
| [test_mock_net.zig](../../src/core/test_mock_net.zig) | 76 | 测试共享 Mock Net：脚本化 recv + 可配 send 预算/上限（pipeline_test/worker_test 共用） |
| [http_error.zig](../../src/core/http_error.zig) | 140 | 统一 H1 错误响应构造（403/404/411/413/429/500/502，含截断降级） |
| [config_test.zig](../../src/core/config_test.zig) | 534 | 配置解析/校验/死配置告警测试（自 config.zig 拆出） |
| [worker_ops_accept.zig](../../src/core/worker_ops_accept.zig) | 367 | accept 操作群（Phase1/2 外提；self 采用 anytype） |
| [worker_ops_proxy.zig](../../src/core/worker_ops_proxy.zig) | 1013 | 代理建桥/502/diag 转储操作群；H2 流级代理建连/事件/推进（`startH2ProxyConnect`/`serviceH2Proxy`） |
| [h2_proxy.zig](../../src/core/h2_proxy.zig) | 553 | H2 下游代理 Link：H1 响应解析成帧、窗口/容量背压、502/504/413 收尾；`clearLinkSlot` 维护 h2_links 弱指针不变式 |
| [client_session.zig](../../src/protocol/http2/client_session.zig) | 1004 | H2 回源多流会话（连接复用）：共享 HPACK、每流 H1↔H2 翻译、按流/连接窗口归还、trailers、RST/GOAWAY |
| [proxy_request.zig](../../src/handler/proxy_request.zig) | 153 | H2 请求 → H1 请求字节（伪头还原、逐跳头剥离、重算 Content-Length） |
| [response_parse.zig](../../src/protocol/http1/response_parse.zig) | 524 | 上游 H1 响应增量解析（CL/chunked/until-close，走私与截断拒绝） |
| [response_write.zig](../../src/protocol/http1/response_write.zig) | 191 | H1 响应序列化：有 trailers 时强制 chunked 并输出尾块，HEAD 保持 GET 等价 framing，头名/值 CRLF 注入校验 |
| [worker_ops_send.zig](../../src/core/worker_ops_send.zig) | 269 | 发送/flush/完成操作群（含 logComplete 接线） |
| [worker_ops_init.zig](../../src/core/worker_ops_init.zig) | 378 | 初始化/NUMA/env 超时注入/readStatsErased（引擎构造经 zlcore.quic.createEngine） |
| [worker_ops_udp.zig](../../src/core/worker_ops_udp.zig) | 232 | UDP/QUIC 入站批处理与出站排空（路由决策已外提，符号 re-export） |
| [worker_ops_udp_route.zig](../../src/core/worker_ops_udp_route.zig) | 366 | QUIC varint、短/长头 DCID 亲和决策、逐包路由与唤醒合并（含 5 个纯函数测试） |
| [worker_ops_lifecycle.zig](../../src/core/worker_ops_lifecycle.zig) | 341 | 超时清理/pipeline step 辅助/关闭级联/CPU 亲和（Phase2 外提；超时统计经 recordTimeoutScan 成组发布；含 cleanupTimeouts Mock 用例） |
| [decouple_queues.zig](../../src/core/decouple_queues.zig) | 201 | 跨 Worker 环形队列与 HandoffEvent/ConnectRequest 等消息契约 |
| [decouple_route.zig](../../src/core/decouple_route.zig) | 226 | ConnRoute/listener 路由表 |
| [decouple_state.zig](../../src/core/decouple_state.zig) | 184 | 解耦全局状态 + applyTuning（默认值取 TuningConfig，MAX_WORKERS=128/MAX_SHARDS=64） |
| [decouple_test.zig](../../src/core/decouple_test.zig) | 418 | decouple 队列/状态/路由/适配器纯函数单测（含孤儿事件/shard 掩码边界） |
| [worker_stats.zig](../../src/core/worker_stats.zig) | 141 | LocalStats / WorkerPathDiag re-export |
| [worker_base.zig](../../src/core/worker_base.zig) | 54 | 叶子模块：WORKER_BUFFER_POOL_SIZE / pipeline_worker_index / WorkerPathDiag |
| [buffer_pool.zig](../../src/core/buffer_pool.zig) | 144 | mmap 泛型缓冲池（Hugepages、LIFO 无锁栈） |
| [config_manager.zig](../../src/core/config_manager.zig) | 132 | 热加载：原子指针交换 + 延迟一代回收 |
| [decouple_events.zig](../../src/core/decouple_events.zig) | 109 | 跨 Worker 事件 handoff 与唤醒 |
| [decouple.zig](../../src/core/decouple.zig) | 56 | 解耦门面（re-export 5 子模块） |
| [task_pool.zig](../../src/core/task_pool.zig) | 45 | 异步任务池骨架（**未接线**，保留作慢路径剥离基础） |
| [http_types.zig](../../src/core/http_types.zig) | 202 | 统一 HttpRequest/HttpResponse/HeaderView 契约 |
| [trace.zig](../../src/core/trace.zig) | 102 | 追踪门面 + 24 类 EventType / 14 类 Stage（含标签稳定性与空实现测试） |
| [health_check.zig](../../src/core/health_check.zig) | 174 | HealthChecker(Net)：可停止、按注入的 ServerContext 读上游表（含 runOnce/Mock 确定性测试） |
| [accept_dispatch.zig](../../src/core/accept_dispatch.zig) | 74 | accept 归属/闩锁分桶/热轮推进/超时堆 |
| [worker_bridge.zig](../../src/core/worker_bridge.zig) | 74 | bridgeForward/effectiveIdleNs/级联判定 |
| [event_loop.zig](../../src/core/event_loop.zig) | 75 | EventLoop(Net)：waitOn/reapOn 封装 |
| [worker_proxy_types.zig](../../src/core/worker_proxy_types.zig) | 28 | ProxySlot/Pending 与在途槽上限（默认参数已收敛到 handler/proxy_types.zig） |
| [shared_state.zig](../../src/core/shared_state.zig) | 15 | GenericGlobalState(anyopaque) 单例 |
| [swallowed.zig](../../src/core/swallowed.zig) | 54 | 吞错路径统一原子计数（替代裸 catch） |
| [io.zig](../../src/core/io.zig) | 41 | 非 Worker 简化 IO 封装（**未接线（保留）**，无生产调用方；已纳入测试编译见证） |
| [quic_credentials.zig](../../src/core/quic_credentials.zig) | 167 | EC 证书走 OpenSSL 链校验；ML-DSA-65 单证书走 zlcore 纯 Zig 凭据加载 → QuicTlsHandshakeProvider（含空路径/缺失文件/坏 PEM/ML-DSA 测试） |
| [conn_pool.zig](../../src/core/conn_pool.zig) / [file_cache.zig](../../src/core/file_cache.zig) / [logger_thread.zig](../../src/core/logger_thread.zig) | 10/10/11 | zlcore utils re-export 门面（conn_pool/file_cache 已接线；logger_thread **未接线（保留）**，已纳入测试编译见证） |

### 1.3 pipeline/（7 文件 / 1,572 行）与 router/（2 文件 / 598 行）

| 文件 | 行数 | 状态 | 说明 |
|------|-----|------|------|
| [pipeline/pipeline.zig](../../src/pipeline/pipeline.zig) | 796 | 生产 | `step(Net, ctx)` 状态机驱动 + firewall/guard 预检（热路径不跨文件；TLS/H2 冷分支已外提） |
| [pipeline/pipeline_tls.zig](../../src/pipeline/pipeline_tls.zig) | 84 | 生产 | TLS 响应加密发送、流式文件发送与 Keep-Alive 推进（自 pipeline.zig 拆出） |
| [pipeline/pipeline_http2.zig](../../src/pipeline/pipeline_http2.zig) | 53 | 生产 | HTTP/2 识别与帧驱动状态推进（自 pipeline.zig 拆出） |
| [pipeline/pipeline_stats.zig](../../src/pipeline/pipeline_stats.zig) | 32 | 生产 | 冷辅助：profile 采样门控/阶段时钟/解析耗时记录 |
| [pipeline/pipeline_test.zig](../../src/pipeline/pipeline_test.zig) | 122 | 测试 | 4 个 Pipeline 集成测试（复用 `core/test_mock_net.zig` 驱动状态机） |
| [pipeline/context.zig](../../src/pipeline/context.zig) | 693 | 生产 | RequestContext（零拷贝/跨 recv 累积缓冲/KA/H2 流槽 h2_max_streams=16） |
| [pipeline/state.zig](../../src/pipeline/state.zig) | 39 | 生产 | ConnectionState 14 态唯一定义源（叶子模块） |
| [router/router_gen.zig](../../src/router/router_gen.zig) | 406 | 生产 | Wyhash 编译期路由表 3 条 + notFound 分发契约 + dispatchUnified |
| [router/radix_router.zig](../../src/router/radix_router.zig) | — | **已接线** | Radix Tree + 参数捕获（`[[routes]]` → dynamic_routes） |

### 1.4 protocol/（18 文件 / 4,398 行）

| 文件 | 行数 | 说明 |
|------|-----|------|
| [http2/session.zig](../../src/protocol/http2/session.zig) | 166 | 前导码、帧循环、缓冲紧凑与对外 API re-export（帧处理/流控/流槽位已外提） |
| [http2/session_constants.zig](../../src/protocol/http2/session_constants.zig) | 53 | 前导码、帧上限、流控阈值、错误码与 SETTINGS 帧常量 |
| [http2/session_stream.zig](../../src/protocol/http2/session_stream.zig) | 37 | 流槽位查找、打开/复用与回收 |
| [http2/session_response.zig](../../src/protocol/http2/session_response.zig) | 509 | 帧写出、HPACK 状态码、发送/接收窗口、滞留响应体冲刷与增量写帧（`writeHeadersBlock`/`streamData`/`endStream`） |
| [http2/session_frames.zig](../../src/protocol/http2/session_frames.zig) | 579 | HEADERS 解码派发（命中代理前缀转流级回源）与 SETTINGS/PING/DATA/WINDOW_UPDATE/RST_STREAM 处理 |
| [http2/session_test.zig](../../src/protocol/http2/session_test.zig) | 632 | HTTP/2 会话 17 个集成测试与帧构造辅助（自 session.zig 外迁） |
| [tls/tls_engine.zig](../../src/protocol/tls/tls_engine.zig) | 235 | TlsEngine 门面：状态结构/64 分片/生命周期访问器（握手与记录层已外提，方法签名不变） |
| [tls/tls_engine_handshake.zig](../../src/protocol/tls/tls_engine_handshake.zig) | 211 | TLS 1.3 握手状态机：setup 凭据、ClientHello、Client Finished、KeyUpdate |
| [tls/tls_engine_io.zig](../../src/protocol/tls/tls_engine_io.zig) | 163 | TLS 记录层：应用数据解密（KeyUpdate 分派/背压）与响应 16KB 分片加密发送 |
| [tls/tls_engine_test.zig](../../src/protocol/tls/tls_engine_test.zig) | 296 | TLS 引擎 KeyUpdate/生命周期/套件解析测试（自 tls_engine.zig 外迁） |
| [http1/parser_gen.zig](../../src/protocol/http1/parser_gen.zig) | 488 | 编译期 H1 解析器 + 走私防护 4 规则 |
| [http2/huffman.zig](../../src/protocol/http2/huffman.zig) | 469 | RFC 7541 Huffman 码表 |
| [http2/hpack.zig](../../src/protocol/http2/hpack.zig) | 667 | HPACK 编解码 |
| [http3/adapter.zig](../../src/protocol/http3/adapter.zig) | 342 | H3↔统一契约适配、头直通、Alt-Svc（经 zlcore.quic.http3 访问 server/qpack） |
| [http1/simd_parser.zig](../../src/protocol/http1/simd_parser.zig) | 42 | 头部边界查找门面 |
| [tls/tls_handshake.zig](../../src/protocol/tls/tls_handshake.zig) | 19 | zlcore impl/tls re-export |
| [tls/tls_record.zig](../../src/protocol/tls/tls_record.zig) | 16 | 同上 |
| [tls/sm_crypto.zig](../../src/protocol/tls/sm_crypto.zig) | 12 | 国密/ML-KEM re-export（**未接线（保留）**；TLS 实际密码学在 zlcore，本仓无直接调用；已纳入测试编译见证） |

### 1.5 handler/（7 文件 / 1,734 行）、filter/（8 文件 / 1,311 行）

| 文件 | 行数 | 状态 | 说明 |
|------|-----|------|------|
| [handler/static.zig](../../src/handler/static.zig) | 655 | 生产 | 静态服务：4 槽 LRU 头缓存/ETag/MIME/遍历防护（FileCache 预热已外提） |
| [handler/static_cache.zig](../../src/handler/static_cache.zig) | 114 | 生产 | 全局 FileCache 懒加载/创建/释放与启动期 root 目录预热 |
| [handler/proxy.zig](../../src/handler/proxy.zig) | 145 | 生产（默认关） | 门面 re-export + 路由挂载/params/captureRequestIfProxied/write502（经 http_error） |
| [handler/proxy_types.zig](../../src/handler/proxy_types.zig) | 86 | 生产（默认关） | 上游节点/IP 族/ProxyParams 纯类型定义与代理默认参数单一事实源 |
| [handler/proxy_dns.zig](../../src/handler/proxy_dns.zig) | 440 | 生产（默认关） | IP 字面量解析与双栈 DNS（zlstack 用户态旁路 + 内核回退；超时与轮询间隔常量统一） |
| [handler/proxy_upstreams.zig](../../src/handler/proxy_upstreams.zig) | 111 | 生产（默认关） | 上游表 64/host 静态池/RR 选点/beginProxy |
| [handler/proxy_test.zig](../../src/handler/proxy_test.zig) | 326 | 测试 | 12 个代理单测（经 proxy.zig 门面调用公开 API） |
| [filter/preflight.zig](../../src/filter/preflight.zig) | 55 | 生产 | H1/H2/H3 统一预检：防火墙 → 限流判定，响应格式由各协议保留 |
| [filter/metrics.zig](../../src/filter/metrics.zig) | 194 | 生产 | 指标采集/threadlocal 聚合/proc 导出（报告输出已外提） |
| [filter/metrics_report.zig](../../src/filter/metrics_report.zig) | 316 | 生产 | 每秒诊断报告、连接/Worker/后端 poll 聚合、WORKER_PATH_DIAG |
| [filter/guard.zig](../../src/filter/guard.zig) | 185 | 生产（默认关） | 令牌桶接线层：全局 + per-IP 4096 槽（429 经 http_error） |
| [filter/firewall.zig](../../src/filter/firewall.zig) | 273 | 生产（默认关） | IPv4 黑名单 ≤1024，身份未知默认放行、可配置拒绝（403 经 http_error） |
| [filter/rate_limit.zig](../../src/filter/rate_limit.zig) | 118 | 生产（经 guard） | CAS 令牌桶，×1000 整型化 |
| [filter/access_log.zig](../../src/filter/access_log.zig) | 160 | 生产（默认关） | `[access_log] enabled=true` 后写配置路径（默认 /tmp/zlwebserver_access.log），ingress+complete |
| [filter/plugins.zig](../../src/filter/plugins.zig) | 36 | **未接线（保留）** | Auth/Compression 插件演示，作后续插件机制参考 |

### 1.6 observability/（4 文件 / 763 行）与 utils/（4 文件 / 284 行）

| 文件 | 行数 | 说明 |
|------|-----|------|
| [utils/mpsc_queue.zig](../../src/utils/mpsc_queue.zig) | 217 | MPSC 无锁队列（task_queue/udp_peer_ring） |
| [observability/path_stage_export.zig](../../src/observability/path_stage_export.zig) | 368 | 四阶段耗时原子计数 → app_stage（seqlock 一致性 + FIFO 非阻塞 + 边界/并发/文件内容测试） |
| [utils/time.zig](../../src/utils/time.zig) | 35 | 时间工具 |
| [observability/timeout_export.zig](../../src/observability/timeout_export.zig) | 282 | 超时扫描统计 → timeout（seqlock 一致性 + ns_max 单调性 + FIFO 非阻塞 + 全零/u64 最大值/错误路径测试） |
| [observability/proc_file.zig](../../src/observability/proc_file.zig) | 27 | proc 文件 best-effort 写入（O_NOFOLLOW/O_NONBLOCK，metrics/timeout/app_stage 共用） |
| [observability/test_support.zig](../../src/observability/test_support.zig) | 86 | 测试辅助：fork + setuid(nobody) 构造真实 EACCES；统一提供 ensureTestDir / readTestFile |
| [utils/cache_align.zig](../../src/utils/cache_align.zig) | 16 | 缓存行对齐 |
| [utils/ring_buffer.zig](../../src/utils/ring_buffer.zig) | 16 | zlcore ring re-export |

> 分节合计（2026-12-05 快照）：1,102（根，6 文件）+ 10,668（core，53 文件）+ 1,572（pipeline，7 文件）+ 598（router，2 文件）+ 4,398（protocol，18 文件）+ 1,734（handler，7 文件）+ 1,311（filter，8 文件）+ 763（observability，4 文件）+ 284（utils，4 文件）= **22,430 行 / 109 文件**；2026-12-31 全量重测为 **54,401 行 / 160 文件**。复跑：`find src -name '*.zig' | xargs wc -l | tail -1`。

## 2. 非源码资产

| 路径 | 说明 |
|------|------|
| [zlwebserver.toml](../../zlwebserver.toml) | 8 worker / TLS 启用 / tuning 深调的生产形态样例 |
| [www/](../../www/) | 默认静态根（index.html、style.css） |
| [certs/](../../certs/) | 自签测试证书（CN=TEST-ONLY-INSECURE-localhost） |
| `start_webserver.sh` / `run_bench.sh` / `bench_af_xdp.sh` / `bench_tap_vs_xdp.sh` / `scripts/proxy_e2e_check.sh` | 启停与验证脚本（[10](10-observability-operations.md) §7）；`bench_af_xdp.sh` 为参数化安全版（隔离 pin 目录、管理网卡护栏，语法/护栏自检见 `scripts/check_bench_scripts.sh`） |
| [docs/](../) | 本 wiki 之前的主题文档（guide/architecture/config/operations/tuning/proxy 设计/接口对齐/数据流，中英双份） |

## 3. 术语表

| 术语 | 定义 |
|------|------|
| **A+B+C 架构** | A=Layered 业务层（Filter/Handler）、B=Pipeline 零拷贝状态机层、C=Comptime 编译期解析/路由层（[state.zig](../../src/pipeline/state.zig) 注释） |
| **Kernel Bypass** | 绕过内核 TCP/IP 栈，网卡帧由用户态 zlstack（AF_XDP/DPDK）直接处理 |
| **Net（泛型参数）** | `Worker(comptime Net)` 的编译期后端类型：`zlcore.impl.socket`（user-direct）、`DecoupledSocketAdapter`（user）、`impl.posix_socket`（内核容灾） |
| **Decoupled 模式** | zlwebserver Worker 数与 zlstack 分片数解耦，经 ring-buffer 表 + owner 路由 + 事件 handoff 通信 |
| **Shard** | zlstack 网络分片（每分片独立队列/事件环）；TlsEngine 亦用 64 分片术语 |
| **recvZc / sendLent** | 零拷贝接收视图 / UMEM 借出池零拷贝发送（`zero_copy_tx` 开关） |
| **时间轮** | 4 层 256 槽 O(1) 级联定时器（zlcore timer_wheel），驱动连接超时清理 |
| **Bridge / 建桥** | 代理场景下游↔上游裸字节透传通道；`ProxyConnecting`→`Bridged` 两态 |
| **Fail-safe 默认** | 新能力段默认 `enabled=false`，零配置零行为变化的接线纪律 |
| **延迟一代回收** | ConfigManager reload 后旧配置保留至下次 reload 才释放，规避并发读 UAF |
| **TARGET / 未接线** | 已实现但生产数据面无调用方的能力（`plugins`、`task_pool` 等），保留作后续脚手架，严禁在文档中宣称可用；清单与风险见 [15-限制与路线图](15-limitations-roadmap.md) |
| **Alt-Svc** | H3 通告响应头（`h3=":port"`），随 `quic_port` 配置重渲染 |
| **P0/P1/P2-fix 标记** | 源码注释中的缺陷等级与修复溯源标记（性能/正确性/工程性分级） |

## 相关页面

[Home](Home.md) ｜ [03-架构总览](03-architecture.md) ｜ [11-测试与验证指南](11-testing-validation.md)
