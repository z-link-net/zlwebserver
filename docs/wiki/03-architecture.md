# 03 — 架构总览

状态：CURRENT（2026-12-31 源码核查）

> 核对源：逐模块头注释 + 符号交叉引用实测；概念定义见 [pipeline/state.zig](../../src/pipeline/state.zig) 头注释。

## 1. 三层软件栈

```text
[ zlwebserver ]  <-- 业务层 (HTTP/TLS/Handlers)      本仓库 src/
      |
[    core     ]  <-- 框架层 (调度/无锁队列/内存池)    本仓库 src/core/
      |
[   zlcore    ]  <-- 抽象层 (socket trait / QUIC 门面 / utils)
      |
[ zlstack | posix ]  <-- 网络后端 (用户态协议栈 / 内核栈)
```

跨层访问一律经 `zlcore` 门面（socket trait、zabi、utils），应用层不得直接 `@import` zlstack 守护进程内部源码——该边界由 [core/trace.zig](../../src/core/trace.zig) 头注释明文约束。`build.zig.zon` 只依赖 `zlcore`，zlstack 与 zlquic 均由 zlcore 单向拉入；源码中无 `@import("zlstack")`、无 `extern fn`。

## 2. A+B+C 混合架构

| 层 | 名称 | 职责 | 代表模块 |
|----|------|------|----------|
| A | Layered / Application | 解耦的业务层：过滤器与处理器 | [filter/](../../src/filter/)、[handler/](../../src/handler/) |
| B | Pipeline / Bridge | 基于状态机的零拷贝数据流转路径 | [pipeline/](../../src/pipeline/)、[core/worker.zig](../../src/core/worker.zig) |
| C | Comptime | Zig 编译期特性优化的解析器与路由器 | [protocol/http1/parser_gen.zig](../../src/protocol/http1/parser_gen.zig)、[router/router_gen.zig](../../src/router/router_gen.zig) |

状态机中三层交织（[pipeline/state.zig](../../src/pipeline/state.zig) 注释）：

```
Accept → ReadRxBuffer → ParseComptime(C) → RouteMatch(C)
→ FilterBefore(A) → ProcessHandler(A) → FilterAfter(A)
→ WriteTxBuffer → (循环/Close)
```

## 3. src/ 目录模块地图（160 个 .zig 文件，54,401 行实测，2026-12-31）

> 下表分节规模为历史快照；最新全量重测为 **160 文件 / 54,401 行**（2026-12-31；含 2026-12 代理缓存/鉴权/健康检查、TLS `tx_pending`、HTTP/2 流索引等新增模块），与分节小计存在差异时以总量为准。

| 目录 | 行数规模 | 职责 |
|------|----------|------|
| `core/`（53 文件） | 10,668 行 | Worker 调度（含 Phase1/2/4 拆分出的 worker_ops_*、worker_bridge/proxy_types/stats/worker_base；worker_dispatch 再拆 tasks/events；P0 将 UDP 路由外提为 worker_ops_udp_route）、解耦适配器（decouple* 6 文件 + adapter_state/control/io/dispatch/accept/outgoing 子模块）、配置（config/config_types/config_parse/config_manager/config_test）、事件循环、缓冲/连接池、共享状态、追踪门面、QUIC 凭证加载（quic_credentials）、测试共享 Mock Net（test_mock_net） |
| `pipeline/`（7 文件） | 1,572 行 | 请求流水线状态机（pipeline.zig 786 行，热路径不跨文件）、冷辅助（pipeline_stats.zig 32 行）、TLS 发送（pipeline_tls.zig 84 行）、H2 适配（pipeline_http2.zig 53 行）、测试（pipeline_test.zig 92 行，复用 test_mock_net）、RequestContext（context.zig 486 行）、ConnectionState 定义（state.zig 39 行） |
| `protocol/`（18 文件） | 4,398 行 | http1（编译期解析器+SIMD）、http2（session 入口 + constants/stream/response/frames，hpack/huffman）、http3（经 zlcore.quic 门面的适配层）、tls（engine 门面 + handshake/io/test 拆分；handshake/record/sm_crypto 的密码学在 zlcore） |
| `handler/`（7 文件） | 1,734 行 | 静态文件（static.zig 559 行 + static_cache.zig 114 行）；反向代理：门面 proxy.zig（120 行）+ proxy_types（76）/proxy_dns（428）/proxy_upstreams（111）/proxy_test（326） |
| `filter/`（8 文件） | 1,311 行 | preflight 统一预检、guard 接线层、rate_limit 令牌桶、firewall L3/L4、metrics 采集（+ metrics_report 报告）、access_log、plugins 示例（未接线） |
| `router/`（3 文件） | — | 编译期 Wyhash 内置路由 + radix 动态路由（`[[routes]]`） |
| `observability/`（4 文件） | 763 行 | timeout / path_stage proc 导出（两组 seqlock 一致性校验 + O_NONBLOCK FIFO 防护 + 边界测试） |
| `utils/`（4 文件） | 284 行 | mpsc_queue（MPSC 无锁队列）、ring_buffer（zlcore re-export）、time、cache_align |
| 根（6 文件） | 1,102 行 | 入口层拆分：main.zig（109 行，入口/驱动选择/测试聚合）、main_env（115）、main_boot（314）、main_lifecycle（336）、main_test（119）、verify_proxy_dns（109）；原 `comptime/dummy_zlquic` 桩与未使用的 `build_options_witness` 已删除 |

## 4. 关键架构决策

1. **泛型后端注入**：`Worker(comptime Net: type)`（[core/worker.zig](../../src/core/worker.zig) 的 `Worker` 泛型）以编译期类型参数承载 socket 后端（zlcore `impl.socket` / `impl.posix_socket` / `DecoupledSocketAdapter`），main 依配置文件 `driver` 键（未配置时回退 `ZLWEBSERVER_DRIVER`）选定单一路径实例化，零运行时虚表开销。
2. **Phase 1/2/4 大文件拆分**：worker.zig（616 行）职责外提为 `worker_ops_accept/init/lifecycle/proxy/send/udp`、`worker_bridge`、`worker_proxy_types`、`worker_stats`、`worker_base`，以及 Phase 4 的 `worker_dispatch`（事件分发）、`worker_wait`（空闲退避）、`worker_quic`（维护/QUIC 驱动）；worker.zig 保留同名薄转发并 re-export。生产模块已解除循环 import：ops 以 `self: anytype` + 叶子模块引用，依赖真实 Worker 类型的测试集中在 `worker_ops_test.zig`。
3. **解耦模式（A+B 分离）**：[core/decouple.zig](../../src/core/decouple.zig) 门面下 5 个子模块把 zlwebserver Worker 线程数与 zlstack 网络分片数解耦（`MAX_WORKERS=128`、`MAX_SHARDS=64`，[decouple_state.zig](../../src/core/decouple_state.zig)），跨 worker 事件经无锁环形队列 handoff。
4. **统一 HTTP 契约层**：[core/http_types.zig](../../src/core/http_types.zig) 定义协议无关 `HttpRequest`/`HttpResponse`（`Method` 枚举 9 个成员），H1/H2/H3 适配器共用 `dispatchUnified` 路由入口，线协议层与业务层正交解耦。
5. **数据面禁阻塞纪律**：Worker 事件循环内禁止同步慢 IO；健康检查探测由独立线程驱动（[core/health_check.zig](../../src/core/health_check.zig)）。[core/task_pool.zig](../../src/core/task_pool.zig) 保留为后续异步任务池骨架（当前无调用方）。
6. **fail-safe 接线惯例**：`[proxy]`/`[guard]`/`[firewall]` 默认全部 `enabled=false`，未配置时段行为与接线前逐字节一致（config.zig 头注释与测试红线断言）。
7. **QUIC 数据报跨 Worker 亲和派发（P3-ROUTING）**：UDP 收包在事件循环内 `drainUdpPackets`（[worker.zig](../../src/core/worker.zig)）批量完成；多 Worker 时按 1-RTT 短包头 DCID 或长包头 DCID 前缀哈希选定 owner Worker，非本 Worker 报文经 `udp_peer_ring`（MPSC）推送并 `wakeWorker` 唤醒。`udp_pending` 原子位门控 SHM sub-ring 扫描（≥64 轮兜底），避免非 HTTP/3 构建每轮空询 16 个 sub-ring。

## 5. 请求数据流（模块视角）

```
NIC (AF_XDP/DPDK/TAP)                    posix socket
   └─ zlstack shard ─┐                        └─ Net(impl.posix_socket)
      └─ Net(impl.socket / Decoupled) ────────┐
                                    Worker(N).run() 事件循环
                          reapBatch → handle_event_batch
                          accept / recv / send / connect / close
                                    pipeline.step(Net, ctx) 状态机
                          parse(H1|H2|H3 adapter) → router_gen
                          → guard/firewall → handler(static|proxy|echo)
                                    tx_pool → Net.send / sendLent 零拷贝
```

详细逐步流转见 [05-请求流水线](05-request-pipeline.md) 与 [21-解耦适配器内部架构](21-decoupled-adapter-internals.md)。

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [05-请求流水线](05-request-pipeline.md)
