# 18 — 性能与容量规划

状态：CURRENT（2026-12-31 源码核查）

> 读者：容量规划 / 压测 / 调参。本文只使用**源码可复现的数字**，并明确区分「实测」「推导」「外部口径」。
> 调参字段是否真生效先看 [08-配置参考](08-configuration.md) §12；限制清单见 [15-限制与路线图](15-limitations-roadmap.md)。
> 核对源：[core/worker.zig](../../src/core/worker.zig)、[core/worker_ops_init.zig](../../src/core/worker_ops_init.zig)、[core/worker_ops_accept.zig](../../src/core/worker_ops_accept.zig)、[core/buffer_pool.zig](../../src/core/buffer_pool.zig)、[core/worker_proxy_types.zig](../../src/core/worker_proxy_types.zig)、[pipeline/context.zig](../../src/pipeline/context.zig)。

## 1. 每 Worker 的固定内存开销（实测常量的算术结果）

| 项 | 来源 | 计算 | 结果 |
|----|------|------|------|
| `rx_pool` | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) `BufferPool(4096, 8192)` | 8192 × 4 KiB | **32 MiB** |
| `tx_pool` | 同文件 `tx_pool` 初始化 | 8192 × 4 KiB | **32 MiB** |
| `tcp_pool` | `TcpConnPool(RequestContext).init(allocator, cfg.worker_capacity)`（代码默认 131072，仓库 toml 32768） | 131072 × (≈48B 描述 + 8B 索引) | **≈7.0 MiB**（估算；仓库 toml 的 32768 下 ≈1.8 MiB） |
| `task_queue` | `MpscQueue(u64).init(allocator, 65536)` | 65536 × 8B | **512 KiB** |
| `send_queue` | `SpscRing(u64, 8192)` | 8192 × 8B | **64 KiB** |
| 单 Worker 小计 | — | — | **≈72 MiB**（代码默认 `worker_capacity=131072`；仓库 toml 的 32768 下 **≈66 MiB**） |

```
RSS ≈ workers × 66 MiB（按仓库 toml 的 `worker_capacity=32768`；代码默认 131072 时 ≈72 MiB）+ 活跃连接数 × sizeof(RequestContext) + 代理桥额外缓冲
```

- `workers` 代码默认 **1**（[config.zig](../../src/core/config.zig) `Config.workers`），仓库 `zlwebserver.toml` 设为 **8** → 基线 **≈530 MiB**；16 Worker → **≈1.06 GiB**。
  实际线程数还受后端影响：`user-direct` 下取 zlstack shard 数（[main_boot.zig](../../src/main_boot.zig) 启动装配），不跟随 TOML 的 `workers`。
- 缓冲池走 `mmap` 并**优先 `MAP_HUGETLB`**，失败时 warn 一行 `buffer_pool: MAP_HUGETLB unavailable for size=…` 后回退普通匿名页（[buffer_pool.zig](../../src/core/buffer_pool.zig) 的大页分配逻辑）。`run_bench.sh` 会先写 `1024` 个 2MiB 大页（=2 GiB）再启动。
  实测（无大页环境启 binary）：启动时会输出**两行** `warning: buffer_pool: MAP_HUGETLB unavailable for size=33554432`——`33554432 = 32 MiB` 正好是单个池大小，可反向验证 rx/tx 各 32 MiB。
- `RequestContext` 由 `allocator.create` 逐连接堆分配（[worker_ops_accept.zig](../../src/core/worker_ops_accept.zig) 的连接上下文分配），内含 `h2_streams[h2_max_streams]`（默认 16，运行时可经 `[tuning].h2_max_streams` 下调）等定长数组；本 Wiki **未实测其 `@sizeOf`**，规划时按「活跃连接数 × 数 KB」预留，不要按 0 计。

> 源码注释里「4KB × 16384 块、7 个 Worker 合计 114k+」是**过期注释**：实际池为 8192 块（`WORKER_BUFFER_POOL_SIZE = 8192`）。

## 2. 连接上限：三道上限取最小者

| 上限 | 位置 | 默认 | 可否改 |
|------|------|------|--------|
| `conn_map` 门限 | `max_conns_per_worker`（[worker_ops_init.zig](../../src/core/worker_ops_init.zig) 接线） | **8192** | TOML 生效、env 优先；取配置值、worker 容量和 8192 的最小值 |
| `rx_pool` 容量 | `WORKER_BUFFER_POOL_SIZE` | **8192** | 否（编译期常量） |
| `tx_pool` 容量 | 同上 | **8192** | 否（编译期常量） |

**有效上限 = min(三者) = 8192 / Worker**（新连接按 1 rx + 1 tx 取池，[worker_ops_accept.zig](../../src/core/worker_ops_accept.zig) 的取池失败路径；取不到即 `Net.close` + `error.OutOfMemory`）。

关键推论：**把 `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 调大于 8192 不会提升上限**。启动脚本 `start_webserver.sh` 设的是 `65536`，真实天花板仍是 **workers × 8192**（8 Worker → 65536 连接，含代理占用）。

```bash
grep -n "WORKER_BUFFER_POOL_SIZE" src/core/worker.zig src/core/worker_ops_init.zig
grep -rn "MAX_CONNS_PER_WORKER" src start_webserver.sh
```

## 3. 多流带来的「等效连接」放大

| 协议 | 单连接并发请求 | 影响 |
|------|----------------|------|
| HTTP/1.1 | 1（Keep-Alive 顺序复用） | 并发数 ≈ 连接数 |
| HTTP/2 | **默认 16**（编译期 `h2_max_streams`，[pipeline/context.zig](../../src/pipeline/context.zig)；运行时可经 `[tuning].h2_max_streams` 下调，上限受 `-Dh2-max-streams`(≤128) 约束） | 连接数需求 ÷ 流上限，但每连接 `RequestContext` 更大（`h2_max_streams` 个流槽） |
| HTTP/3 | `max_concurrent_streams`（默认 **16384**，[core/config.zig](../../src/core/config.zig) 注入 `max_streams_bidi/uni`） | 单 QUIC 连接可开极多流，CPU/内存随流增长；超限由 zlquic 回 `REFUSED_STREAM` |

容量换算时先确定「并发请求数」还是「并发连接数」：H2/H3 客户端下两者相差一个数量级，按连接数规划会严重高估内存。

## 4. 反向代理：2 倍连接 + 额外缓冲

| 参数 | 值 | 来源 |
|------|-----|------|
| 每条桥接连接占用的 conn ctx | **2 个**（下游 + 上游） | [15](15-limitations-roadmap.md) §4.2、[../08_proxy_wiring_design.md](../08_proxy_wiring_design.md) §8 |
| 每 Worker 在途外联槽 | **1024**（`proxy_slot_capacity`，满即 fail-closed 502） | [worker_proxy_types.zig](../../src/core/worker_proxy_types.zig) |
| 请求字节缓存上限 | **128 KiB**（`max_buffered_request`） | [config.zig](../../src/core/config.zig) |
| 建连超时 | **3000 ms**（`connect_timeout_ms`，可配） | config.zig |
| 桥接空闲上限 | **300 s**（`bridge_idle_timeout_ms`，可配） | config.zig |
| 健康检查间隔 / 判死 | 5 s / 连续 `[proxy].unhealthy_after` 次失败（默认 3） | config.zig、[core/health_check.zig](../../src/core/health_check.zig) |

推导（未压测）：一座桥要占 4 个池缓冲（下游 rx/tx + 上游 rx/tx），池 8192 → 理论 **≈2048 座桥/Worker**；但 `conn_map` 门限同为 8192，代理场景应按 **一半**容量规划下游连接。

## 4.1 2026-12-27~31 热路径优化（源码核查）

| 变更 | 行为 |
|------|------|
| TLS 发送滞留（`f189af5`） | 每连接 `tx_pending`（至多一条 record 剩余密文）+ `flushPendingTx`；`WouldBlock` 不再关闭 H2 连接或产生 `drain_incomplete`；`send_ready` 优先冲刷 pending |
| HTTP/2 流索引（`19eaa66`） | 流 ID→槽位开放寻址索引替代线性遍历；HPACK 动态表改环形缓冲（避免插入搬移）；H1 跨 TCP 段半包重驱动 |
| 时钟与缓存（`0d4c80a`） | 忙轮询不再每轮 `clock_gettime`，阻塞等待返回后刷新；`RequestContext.tls_established` 缓存；H2 活跃流判定/空闲槽清理合并；优先级空表快路径；无请求体延迟解析 content-length；鉴权关闭时不调用 `epochSecs()`；AES-GCM 密钥上下文缓存 |
| 调优变量合并（`b89c1cc`） | profile 与 idle 调优变量合并为 `src/core/runtime_tuning.zig` 单实例结构（无配置语义变化） |
| 活跃自旋（`08-configuration`） | `[tuning].active_spin_count` 默认 32（无活跃连接仍 64），热加载生效 |

## 5. `[tuning]` 的真实生效面

**除 `h2_max_streams` 外，其余调优项仅 `ZLWEBSERVER_DRIVER=user`（decoupled 模式）生效**——`applyTuning` 只在 `Net == DecoupledSocketAdapter` 分支内调用（[main_boot.zig](../../src/main_boot.zig)）；`user-direct` 与 `posix` 下这些值不落地。`h2_max_streams` 由 main_boot.zig 直接写入 `server_ctx`，各后端均生效。

| 字段 | 默认 | 作用 |
|------|------|------|
| `control_reap_budget` | 4096 | 单轮事件收割预算 |
| `control_accept_budget` | 2048 | 单轮 accept 批量 |
| `control_outgoing_budget` | 2048 | 单轮待发刷新批量 |
| `control_busy_poll_interval` | 8 | 忙轮询控制面节拍（**高并发建连不上时优先看它**） |
| `reap_batch_size` | 256 | 从 shard 批量拉取事件条数 |
| `adaptive_spin_count` | 64 | 入睡前自旋次数（CPU 空转时下调） |
| `zero_copy_tx` | false | `Net.setZeroCopyTx`；仅 AF_XDP/DPDK 类后端可开，其他构建必须关闭（无该方法则静默忽略） |
| `profile_sample_rate` | 128 | 每 N 请求采一次 `clock_gettime`；0 = 关（高 QPS 建议 0） |
| `h2_max_streams` | 0 | HTTP/2 每连接流槽与 SETTINGS 通告值；0=沿用编译期容量（默认 16），上限受 `-Dh2-max-streams`(≤128) 约束 |
| `shm_magazine_capacity` / `shm_magazine_batch_refill` | 512 / 256 | SHM magazine 容量与批量步长（仅 user/decouple 模式） |

仓库 `zlwebserver.toml` 用的是激进值（reap 8192 / accept 32768 / outgoing 8192 / busy_poll 4 / reap_batch 1024 / profile 0），属于高并发瞬发调优姿态；低负载机型沿用会出现 CPU 空转。

## 6. 性能数字的正确口径

- 本页不复述联调 QPS 数值：权威数据统一见 `zlstack/docs/dual-host-benchmark.md`，脚本在 `zlstack/scripts/bench/http/run_stepped_bench.sh`。
- 该类数字通常是「与 zlstackd 多实例横向扩展、单端口」的联调口径，**不是单机单实例基准**，不可线性外推到 1 实例。
- 本仓不含基准结果文件。
- 本地并发回归零失败只证明正确性，**不等价于生产容量**（[15](15-limitations-roadmap.md) §4.4）。

## 7. 压测入口

| 场景 | 命令 | 说明 |
|------|------|------|
| 单机起测 | `bash run_bench.sh` | 先设 1024 个 2MiB 大页；带 `ZLWEBSERVER_MAX_RUNTIME_SECS` 自杀护栏（默认 3600s） |
| 模块级 AF_XDP | `bash bench_af_xdp.sh --interface <data-iface> --target-ip <sut-ip> [--gen-ip <gen-ip>]` | **双机/参数化**脚本：必须显式指定网卡与 SUT IP；`IFACE` 必须承载 `SUT_IP`，默认路由（管理）网卡默认拒绝（`--force` 不绕过，仅显式 `--allow-management-nic`）；XDP 对象自动发现 `zlstack/bpf/af_xdp/xdp.o` 或 `--xdp-obj`；pin 目录隔离为 `/sys/fs/bpf/zlstack-bench-<pid>`，不触碰生产 `/sys/fs/bpf/zlstack`；结果落 `/tmp/zl_bench_*` |
| TAP vs XDP 对比 | `bash bench_tap_vs_xdp.sh` | 同上双机前提 |
| 代理端到端自检 | `bash scripts/proxy_e2e_check.sh` | 8 项：回源 / 不劫持精确路由 / 502 / 健康检查自愈 / WS 透传 / netem RTT / c=50 / 多上游容灾 |
| 全链路阶梯 | `../zlstack/scripts/bench/http/run_stepped_bench.sh` | 并发阶梯 + 时延分位，跨仓工具链 |
| 通用负载生成 | `../zlbench` | 独立基准项目（协议/场景可配） |

观测提示：`=== DIAGNOSTIC METRICS ===` 与 `[LIFECYCLE_METRICS]` 是 `std.log.info`，在编译期 `.warn` 下**被丢弃**（见 [10](10-observability-operations.md) §1 注）。压测期间请读 `/var/run/{zlstack,zlwebserver}/{metrics,timeout,app_stage}` 或看 `[WORKER_PATH_DIAG]`（warn 级）。

## 8. 调参决策树

| 现象 | 先改 | 别改 |
|------|------|------|
| 高并发只建立部分连接 | `control_busy_poll_interval`、`control_accept_budget`（仅 user 模式） | `max_conns_per_worker`（受 8192 池限制） |
| CPU 100% 但 QPS 低 | 下调 `adaptive_spin_count`、提高 `control_busy_poll_interval` | 加 Worker（先确认没有空转） |
| RSS 随压测持续上涨 | 观察 `malloc_trim` 节拍与活跃连接数；确认连接正常回收 | 调大池容量（固定开销已 66 MiB/Worker） |
| 代理突发全 502 | 降并发、扩上游；`ZWSPROXY_DIAG=1` 看槽池 | 调大 `max_buffered_request`（放大单请求内存） |
| H2 客户端被 `REFUSED_STREAM` | 客户端增加连接数，或按需上调 `[tuning].h2_max_streams`（不超过编译期容量） | 认为 `max_concurrent_streams` 影响 H2（那是 QUIC 侧参数） |
| H3 单连接流数过多导致 CPU 高 | 下调 `max_concurrent_streams` | 认为是 TCP 连接问题（H3 走 QUIC） |

## 9. 容量速算表（按 §1 公式、仓库 toml 的 66 MiB/Worker 估算）

| workers | 基线 RSS（不含连接） | 连接上限（无代理） | 适用 |
|---------|----------------------|--------------------|------|
| 4 | ≈264 MiB | 32768 | 开发/边缘小站 |
| 8（默认） | ≈530 MiB | 65536 | 仓库默认配置 |
| 16 | ≈1.06 GiB | 131072 | 大内存机型；需 ≤ 物理核数 |
| 8 + 代理 | ≈530 MiB + 桥缓冲 | 有效下游 ≈32768（按 2 倍核算） | 网关型用法 |

> 建议 `workers ≤ 物理核数`：每 Worker 独占绑核忙轮询，超订会因亲和冲突退化为 `allowed_cpus=0` 回退路径（[17](17-troubleshooting.md) §4）。

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [08-配置参考](08-configuration.md) ｜ [10-可观测性与运维](10-observability-operations.md) ｜ [15-限制与路线图](15-limitations-roadmap.md) ｜ [17-故障排查手册](17-troubleshooting.md)
