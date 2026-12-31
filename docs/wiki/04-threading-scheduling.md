# 04 — 线程模型与调度

> 核对源：[../../src/main_lifecycle.zig](../../src/main_lifecycle.zig)（336 行）、[core/worker.zig](../../src/core/worker.zig)（616 行）及 worker_ops_* / worker_dispatch / worker_wait / worker_quic 拆分模块、[core/decouple*.zig](../../src/core/)。

## 1. 进程线程布局

| 线程 | 数量 | 职责 |
|------|------|------|
| 主线程 | 1 | 加载配置、接线各全局模块、spawn Worker、监听端口、主循环（信号标志处理 / 热加载 / watchdog / 排空） |
| Worker 线程 | `cfg.workers`（zlstack 直连模式下取 `socket.getWorkersCount()`） | 绑核事件循环，独占管理本线程连接/缓冲/队列 |
| 定时器线程 | 1（detach） | 每 1s：`MetricsFilter.logReport()`、写 proc 文件、每 5 次 `malloc_trim(0)`（main_lifecycle.zig `spawnTimerThread`） |
| 健康检查线程 | 0/1 | `proxy.enabled` 且有上游节点时启动 `HealthChecker(Net)`，低频同步探测，不触碰数据面（main_boot.zig `startHealthChecker`） |
| TLS 引擎 | — | [protocol/tls/tls_engine.zig](../../src/protocol/tls/tls_engine.zig) 内部 `NUM_SHARDS = 64` 分片结构（TlsShard），由 Worker 路径调用 |

## 2. main 启动序列（mainWithNet，main_lifecycle.zig）

1. `trace.initShm()` 初始化追踪共享内存。
2. `ConfigManager.init(cfg_path)` 加载 TOML（路径优先 `-c/--config` → `-d/--config-dir` → `ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → `zlwebserver.toml`）。
3. `applyEnvOverrides(cfg)`：环境变量覆盖 port/tls.port/enable_http3/quic_port/max_concurrent_streams/worker_capacity/max_conns_per_worker/workers/zero_copy_tx/spin_count。
4. 静态服务接线：`setStaticRoot` + `initFileCache` + `preloadRoot()`（递归 mmap 预热，限量防地址空间膨胀）。
5. 安全接线：`guard.forContext(ctx).configure(...)`（含 per-IP）、`firewall.forContext(ctx).configure(...)`（默认进程级实例；ServerInstance 可注入独立实例）。
6. 参数接线：`parser_gen.max_body_bytes`、`router_gen.setAltSvcPort(quic_port)`、Http3Adapter Alt-Svc、`configureProxy/setParams`、上游快照（拷贝进静态池，规避 reload 悬垂；V1 决策 upstreams 不支持热加载）。
7. `Net.setZeroCopyTx`（若后端支持）、后端 `Net.initRuntime()`。
8. decoupled 模式下 `decouple.applyTuning(cfg.tuning)`（7 项节拍写入 decouple_state 全局）并 `DecoupledSocketAdapter.globalInit`。
9. spawn Worker ×N → `publishWorkers` 挂到 `shared.global_state` → 绑定 `metrics.worker_stats_fn`。
10. TLS 引擎 setup（`tls.enabled` 时加载证书/密钥/端口/套件）。
11. 监听：有 `listenOnAllShards` 的后端按分片监听（含 TLS 端口），并处理 `ZLWEBSERVER_HANDOFF_OLD_PID` 连接接管；否则回退 `Net.listen`。
12. 进入主循环（100ms 节拍）：SIGHUP 热加载 → 运行时长上限 → 排空阶段 → watchdog 停滞判定。

## 3. 信号与优雅关闭

- **SIGINT / SIGTERM**：首次进入排空（`g_draining` + `global_state.draining` 置位），主循环等待 `active_conns` 归零；超时 `ZLWEBSERVER_DRAIN_TIMEOUT_SECS`（默认 5s）强制退出；二次信号立即停所有 Worker（main_lifecycle.zig `sigHandler`）。
- **SIGHUP**：仅置原子标志 `g_reload_requested`（async-signal-safe），实际 reload 在主循环执行（P0-fix，避免信号上下文 malloc/IO 死锁）。
- 退出序列：`health.requestStop()` → 停 Worker running 标志 → join 全部线程 → 逐个 `w.deinit()`（刷线程本地统计 + 回收资源，P1-fix 前会泄漏）→ decoupled `globalDeinit`。

## 4. Worker 事件循环（worker.zig `run`）

每轮（`loop_iter` 计拍）：

1. `drain_task_queue(now)`：处理跨 Worker 移交（MPSC，接收新连接 u64 id）。
2. `event_loop.reapBatch(&ev_batch)`：批量收割底层事件（批存储移出热循环，Debug 下避免 512 事件数组的栈 memset）。
3. `drainUdpPackets()`：QUIC 数据报排空（`udp_pending` 原子标志门控，避免非 HTTP/3 时空轮询 16 个 SHM sub-ring）。
4. `handle_event_batch`：按事件类型分发 accept_ready / recv_ready / send_ready / connected / closed / err。事件到达但 `ctx` 不在本 Worker `conn_map` 时，先 `drain_task_queue` 重试一次（覆盖跨 Worker 移交窗口，`drain_task_queue` 重试一次）；仍缺失时 `send_ready` 直接丢弃（完成事件可丢），其余类型计 `conn_map_miss` 后关闭并 warn。
5. busy 分支每 `control_busy_poll_interval` 轮调一次非阻塞 wait 驱动控制面 accept（P0-PERF 修复：事件密集时 waitOn 从不执行导致新连接建不了的活锁）。
6. `serviceProxyConnects(now)`：推进异步建桥 pending 清单（P2 机制）。
7. `flushSendQueue()`：批量刷新发送队列（1024 容量 scratch 批）。
8. 定期 `cleanupTimeouts`：由 4 层分级时间轮（`zlcore.timer_wheel.TimerWheel`，256 槽/层）驱动连接超时；热循环内清理调用节拍由 `[tuning].tcp_cleanup_interval_ms` 决定（默认 10ms，`cleanupTcpIfDue`）。历史 `cleanup_interval_ns` 字段已移除，见 §5 注。

时间戳优化：`now` 每 128 轮才刷新一次（perf 实测 `clock_gettime` 曾占 Worker.run ~19% CPU）。

## 5. Worker 资源结构（worker.zig `Worker(Net)` 字段实测）

| 资源 | 类型/容量 | 说明 |
|------|-----------|------|
| `tcp_pool` | `TcpConnPool(RequestContext)` | zlcore 泛型连接池 |
| `rx_pool` / `tx_pool` | `BufferPool(4096, WORKER_BUFFER_POOL_SIZE)`，`WORKER_BUFFER_POOL_SIZE = 8192` | mmap 大块连续内存，优先 Hugepages，LIFO 无锁空闲栈 |
| `task_queue` | `MpscQueue(u64)` | 多生产单消费，跨 Worker 移交 |
| `send_queue` | `SpscRing(u64, 8192)` | 线程本地批量 flush |
| `udp_peer_ring` | `MpscQueue(UdpDatagramView)` | QUIC 数据报 Worker 间对等派发 |
| `conn_map` | `AutoHashMap(u64, *RequestContext)` | 连接 ID → 上下文 |
| `timer_wheel` | zlcore 4 层时间轮 | O(1) 级联超时 |
| `proxy_slots` / `proxy_pending` | `[proxy_slot_capacity]` 数组 | 外联槽池 + pending 清单，worker 独占无锁 |
| `local_stats` / `path_diag` | `LocalStats` / `WorkerPathDiag` | 线程本地计数，定期批量汇总到 global_state，降低原子竞争 |

超时默认（[worker_ops_init.zig](../../src/core/worker_ops_init.zig)）：`idle_timeout` 取 `keepalive.idle_timeout_secs`（env `ZLWEBSERVER_IDLE_TIMEOUT_SECS`）、`keepalive_timeout` 同源（env `ZLWEBSERVER_KEEPALIVE_TIMEOUT_SECS`）、`keepalive_max_requests`（env `ZLWEBSERVER_KEEPALIVE_MAX_REQUESTS`）、`max_conns_per_worker` 取配置（env `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 优先）、worker 容量和 `WORKER_BUFFER_POOL_SIZE` 中的最小值。另：历史 env `ZLWEBSERVER_CLEANUP_INTERVAL_SECS` 已废弃，设置时仅在启动告警一次；超时清理节拍由 `[tuning].tcp_cleanup_interval_ms` / `quic_cleanup_interval_ms`（env `ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS` / `ZLWEBSERVER_QUIC_CLEANUP_INTERVAL_MS`）驱动，默认 10ms / 1ms（`cleanupTcpIfDue`，时间轮/到期堆判定）。

## 6. CPU 亲和性

[worker_ops_lifecycle.zig](../../src/core/worker_ops_lifecycle.zig) `setAffinity`：先 `sched_getaffinity` 读取进程可用 CPU 掩码（兼容未设置 affinity 的旧启动方式与 `ZLWEBSERVER_TOTAL_CPUS` 显式指定），再 `zlcore.utils.cpu_affinity.pinThreadToCore` 将 Worker 钉到目标核。启动期还有 NUMA 节点探测（`detectWorkerNumaNode`，worker_ops_init）。

## 7. 新连接归属与跨 Worker 移交

[core/accept_dispatch.zig](../../src/core/accept_dispatch.zig)（Phase 1 自 worker.zig 外提）：

- `targetWorkerForAcceptedConn` / `...WithNet`：判定 accept 连接应归属的 worker（decouple owner 或按事件队列投影；[main_test.zig](../../src/main_test.zig) 的 accept 归属用例固化了 zlstack 模式恒 0、posix 模式按 id 散列的行为）。
- accept 闩锁分桶：消 user-direct 模式 acceptBatch 活锁，避免不同 listener 互相串行化。
- `advanceEventLoopIfHot`：事件密集（热轮）下的循环推进策略。
- `TimedConn` + `timeoutLessThan`：P2-2 超时最小堆元素与比较器。

## 8. 解耦适配器（decoupled 模式）

`ZLWEBSERVER_DRIVER=user` 时 Net = [DecoupledSocketAdapter](../../src/core/decouple_adapter.zig)：

- 目的：zlwebserver Worker 线程数与 zlstack 网络分片/队列数解耦（`MAX_WORKERS=128`、`MAX_SHARDS=64`）。
- 原语层 [decouple_queues.zig](../../src/core/decouple_queues.zig)：`LockFreeRingBuffer` / `MutexRingBuffer`、`HandoffEvent` / `ConnectRequest` / `WriteRequest` / `OutgoingBuffer` / `ConnRoute` 消息类型。
- 状态层 [decouple_state.zig](../../src/core/decouple_state.zig)：全局路由/事件表；`MAX_CONNS_PER_SHARD` 由 131072 降至 65536（P3-MEM 修复：原值 8 shard × 3 数组预分配 18MB 虚拟空间，初始化全量 page-in 后 1 小时 RSS 增至 26GB+）。
- 路由层 [decouple_route.zig](../../src/core/decouple_route.zig)：ConnRoute/listener 队列懒创建、owner 映射、拆除。
- 事件层 [decouple_events.zig](../../src/core/decouple_events.zig)：incoming 事件推送、睡眠 Worker 唤醒、pending-owner 延迟路由。

## 9. 调优节拍一览（[tuning] 段 → applyTuning / Net 层）

| 参数 | 默认 | 代码默认 vs 仓库.toml |
|------|------|------------------------|
| control_reap_budget | 4096 | toml 8192 |
| control_accept_budget | 2048 | toml 32768（支持 50k+ 瞬发） |
| control_outgoing_budget | 2048 | toml 8192 |
| control_busy_poll_interval | 8 | toml 4 |
| profile_sample_rate | 128 | toml 0（禁用采样） |
| zero_copy_tx | true | true（非 AF_XDP/DPDK 需关闭） |
| reap_batch_size | 256 | toml 1024 |
| adaptive_spin_count | 64 | 64（decouple adapter dispatch 自旋上限） |
| active_spin_count | 32 | 32（活跃 TCP 连接下 worker 陷入内核睡眠前自旋轮次上限；无活跃连接固定 64） |

## 相关页面

[Home](Home.md) ｜ [05-请求流水线](05-request-pipeline.md) ｜ [08-配置参考](08-configuration.md)
