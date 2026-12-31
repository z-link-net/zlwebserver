# 10 — 可观测性与运维

状态：CURRENT（2026-12-11 源码核查）

> 核对源：[filter/metrics.zig](../../src/filter/metrics.zig)、[observability/](../../src/observability/)、[core/trace.zig](../../src/core/trace.zig)、[main_lifecycle.zig](../../src/main_lifecycle.zig)。

## 1. 每秒自报告（定时器线程）

> ⚠️ **可见性前置说明**：`=== DIAGNOSTIC METRICS ===`（[metrics.zig](../../src/filter/metrics.zig) `logDiagnosticMetrics`）与 `[LIFECYCLE_METRICS]`（`logLifecycleMetrics`）都走 `std.log.info`，在编译期 `std_options.log_level = .warn`（main.zig `std_options`）下**被整段消除**。
> 默认构建中每秒**唯一可见**的是 `[WORKER_PATH_DIAG]`（`std.log.warn`，`logWorkerPathDiag`）与停滞时的 `ZLWEBSERVER_WATCHDOG|…`（warn）。
> 因此：需要这两块指标 → 改日志级别重编；线上取证 → 直接读下文的 proc 文件（写文件不受日志级别影响，[metrics.zig](../../src/filter/metrics.zig) `writeProcFile` 注释即为此设计）。

main 启动 detach 线程，每 1s 依次执行（main_lifecycle.zig `spawnTimerThread`）：

1. `MetricsFilter.logReport()`（[filter/metrics.zig](../../src/filter/metrics.zig) `logReport`）输出两级指标：

   **`=== DIAGNOSTIC METRICS ===`** 共 10 项编号指标（`logDiagnosticMetrics` 实测）：
   `1. active_connections`、`2. connection_create_rate`、`3. connection_destroy_rate`、`4. task_queue_depth`（含每 worker 分解 `w{i}={n}`）、`5. task_queue_enqueue_fail`、`6. worker_connections`、`7. worker_queue_depth`、`8. rx_packets`、`9. rx_drops`、`10. backend_poll_time_breakdown`（8–10 与 poll 分解取自 zlstack `socket.getXdpDebugInfo()` 的 `AfDebugInfo`，仅 zlstack 后端可得）。

   **`[LIFECYCLE_METRICS]`** 单行生命周期计数（`logLifecycleMetrics`）：`accepts / connected / recv_ready / send_ready / pipeline_steps / send_attempts / send_wouldblock / responses / response_single_send / response_partial_send / closed / errs / closes / close_completion_closed / close_pipeline / close_timeout / close_error / avg_requests_per_conn` + `APP_PIPELINE[rx parse_ok hbegin hend enq txpush]`。

   > 注 1：早期文档中 `[METRICS] 活跃连接: …` 行为简化示意，当前代码输出为上述两种格式。
   > 注 2：上面两种格式均为 info 级，默认构建看不到；详见本节开头的可见性说明。

2. 写 proc 文件（目录解析优先级：`[metrics].proc_dir` > `ZLWEBSERVER_RUN_DIR` > 按后端默认，zlstack 构建 `/var/run/zlstack`、posix 构建 `/var/run/zlwebserver`，见 [main_lifecycle.zig](../../src/main_lifecycle.zig) `resolveRunDir`）：
   - `metrics`：`active_connections / total_requests / rx_bytes / tx_bytes` 等快照（metrics.zig writeProcFile，覆盖写）；
   - `timeout`：超时清理线程扫描统计（扫描次数/连接数/关闭数/耗时，[timeout_export.zig](../../src/observability/timeout_export.zig)；底层 `shared_state.recordTimeoutScan` 以 seqlock 成组发布，导出读取经过序号校验，重试耗尽记兜底计数）；
   - `app_stage`：Pipeline 四阶段（parse → handler → response_build → send_prepare）调用次数与总耗时（[path_stage_export.zig](../../src/observability/path_stage_export.zig)，8 个原子计数器，受 `profile_sample_rate` 采样门控；读取经 seqlock 序号校验，calls/ns 不会撕裂，重试耗尽则记一次兜底计数）。
   - 两个导出文件均以 `O_NOFOLLOW | O_NONBLOCK` 打开：拒绝末组件符号链接；目标若被替换为 FIFO，无读者时立即 ENXIO 返回，不阻塞 1s 导出线程。

3. 每 5 个节拍调用 `malloc_trim(0)` 归还堆页（抑制 RSS 增长）。

## 2. Watchdog 停滞检测（主循环）

`shouldMarkServerNoProgress`（main_lifecycle.zig）+ 100ms 节拍：`active>0` 且 `total_requests / active_conns / rx_bytes / tx_bytes` 四计数全部不变才判停滞——**桥接流量不经管线，必须同时观察字节推进**，否则正常代理吞吐会被误报。连续 20 拍（≈2s）触发告警，限频每秒一条：

```
ZLWEBSERVER_WATCHDOG|streak={d}|active={d}|total={d}|rx={d}|tx={d}
```

## 3. 事件追踪（trace.zig）

[core/trace.zig](../../src/core/trace.zig) 为应用层追踪门面（解除对 zlstack 内部 observability.trace 的反向依赖，遵守模块边界），`initShm()` 挂接共享内存环形缓冲；`EventType` 14 个事件类别实测：`rx_packet, dispatch, queue_push, queue_pop, conn_accept, conn_close, conn_error, http_begin, http_end, tx_push, tx_send, tx_agg_push, tx_agg_pop, wakeup`。构建门控：`-Dtrace`（默认 Debug 开启）。

## 4. 诊断开关与日志纪律

- 全局日志级别编译期 `.warn`（main.zig `std_options`）：P0-fix 曾为 `.debug` 时每请求同步 stderr 写严重拖 QPS；P1-fix 曾改 `.err` 导致排空超时、backpressure 丢弃、task_queue 满、节点不健康、绑核告警等关键运维信号全被消除，最终定 `.warn` 保留 warn/err。
- `ZWSPROXY_DIAG=1`：Worker 每秒转储桥接态连接内部状态（只读本 worker `conn_map`，worker_quic.zig `maybeDumpProxyDiag` 触发，worker.zig 保留 `dumpProxyDiag` 薄转发）。
- 代理诊断日志使用 `log.err` 级别以便在 `.warn` 纪律下仍可见（见 worker_ops_proxy.zig）。

## 5. 信号与生命周期操作

| 操作 | 方法 | 行为 |
|------|------|------|
| 优雅停机 | `kill -TERM/-INT <pid>` | 进入排空，等待 `active_conns=0`；超时 `ZLWEBSERVER_DRAIN_TIMEOUT_SECS`（默认 5s）强关；期间每秒报告进度 |
| 强制停机 | 二次信号 | 立即清所有 Worker running 标志退出 |
| 配置热加载 | `kill -HUP <pid>` | 主循环安全执行 reload，重放 guard/firewall/max_body_bytes（其余需重启，矩阵见 [08-配置参考](08-configuration.md) §11） |
| 滚动升级接管 | `ZLWEBSERVER_HANDOFF_OLD_PID=<old>` | 新进程 `handoffTakeover` 迁移旧进程连接（zlstack 后端） |
| 定时自杀护栏 | `ZLWEBSERVER_MAX_RUNTIME_SECS=<n>` | 压测防泄漏，到时走退出路径 |

## 6. 共享状态与统计聚合

[core/shared_state.zig](../../src/core/shared_state.zig)：`global_state = zlcore.utils.shared_state.GenericGlobalState(anyopaque)` 单例，字段全 `std.atomic.Value` 无锁并发；承载 `workers` 指针数组、`draining`、`active_conns / total_requests / rx_bytes / tx_bytes` 等。Worker 侧 `LocalStats` 线程本地累加、定期批量汇总，降低原子竞争（worker.zig 字段注释）。

## 7. 运维脚本入口

| 场景 | 命令 |
|------|------|
| 生产启动（zlstack/AF_XDP） | `bash start_webserver.sh`（内嵌绝对路径；启停细节亦见 `zlstack/scripts/ops/start_af_xdp.sh`） |
| 本地快速起测 | `bash run_bench.sh`（设大页 + 单实例） |
| 代理端到端自检 | `bash scripts/proxy_e2e_check.sh`（回源/精确路由不劫持/502/健康检查自愈/WS 透传/netem RTT/c=50 并发/多上游容灾，8 项） |
| 模块基准 | `bash bench_af_xdp.sh --interface <data-iface> --target-ip <sut-ip>`（隔离 pin 目录；默认路由网卡默认拒绝）/ `bash bench_tap_vs_xdp.sh` |
| 阶梯压测（全链路） | `../zlstack/scripts/bench/http/run_stepped_bench.sh` |

## 8. 故障排查速查

| 症状 | 首查 |
|------|------|
| 高并发只建部分连接 | busy 控制面节拍 `control_busy_poll_interval`（P0-PERF 活锁修复项）；`task_queue_enqueue_fail` 计数 |
| RSS 持续增长 | 确认 `malloc_trim` 节拍生效；decouple `MAX_CONNS_PER_SHARD` 是否被改回 131072（P3-MEM 教训） |
| 大 HTTPS 响应截断 | TLS 记录分片路径（[06](06-protocols.md) §4.2 P1-fix） |
| 代理 502 | `ZWSPROXY_DIAG=1` 转储 + proc `metrics` 的 active_connections + 健康检查日志（`[LIFECYCLE_METRICS]` 默认不可见） |
| WATCHDOG 刷屏 | 判定函数是否含字节推进维度（§2）；桥接流量属正常推进 |
| 关停泄漏/统计丢失 | 确认走了 `w.deinit()` 路径（P1-fix，main_lifecycle.zig `shutdownWorkers`） |

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [11-测试与验证指南](11-testing-validation.md) ｜ [17-故障排查手册](17-troubleshooting.md) ｜ [20-安全加固基线](20-security-hardening.md)
