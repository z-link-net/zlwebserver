# 17 — 故障排查手册

状态：CURRENT（2026-12-11 源码核查）

> 读者：值班/运维。按「症状 → 先查什么 → 常见根因 → 处置」组织；日志文案与指标名均来自源码实测。
> 相关：[10-可观测性与运维](10-observability-operations.md)（指标格式）、[08-配置参考](08-configuration.md) §12（配置是否真生效）、[15-限制与路线图](15-limitations-roadmap.md)。

## 1. 排障前置：为什么日志几乎是空的

编译期 `std_options.log_level = .warn`（[main.zig](../../src/main.zig) `std_options`）。**所有 `std.log.info` 被丢弃**，包括：

- `内核态 TCP 网络驱动已监听端口 {}`（posix 后端唯一「监听成功」提示）
- `zlstack config loaded: workers=…` / `decoupled mode: …`
- `applied tuning: reap=… accept=… busy_poll=…`
- `proxy: 已启用 prefix=… nodes=…` / `proxy: 健康检查线程已启动`
- **`=== DIAGNOSTIC METRICS ===` 与 `[LIFECYCLE_METRICS]`**（每秒两块指标，均为 info → 默认完全看不到）

同时 **`std.log.debug` 也被丢弃**，包括 `backpressure: conn_map full`（[worker_ops_accept.zig](../../src/core/worker_ops_accept.zig) 的 backpressure 日志）。默认构建下每秒**唯一可见**的是 `[WORKER_PATH_DIAG]`（warn）与 `ZLWEBSERVER_WATCHDOG|…`（warn）。

因此**启动成功时日志可能完全为空**，这是预期行为，不是卡死。判断存活请用：

```bash
ss -lntp | grep -E ':8080|:8443'
ls /var/run/{zlstack,zlwebserver}/        # metrics / timeout / app_stage
cat /var/run/zlwebserver/metrics | head
```

启动脚本 `start_webserver.sh` 把输出重定向到 `/tmp/zlwebserver_1.log`，且用 `taskset -c 8-15` 限定 CPU。

## 2. 诊断工具箱

| 工具 | 开关/路径 | 用途 |
|------|-----------|------|
| 诊断指标 | 每秒 stderr：`=== DIAGNOSTIC METRICS ===`（**info 级，默认不可见**） | 10 项：活跃连接、建/销速率、队列深度与失败、worker 连接数、rx 包/丢包、poll 分解；需重编日志级别才可见 |
| 生命周期指标 | 每秒 stderr：`[LIFECYCLE_METRICS]`（**info 级，默认不可见**） | accepts/connected/recv/send/responses/closed/errs/close_* 与平均请求数 |
| Worker 路径计数 | 每秒 stderr：`[WORKER_PATH_DIAG]`（warn，**可见**） | 每 Worker 事件/管线各阶段计数，默认构建下唯一每秒输出 |
| proc 快照 | `/var/run/zlstack/{metrics,timeout,app_stage}`（posix 构建为 `/var/run/zlwebserver/`） | 不受日志级别影响，最适合事后取证 |
| 桥接转储 | `ZWSPROXY_DIAG=1` | 每 Worker 每秒打印桥接态连接内部状态 |
| 事件追踪 | 构建 `-Dtrace`（Debug 默认开） | 14 类事件进共享内存环形缓冲 |
| 二进制新鲜度 | `ls -l zig-out/bin/zlwebserver zig-out-posix/bin/zlwebserver` 对比 `git log -1` | **排查前必做**：源码改了但跑的是旧产物时，行为会与文档不一致（如旧构建对 chunked/超限请求是静默断连，新构建回 411/413） |
| 自杀护栏 | `ZLWEBSERVER_MAX_RUNTIME_SECS=<n>` | 压测防泄漏，到时退出 |
| 绑定延迟 | `ZLWEBSERVER_BIND_DELAY_MS=<n>` | 留出 `strace` 附加窗口 |

## 3. 启动与监听

| 症状 | 首查 | 常见根因与处置 |
|------|------|----------------|
| 进程存活但端口无监听 | 日志 `main: listenOnAllShards failed port=… err=…` | 端口被占用 / 无 CAP_NET_BIND(低端口) / zlstack 守护未就绪；换端口或先起 zlstackd |
| 一启动即退出 | `main: spawn Worker {} failed`、`[WORKER_INIT] Worker {} initWithProvider failed` | 内存不足（每 Worker 预分配 64MB 缓冲池）/ CPU 亲和掩码为空 |
| 启动即退出，日志：`issueIpcCommand: received EOF` → `ZLCORE_SESSION_LOST` → `[WORKER_INIT] Worker 0 initWithProvider failed: error.Eof` | 是否带 `-Dhttp3` 且 **未起 zlstackd** | 实测：H3 构建的 QUIC 传输经 zlcore `QuicTransportProvider`（UDS）获取，控制面不可达即 Worker 初始化失败（[worker_ops_init.zig](../../src/core/worker_ops_init.zig) 的 `initWithProvider` 失败路径）。先起 zlstackd，或用 `-Dhttp3=false` 重编 |
| posix 后端启动后客户端连不上 | `Net.initRuntime failed` | 内核栈驱动初始化失败；确认 `ZLWEBSERVER_DRIVER=posix` |
| 想确认实际生效配置 | 见 [08](08-configuration.md) §12 | 多个字段是死配置，改 TOML 不生效 |
| 配置路径不对 | 命令行/环境变量优先级 | `-c/--config` → `-d/--config-dir` → `ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → `./zlwebserver.toml`；相对路径以**工作目录**为准，不是二进制所在目录 |

## 4. 连接与调度

| 症状 | 首查 | 根因与处置 |
|------|------|------------|
| 高并发只建立部分连接（如 1000 并发只到 ~504） | `control_busy_poll_interval`；`/var/run/…/metrics` 的 active / `[WORKER_PATH_DIAG]` 的 accept_ready | 事件密集时 `waitOn` 不被调用导致 accept_ready 饿死（P0-PERF 已修）；确认未被回退为 0/过大 |
| 新连接被丢弃 | `[Worker N] task_queue push failed, dropping conn=`（warn） | 目标任务队列满；增大 Worker 数或降低 accept 预算 |
| 达到上限后拒绝新连接 | `backpressure: conn_map full (n/8192)` 是 **debug 级、默认不可见** | 上限实际为 **8192/Worker**（池容量）；env `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 调小有效、调大无效，详见 [18](18-performance-capacity.md) §2 |
| 绑核告警 | `setAffinity: … allowed_cpus=0 fallback_total_cpus=…` | 进程 affinity 与 workers 数不匹配；用 `taskset` 放宽掩码 |
| 线程数多于 CPU | 启动日志（info，默认不可见） | `workers` 建议 ≤ 物理核数；解耦模式下 Worker 数可与 shard 数不同 |
| CPU 100% 但不处理请求 | `backend_poll_time_breakdown` | 忙轮询空转；调整 `adaptive_spin_count`（默认 64，仅 decouple 模式生效） |

## 5. 反向代理

| 症状 | 日志/工具 | 根因与处置 |
|------|-----------|------------|
| 全部 502 | `ZWSPROXY_DIAG=1` + `Proxy: 建桥失败 conn=…` | 上游不可达、DNS/端口错、上游拒连 |
| 突发全 502 | `Proxy: connect 槽池已满(N)，fail-closed` | 并发外联超 `proxy_slot_capacity`（64）；降低并发或扩容 |
| 502 且日志提示负载 | `Proxy: 请求负载缺失或超限 (len=…)` | 请求体超 `max_buffered_request`（131072B）→ fail-closed |
| 502 但上游正常 | 启动日志 `Proxy: 后端缺少 connectAsync` | 当前后端无异步建连能力（不可用 `user-direct` 跑代理），换 `user`/`posix` |
| 部分节点持续 502 | `Proxy: upstream x:y marked unhealthy (fail_count=n)` | 健康检查判死；查该上游探测（TCP/UDP/UDS 走同步 connect，`h3://` 走 HTTP/3 `HEAD /` 探活；间隔 5s，失败次数由 `[proxy].unhealthy_after` 控制，默认 3） |
| 单个请求卡住后 502 | `Proxy: 连接节点 idx=… 超时，宣告放弃` | 上游握手超 `connect_timeout_ms`（默认 3000ms） |
| 桥接态请求挂起 | `Proxy: 连接节点 idx=… 超时`、`handleConnectedCompletion failed` | 非阻塞 connect 就绪探测依赖 `poll(POLLOUT)`；posix 后端需 `rearm` 正常 |
| 想确认桥是否真的双向通 | `ZWSPROXY_DIAG=1` 输出 + proc `metrics` 的 rx/tx 增长 | 桥接流量不经过 HTTP 管线，只有字节计数 |
| H2/H3 请求一律 502 | — | **设计如此**：H2/H3 不建桥（[15](15-limitations-roadmap.md) §3） |

## 6. 协议相关

| 症状 | 日志/现象 | 处置 |
|------|-----------|------|
| H2 客户端立即断开 | `InvalidH2Preface conn=… rx_len=… bytes=…` | 客户端未发 PREFACE；明文必须 prior knowledge，不支持 h2c Upgrade |
| H2 偶发 `REFUSED_STREAM` | 客户端计数 | 单连接仅 16 并发流；提高客户端连接数或降低并发流需求 |
| H2 连接被 GOAWAY(COMPRESSION_ERROR) | `HPACK decode failed conn=… stream=…` | 客户端 HPACK 块损坏；服务端 fail-closed |
| TLS 握手失败 | `[TLS_DBG] TLS 握手失败 conn=…`、`TLS 验证 Client Finished 失败` | 证书/私钥不匹配、客户端 TLS 版本过低（服务端仅 1.3）、SNI 不受理 |
| TLS 数据解密失败 | `TLS 解密失败 conn=…`、`TLS decryptRecord 失败 conn=… seq=…` | 记录层分片或密钥序错；优先检查是否回退了 P1-fix 记录分片 |
| 大 HTTPS 响应截断 | 响应在 16KB 边界截断 | 记录分片路径被回退；确认 `encryptAndSend` 按 16384B 分片（[06](06-protocols.md) §4.2） |
| 请求体上传被拒 | 411（非 chunked/重复 `Transfer-Encoding`）/ 400（TE+CL、CL 冲突、obs-fold、chunk 语法错误） | 精确 `chunked` 已支持；注意 2026-10 之前的旧构建是**静默断连无响应** |
| 头部过大被拒 | 413 | 头部超 16KB |
| H3 不通 | `curl --http3` 失败 | 编译未带 `-Dhttp3`、QUIC 端口/防火墙、Alt-Svc 通告端口与实际不一致 |

## 7. 安全策略（403 / 429）

| 症状 | 首查 | 说明 |
|------|------|------|
| 客户端全部 403 | `[firewall] blacklist` 是否误配 | 命中即 `403 forbidden` + 关连接 |
| zlstack 后端防火墙不生效 | 启动日志 info（默认不可见） | 一期对端 IP 不可得 → **一律放行**，这是设计行为；需 IP 维度请用 posix 后端 |
| 正常流量被 429 | `[guard].rate/burst/per_ip_rate` | 令牌桶默认关；`burst=0` 取 `rate`，`per_ip_*=0` 关 per-IP |
| 误杀想快速恢复 | SIGHUP 热加载 | 改 `[guard]`/`[firewall]` 后 `kill -HUP` 生效（**无需重启**） |
| H2/H3 看到 403/429 | — | 帧内状态码，`forbidden` / `rate limited`；不是 H1 明文 |

## 8. 静态文件

| 症状 | 首查 | 处置 |
|------|------|------|
| 文件存在但 404 | `static_root`（默认 `www`，相对工作目录） | 用绝对路径或确认启动 cwd；空串会**禁用**静态回退 |
| `/../` 或含 `..` 路径 404 | — | 路径遍历防护，预期行为 |
| 带查询串 404 | — | 查询串会被剥离后才查文件；若仍 404 说明文件确实不存在 |
| 返回 octet-stream | — | 仅 `.html/.css/.js` 有 MIME，其他一律 octet-stream |
| 静态响应没有 Alt-Svc / ETag 缺失 | — | 静态路径与路由模板不同；见 [16](16-http-api-reference.md) §3.4 |
| H2/H3 下载大文件内存涨 | — | 静态回退已改为 mmap `FileMeta` + `body_stable` 借用切片分片写回；若开启 `static_runtime_compress` 且运行期编码命中，压缩结果落每线程 4 槽有界 LRU（最坏约 1 MiB/线程） |

## 9. 配置与热加载

| 症状 | 首查 | 处置 |
|------|------|------|
| 改了 TOML 没变化 | [08](08-configuration.md) §12 有效性表 | 检查字段是否实际消费；`max_conns_per_worker` 受环境变量、worker 容量和缓冲池上限约束 |
| SIGHUP 后仍用旧值 | 热加载矩阵 | 仅 `[guard]`、`[firewall]`、`max_body_bytes` 热更；其余重启 |
| 环境变量没生效 | 应用时机 | env 只在初始加载应用，SIGHUP 不重放 |
| SIGHUP 后崩溃/异常 | `[CONFIG] 热加载失败` | 解析失败会保留旧配置；检查 TOML 语法与段名 |
| 键名拼错无报错 | 解析器行为 | 未知键会告警并累计 `config.unknown_key_warnings`，但加载继续；以 proc/metrics 与行为验证实际值 |
| 行为与文档/源码不一致 | 跑的是哪个二进制 | `zig-out/bin`（zlstack 构建）与 `zig-out-posix/bin`（posix 构建）可同时存在且时间不同；先 `ls -l` + `git log -1` 对齐版本，再 `zig build` 重建 |
| 本地冒烟起不来（无 zlstackd） | 用哪个产物 | 用 posix 产物：`ZLWEBSERVER_DRIVER=posix ./zig-out-posix/bin/zlwebserver`；zlstack+H3 产物必须有控制面（§3） |

## 10. 关停、内存与看门狗

| 症状 | 首查 | 处置 |
|------|------|------|
| 关停卡住 | `ZLWEBSERVER_DRAIN_TIMEOUT_SECS`（默认 5s） | 有长连接时等待排空；超时强关；再发一次信号立即退出 |
| 关停后统计丢失 | 是否走 `w.deinit()` | P1-fix 路径；若回归会出现 rc≠0 |
| RSS 持续增长 | `malloc_trim` 节拍（每 5 个报告周期）；连接池上限 | 确认 `MAX_CONNS_PER_SHARD` 未被改回 131072 |
| `WATCHDOG\|streak=…` 刷屏 | 判据是否含 `rx/tx` 字节推进 | 桥接流量不经 HTTP 管线，只看 total/active 会误报；源码已含字节维度，勿回退 |
| 进程被外部杀死 | `ZLWEBSERVER_MAX_RUNTIME_SECS` | 压测护栏非 0 时会定时退出 |

## 11. 日志关键字速查

| 关键字 | 含义 |
|--------|------|
| `listenOnAllShards failed` | 监听失败（端口/权限/驱动） |
| `InvalidH2Preface` | 明文 H2 客户端未发前体 |
| `HPACK decode failed` | 头部压缩块损坏，连接将被 GOAWAY |
| `TLS 握手失败` / `TLS 解密失败` | 握手/记录层错误 |
| `Pipeline 错误 conn=… state=…` | 状态机内错误，带状态名（14 态） |
| `backpressure: conn_map full` | 连接数达上限；**debug 级，默认不可见**，请改用 proc `metrics` 的 active_connections 判断 |
| `task_queue push failed` | 跨 Worker 投递失败，连接被丢 |
| `Proxy: 建桥失败` / `槽池已满` / `负载缺失或超限` | 代理三类失败 |
| `marked unhealthy` | 上游被健康检查判死 |
| `[CONFIG] 热加载失败` | SIGHUP reload 失败，保留旧配置 |
| `[WORKER_PATH_DIAG]` | 每 Worker 事件路径计数（warn 级，可见） |

## 12. 上报问题建议附带

1. `uname -a`、Zig 版本、构建选项（`-Denable-zlstack` / `-Dhttp3`）。
2. `zlwebserver.toml` 全文 + 所有 `ZLWEBSERVER_*` 环境变量。
3. `/var/run/{zlstack,zlwebserver}/{metrics,timeout,app_stage}` 三个文件。
4. 至少 60 秒的 stderr（默认只有 warn/err 与 `[WORKER_PATH_DIAG]`；若需指标块，请另附 proc 文件或说明重编日志级别后的输出）。
5. 复现命令与客户端类型（curl/浏览器/压测器）；代理问题附 `ZWSPROXY_DIAG=1` 输出。

## 相关页面

[Home](Home.md) ｜ [10-可观测性与运维](10-observability-operations.md) ｜ [08-配置参考](08-configuration.md) ｜ [15-限制与路线图](15-limitations-roadmap.md)
