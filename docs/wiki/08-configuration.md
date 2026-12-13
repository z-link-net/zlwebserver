# 08 — 配置参考

状态：CURRENT（2026-12-11 源码核查）

> 核对源：[core/config.zig](../../src/core/config.zig)、[core/config_types.zig](../../src/core/config_types.zig)、[core/config_parse.zig](../../src/core/config_parse.zig)、[../../zlwebserver.toml](../../zlwebserver.toml)、[../../src/main.zig](../../src/main.zig) `applyEnvOverrides`。

## 1. 配置文件加载

- 路径优先级：`-c/--config <file>` → `-d/--config-dir <dir>`（即 `<dir>/zlwebserver.toml`）→ `ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → `zlwebserver.toml`（工作目录）。
- 格式为**简化 TOML 行解析器**（非通用 TOML 库）：支持 `#` 注释、`[section]` 分段、`key = value`；值侧引号与行内 `#` 注释被剥离；`[[upstreams]]` 以段名匹配处理。
- 读取健壮性（P2-fix 实测）：绝对路径循环读至 EOF、相对路径上限 1MB（旧实现单次 4096B 读会静默截断大文件）。
- 未知键（顶层或段内）**告警后继续加载**：计数累加到 `config.unknown_key_warnings`（原子变量），已知键仍照常生效；便于发现拼写错误而不中断启动。

## 2. 顶层字段（Config，代码默认值实测）

`Config` 顶层共 **22 个字段**（含 `upstreams`、`allocator`、`owned_strings` 三个非 TOML 键）。下表列出可配置项：

| 键 | 类型 | 代码默认 | 仓库.toml | 说明 |
|----|------|----------|-----------|------|
| `port` | u16 | 8080 | 8080 | HTTP 监听端口 |
| `workers` | u16 | 1 | 8 | Worker 线程数（已支持动态指定，与 zlcore runtime 严格同步拓扑） |
| `static_root` | string | `"www"` | `"www"` | 静态根；空串禁用静态回退 |
| `enable_http3` | bool | false | 注释（false） | HTTP/3 总开关：需 `-Dhttp3=true` 构建；控制 QUIC 引擎装配与 Alt-Svc 通告；强制要求 TLS 1.3，未开启 TLS 时启动阻断 |
| `quic_engine` / `quic_engine_type` | string | native | — | QUIC 引擎：`native`（默认，纯 Zig）或 `hybrid`（链接 ngtcp2） |
| `quic_congestion_control` / `quic_cc` | string | cubic | — | 拥塞控制：`cubic` / `reno` / `bbr` / `bbr2` / `bbr3`，无法识别回退 `cubic` |
| `quic_port` | u16 | 9443 | 9443 | QUIC 端口（若 HTTP/3 关闭则通告端口自动置 0，消除 Alt-Svc 头部） |
| `dual_stack_enabled` | — | — | — | **已移除**：旧配置出现时按未知键告警（单端口双栈行为不随字段切换） |
| `max_concurrent_streams` | u32 | 16384 | —（同默认） | QUIC 最大并发流（注释写"默认 100"与代码值 16384 不一致，以代码为准） |
| `worker_capacity` | u32 | 131072 | 32768 | 每 Worker 连接容量（传给 `TcpConnPool` 预分配） |
| `max_conns_per_worker` | u32 | 131072 | 32768 | TOML 生效；env `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 优先，实际门限取配置、worker 容量与 8192 缓冲池上限中的最小值 |
| `max_body_bytes` | usize | 1048576 | —（同默认） | H1/H2 请求体上限（此前硬编码在 parser） |
| `driver` | string | auto（按构建取 user-direct / kernel） | —（注释） | 后端选择：`user` / `user-direct` / `kernel`（`posix` 等价 `kernel`）；无法识别时启动 fail-closed。配置优先，未被配置时才回退旧环境变量 `ZLWEBSERVER_DRIVER` |

## 3. `[keepalive]`

| 键 | 默认 | toml | 说明 |
|----|------|------|------|
| `idle_timeout_secs` | 10 | 60 | 连接空闲超时 |
| `max_requests` | 0 | 0 | 单连接最大请求数，0=不限（旧死配置 `max_requests_per_conn` 已删除） |

## 4. `[tuning]`（11 项，默认值 → toml 覆盖）

`control_reap_budget`(4096→8192)、`control_accept_budget`(2048→32768)、`control_outgoing_budget`(2048→8192)、`control_busy_poll_interval`(8→4)、`profile_sample_rate`(128→0)、`zero_copy_tx`(false→按 toml)、`reap_batch_size`(256→1024)、`adaptive_spin_count`(64→64)、`shm_magazine_capacity`(512)、`shm_magazine_batch_refill`(256)、`h2_max_streams`(0→沿用编译期容量)。逐项语义见 [04-线程模型与调度](04-threading-scheduling.md) §9；调优方法论见 [18-性能与容量规划](18-performance-capacity.md) §5。

- `zero_copy_tx`：默认 **false**；仅 AF_XDP/DPDK 类后端可开启，其他后端必须保持关闭（后端无该方法时静默忽略）。
- `h2_max_streams`：默认 0 = 沿用编译期容量（`-Dh2-max-streams`，上限 128）；非 0 时被钳制到 `[1, 编译期容量]`，同时决定 HTTP/2 SETTINGS 通告值与每连接流槽位数。

## 5. `[tls]`（TlsConfig）

| 键 | 默认 | toml | 说明 |
|----|------|------|------|
| `enabled` | false | **true** | TLS 终止开关（HTTP/3 启用时强依赖该开关为 true） |
| `port` | 8443 | 8443 | HTTPS 监听端口 |
| `cert_file` / `key_file` | `""` | `certs/server.*` | PEM 路径；启动与 SIGHUP 热更阶段执行物理文件存在性与读权限严格校验 |
| `min_version` | — | — | **已移除**：引擎恒为 TLS 1.3；旧配置出现时按未知键告警 |
| `cipher_suite` | `"aes_128_gcm"` | 同 | 5 选 1：`aes_128_gcm` / `aes_256_gcm` / `chacha20_poly1305` / `sm4_gcm` / `mlkem768_x25519`（套件表见 [06-协议栈](06-protocols.md) §4.3） |
| `prefer_hardware_offload` | — | — | **已移除**：加密卸载未接线；旧配置出现时按未知键告警 |

段名兼容 `[server.tls]`（config.zig `parseLine`）。

### 5.1 工业界最佳实践与设计推荐矩阵

| 协议特性 | HTTP/2 (h2 / h2c) | HTTP/3 (h3) | 推荐处理策略 |
| :--- | :--- | :--- | :--- |
| **标准模式** | 支持 h2 (TLS) 和 h2c (Cleartext) | 仅支持 TLS 1.3 (无明文模式) | 差异化对待 |
| **浏览器行为** | 强制要求 TLS (走 ALPN) | 强制要求 TLS 1.3 | 针对公网外网必须上 TLS |
| **内网/微服务** | 普遍使用 h2c (gRPC / Service Mesh) | 暂无主流明文形态 | H2 需保障内网连通性 |
| **TLS 缺失时的推荐策略** | 允许启动，自动走 h2c 明文模式 | 禁止启动，给出明确友好的配置报错 | 彻底消除配置黑盒 |

- **HTTP/3 启动阻断机制 (Fail-Fast)**：若 `enable_http3 = true` 但未开启 `[tls].enabled = true`，或证书私钥文件缺失，进程启动与热加载将立即阻断，打印结构化 RFC 9000/9001 诊断横幅并返回 `error.Http3RequiresTls` / `error.TlsCertFileNotFound`。
- **HTTP/2 明文独立性**：当 `enable_http3 = false` 且 `tls.enabled = false` 时，HTTP/2 可通过直接连接前奏（Prior Knowledge）正常工作于明文 `h2c` 模式，响应头彻底清除 `Alt-Svc` 头部，避免诱导客户端升级至不可达的 QUIC。

## 6. `[proxy]`（默认全关，fail-safe）

| 键 | 默认 | 说明 |
|----|------|------|
| `enabled` | false | 总开关：false 时路由不挂载、健康检查不启动 |
| `path_prefix` | `"/api"` | 代理前缀；匹配含段边界（`/apifile` 不劫持） |
| `connect_timeout_ms` | 3000 | 上游 connect 上限，超时换下一节点 |
| `bridge_idle_timeout_ms` | 300000 | 已建桥长连接空闲上限（WS 友好） |
| `max_buffered_request` | 131072 | 请求字节缓存上限，超限 fail-closed |
| `health_check_interval_ms` | 5000 | 主动健康检查间隔 |

`[[upstreams]]` 段：`node = "host:port"`（port 缺省 80），上限 64 节点；**热加载不支持，变更需重启**（V1 决策）。

## 7. `[guard]`（令牌桶限流，默认关）

`enabled`(false)、`rate`(0，req/s)、`burst`(0，取 rate)、`per_ip_rate`(0，0=关 per-IP 维度)、`per_ip_burst`(0)。算法与接线见 [09-过滤器与安全](09-filters-security.md)。

## 8. `[firewall]`（L3/L4 黑名单，默认关）

`enabled`(false)、`blacklist`（逗号分隔 IPv4 字符串，上限 1024 条）、`unknown_peer`（`"allow"`，可选 `"reject"`）。黑名单只匹配已知 IPv4；`peer_known=false`（包括当前 zlstack 后端及无法表示为 IPv4 的来源）默认放行。设置 `unknown_peer="reject"` 后，这些来源返回 403，可能覆盖 zlstack 后端全部请求及 IPv6 请求；`enabled=false` 时策略不生效。非法策略值会使加载失败。示例：

```toml
[firewall]
enabled = true
blacklist = "192.0.2.10"
unknown_peer = "reject"
```

## 9. `[logging]`、`[access_log]` 与 `[metrics]`

- `[logging]` 未被识别：启动时告警 `unknown section [logging] ignored`，其下键值全部忽略（不会误落到顶层解析）。实际日志级别由编译期 `std_options.log_level = .warn`（main.zig `std_options`，P1-fix：保留 warn/err、消除 info/debug）决定。
- `[access_log] enabled`（默认 `false`）：启动时注入运行时开关；`[access_log].path` 指定日志绝对路径（默认 `/tmp/zlwebserver_access.log`，0644、`O_NOFOLLOW`），修改需重启。等价环境变量 `ZLWEBSERVER_ACCESS_LOG=true` 与 `ZLWEBSERVER_ACCESS_LOG_PATH`。
- `[metrics].proc_dir`（默认 `""`）：proc 快照目录（`metrics`、`timeout`、`app_stage`）。优先级为 **TOML `[metrics].proc_dir` > `ZLWEBSERVER_RUN_DIR` > 按后端默认目录**（zlstack 构建 `/var/run/zlstack`，否则 `/var/run/zlwebserver`）；空值即走后续回退。

```toml
[metrics]
proc_dir = "/var/run/zlwebserver"
```

## 10. 环境变量覆盖（实测 grep 汇总）

共 34 个 `ZLWEBSERVER_*` 名字（含 `ZLWEBSERVER_CONFIG` / `ZLWEBSERVER_CONFIG_FILE` 两个定位项）。

| 变量 | 作用点 | 默认 |
|------|--------|------|
| `ZLWEBSERVER_CONFIG` / `ZLWEBSERVER_CONFIG_FILE` | 配置文件路径 | `zlwebserver.toml` |
| `ZLWEBSERVER_RUN_DIR` | 运行时目录（proc 快照，低于 `[metrics].proc_dir`） | 按后端 `/var/run/...` |
| `ZLWEBSERVER_DRIVER` | 后端选择兼容兜底：`user` / `user-direct` / `kernel`\|`posix`；**仅在配置文件未设置 `driver` 时生效**并打印弃用告警 | `user-direct`（zlstack 构建）/ `kernel`（posix 构建） |
| `ZLWEBSERVER_PORT` / `ZLWEBSERVER_TLS_PORT` / `ZLWEBSERVER_HTTP2_PORT` / `ZLWEBSERVER_HTTP3_PORT` | port / tls.port / 别名端口 | — |
| `ZLWEBSERVER_ENABLE_HTTP3` / `ZLWEBSERVER_QUIC_PORT` | HTTP3 开关 / QUIC 端口 | — |
| `ZLWEBSERVER_QUIC_ENGINE` / `ZLWEBSERVER_QUIC_CC` | QUIC 引擎 / 拥塞控制 | `native` / `cubic` |
| `ZLWEBSERVER_MAX_CONCURRENT_STREAMS` | 并发流上限 | — |
| `ZLWEBSERVER_WORKERS` / `ZLWEBSERVER_WORKER_CAPACITY` / `ZLWEBSERVER_MAX_CONNS_PER_WORKER` | 线程与容量 | — |
| `ZLWEBSERVER_ZERO_COPY_TX` / `ZLWEBSERVER_SPIN_COUNT` | 零拷贝发送 / 自适应自旋 | — |
| `ZLWEBSERVER_SHM_MAGAZINE_CAPACITY` / `ZLWEBSERVER_SHM_MAGAZINE_REFILL` | SHM magazine 容量 / 步长 | — |
| `ZLWEBSERVER_DRAIN_TIMEOUT_SECS` | 排空超时 | 5 |
| `ZLWEBSERVER_MAX_RUNTIME_SECS` | 运行时长上限（0=不限，压测护栏） | 0 |
| `ZLWEBSERVER_BIND_DELAY_MS` | 监听前延迟（联调窗口） | 0 |
| `ZLWEBSERVER_HANDOFF_OLD_PID` | 滚动升级连接接管 | — |
| `ZLWEBSERVER_CLEANUP_INTERVAL_SECS` | 历史字段已移除；设置时启动告警一次（清理节拍固定 10ms） | 忽略 |
| `ZLWEBSERVER_ACCESS_LOG` / `ZLWEBSERVER_ACCESS_LOG_PATH` | 访问日志开关/路径（同 `[access_log]`） | `false` / `/tmp/zlwebserver_access.log` |
| `ZLWEBSERVER_ENABLE_TLS` / `ZLWEBSERVER_TLS_CERT_FILE` / `ZLWEBSERVER_TLS_KEY_FILE` | TLS 开关与证书路径 | cfg.tls |
| `ZLWEBSERVER_IDLE_TIMEOUT_SECS` / `ZLWEBSERVER_KEEPALIVE_TIMEOUT_SECS` | 空闲/KA 超时 | cfg.keepalive |
| `ZLWEBSERVER_KEEPALIVE_MAX_REQUESTS` | 单连接请求上限 | cfg.keepalive |
| `ZLWEBSERVER_TOTAL_CPUS` | 绑核 CPU 数上限 | 进程 affinity 掩码 |
| `ZWSPROXY_DIAG` | 存在即开启：每秒转储桥接态连接诊断 | 关 |

环境变量覆盖仅在**初始加载**时应用（main_env.zig `applyEnvOverrides`，由 main_boot.zig 初始加载调用），SIGHUP 热加载不重放 env。

## 11. 热加载矩阵（SIGHUP）

`ConfigManager` 原子指针交换 + **延迟一代回收**（旧配置保留到下一次 reload 再 free，规避读线程 UAF）；reload 由主循环执行（信号处理器仅置标志）。

| 项 | 热加载 | 依据 |
|----|--------|------|
| `[guard]` 全部 | ✅ | 主循环重放 `guard.configure`（main_lifecycle.zig `applyHotReload`） |
| `[firewall]`（含 `unknown_peer`） | ✅ | 主循环调用 `firewall.configure`，读写同步保护热更新 |
| `max_body_bytes` | ✅ | main_lifecycle.zig `applyHotReload` |
| `[tuning]` / `[keepalive]` / `[tls]` / `[access_log]` / 端口 / workers / 容量 | ❌ 需重启 | reload 重放列表未包含 |
| `static_root` / `[[upstreams]]` / `[proxy]` | ❌ 需重启 | V1 决策（头注释明示） |

## 12. 配置有效性审计（消费点实测）

判据：字段在 `src/`（排除 config.zig 自身的定义/解析/env 赋值）中是否被读取。复现命令：

```bash
for f in enable_http3 max_conns_per_worker; do
  echo "$f -> $(grep -rn \"$f\" src --include='*.zig' | grep -v core/config.zig | wc -l)"
done
# 统计随版本变化；请同时检查 worker_ops_init.zig 的配置消费与容量限制
```

| 字段 | 消费点 | 结论 |
|------|--------|------|
| `port` / `workers` | main_boot.zig `startListeners` / `resolveWorkerCount` | ✅ |
| `static_root` | main_boot.zig `wireStaticServing` 的 `setStaticRoot` | ✅ |
| `quic_port` | Alt-Svc 重渲染（main_boot.zig `wireBodyAndAltSvc` / main_lifecycle.zig `applyHotReload`）与 Worker init | ✅ |
| `max_concurrent_streams` | Worker init → QUIC 引擎 | ✅ |
| `worker_capacity` | `TcpConnPool.init(capacity)` | ✅ |
| `max_conns_per_worker` | Worker 接受连接门限 | TOML 生效；env 优先，并受 worker 容量与缓冲池上限限制 |
| `enable_http3` | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) `initHttp3Resources`（`build_options.http3` 与配置双重门控） | ✅（需 `-Dhttp3=true` 构建） |
| `dual_stack_enabled` | —（键已移除） | ❌ 已移除；旧键按未知键告警 |
| `[access_log] enabled` | main 启动 `access_log.configure` | ✅（默认 false，需重启） |
| `max_body_bytes` | `parser_gen.max_body_bytes`（main_boot.zig `wireBodyAndAltSvc` / main_lifecycle.zig `applyHotReload`） | ✅ |
| `[keepalive]` 两项 | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) | ✅ |
| `[tuning]` 全部 | `decouple_state.applyTuning`（main_boot.zig `wireTuning`，**仅 decouple 模式**）+ pipeline 采样率 + `setZeroCopyTx` | ✅（user 模式）；`h2_max_streams` 例外，由 main_boot.zig 直接写入 `server_ctx`，各后端生效 |
| `[metrics].proc_dir` | main_lifecycle.zig `resolveRunDir`（高于 `ZLWEBSERVER_RUN_DIR`） | ✅（默认空，走回退） |
| `[tls]` 的 `enabled` / `port` / `cipher_suite` | main_boot.zig `initTlsEngine`（setup 参数） | ✅ |
| `[tls]` 的 `cert_file` / `key_file` / `ocsp_file` | `TlsEngine.setup` → `quic_credentials.createWithOcsp`；握手使用 `credentials.cert_entries`/`ocsp_response` | ✅（EC 链 ≤7600B，ML-DSA 叶+CA 链 ≤12000B；`ocsp_file` 可选，DER staple） |
| `[tls]` 的 `min_version` / `prefer_hardware_offload` | —（键已移除） | ❌ 已移除；旧键按未知键告警 |
| `[proxy]` 6 键 / `[[upstreams]]` | `proxy.params()`、main 启动快照 | ✅ |
| `[guard]` / `[firewall]` | main_boot.zig `wireFilters`、main_lifecycle.zig `applyHotReload` | ✅（含热加载） |
| `[logging] level` | —（未识别段落，告警并整体忽略） | ❌ 编译期固定 `.warn` |
| `driver` 键 | —（未识别顶层键，告警） | ❌ 仅注释参考 |

关键含义：

1. 想改每 Worker 连接上限：TOML `max_conns_per_worker` 与环境变量 `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 均生效（env 优先），但实际门限仍受 worker 容量与 8192 缓冲池上限约束（见 [18](18-performance-capacity.md) §2）。
2. HTTP/3 需 `-Dhttp3=true` 构建且 `enable_http3=true`（TOML/env）才初始化数据面；两者缺一都不会启用。
3. `[tuning]` 的 `control_*`、`reap_batch_size`、`adaptive_spin_count` 仅在 `ZLWEBSERVER_DRIVER=user`（decoupled）下生效；posix / user-direct 走各自驱动参数。
4. TLS/QUIC 证书由 `[tls].cert_file` / `key_file` 经 `quic_credentials.create` 加载并在握手中使用；文件不存在/不可读会被 `validate()` 阻断，EC 链 >7600B 或 ML-DSA 链 >12000B 会拒绝启动。验证方式为 `openssl s_client`（ML-DSA 需纯 Zig 客户端）。

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [10-可观测性与运维](10-observability-operations.md)
