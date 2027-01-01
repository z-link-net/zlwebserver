# 08 — 配置参考

状态：CURRENT（2026-12-31 源码核查；补齐 `enable_0rtt` 行与活跃连接自旋）

> 核对源：[core/config.zig](../../src/core/config.zig)、[core/config_types.zig](../../src/core/config_types.zig)、[core/config_parse.zig](../../src/core/config_parse.zig)、[../../zlwebserver.toml](../../zlwebserver.toml)、[../../src/main.zig](../../src/main.zig) `applyEnvOverrides`。

## 1. 配置文件加载

- 路径优先级：`-c/--config <file>` → `-d/--config-dir <dir>`（即 `<dir>/zlwebserver.toml`）→ `ZLWEBSERVER_CONFIG` → `ZLWEBSERVER_CONFIG_FILE` → `zlwebserver.toml`（工作目录）。
- 格式为**简化 TOML 行解析器**（非通用 TOML 库）：支持 `#` 注释、`[section]` 分段、`key = value`；值侧引号与行内 `#` 注释被剥离；`[[upstreams]]` 以段名匹配处理。
- 读取健壮性（P2-fix 实测）：绝对路径循环读至 EOF、相对路径上限 1MB（旧实现单次 4096B 读会静默截断大文件）。
- 未知键（顶层或段内）**告警后继续加载**：计数累加到 `config.unknown_key_warnings`（原子变量），已知键仍照常生效；便于发现拼写错误而不中断启动。

## 2. 顶层字段（Config，代码默认值实测）

`Config` 顶层共 **28 个字段**（含 `upstreams`、`allocator`、`owned_strings` 三个非 TOML 键）。下表列出可配置项：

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
| `max_concurrent_streams` | u32 | 16384 | —（同默认） | QUIC 最大并发流 |
| `worker_capacity` | u32 | 131072 | 32768 | 每 Worker 连接容量（传给 `TcpConnPool` 预分配） |
| `max_conns_per_worker` | u32 | 131072 | 32768 | TOML 生效；env `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 优先，实际门限取配置、worker 容量与 8192 缓冲池上限中的最小值 |
| `max_body_bytes` | usize | 1048576 | —（同默认） | H1/H2 请求体上限 |
| `max_header_bytes` | usize | 16384 | —（同默认） | H1 请求行 + 头部字节上限，取值必须在 `[256, 1048576]`，超限 413；支持 SIGHUP 热加载 |
| `static_max_age_secs` | u32 | 3600 | —（同默认） | H1 静态响应的 `Cache-Control: max-age`；SIGHUP 热加载 |
| `static_runtime_compress` | bool | false | —（关闭） | 静态资源运行期压缩开关：预压缩 sidecar 未命中且客户端接受可用编码（br/zstd/gzip，优先 br→zstd→gzip）时现场编码；SIGHUP 热加载 |
| `static_runtime_compress_min_bytes` | usize | 1024 | —（同默认） | 运行期压缩的实体下限（字节）；小响应压缩收益不抵 CPU 固定开销 |
| `static_runtime_compress_max_bytes` | usize | 262144 | —（同默认） | 运行期压缩的实体上限（字节），运行时再钳制到 256 KiB 每线程输出缓冲；上限小于下限时启动校验失败 |
| `alt_svc_max_age_secs` | u32 | 86400 | —（同默认） | Alt-Svc 的 `ma`（秒）；HTTP/3 关闭时不下发该头 |
| `alt_svc_persist` | bool | true | —（同默认） | Alt-Svc 是否携带 `persist=1` |
| `driver` | string | auto（按构建取 user-direct / kernel） | —（注释） | 后端选择：`user` / `user-direct` / `kernel`（`posix` 等价 `kernel`）；无法识别时启动 fail-closed。配置优先，未被配置时才回退旧环境变量 `ZLWEBSERVER_DRIVER` |

> 静态预压缩（无需配置）：静态根下若存在与请求文件同名的 `<file>.gz` / `<file>.br` / `<file>.zst`，且客户端 `Accept-Encoding` 接受，则按 gzip→br→zstd 优先级直接发送该变体并回 `Content-Encoding` / `Vary`。sidecar 缺失时是否现场压缩由 `static_runtime_compress` 决定：开启后对 `static_runtime_compress_min_bytes`～`static_runtime_compress_max_bytes` 区间内、MIME 可压缩（文本/JS/JSON/XML/SVG/WASM/非 woff 字体）、且客户端接受 `br`/`zstd`/`gzip` 之一的实体现场编码（同时接受多种时按 br→zstd→gzip 选择）。br 与 zstd 通过运行期动态加载 `libbrotlienc.so.1` / `libzstd.so.1` 调用，动态库缺失时对应编码自动跳过（客户端只接受缺失编码则回落 identity），gzip 由 `std.compress.flate` 提供；带 `Range` 的请求不压缩（Range 作用于所选表示），`HEAD` 与 GET 使用同一表示（只发头部）。压缩后不小于原文时回落 identity；压缩表示的 `Content-Length` 与 `ETag` 按压缩后字节计算（与 identity 表示以及其它编码表示的校验器均不同）。压缩结果按线程做 4 槽 LRU 缓存（键：文件映射地址 + 实体大小 + mtime + 编码），重复请求直接拷贝压缩字节，文件更新（mtime 变化）自动失效。同一压缩开关/阈值也用于 H2/H3 下游代理响应压缩（200 + `Content-Length` 定长 + 可压缩 MIME + 无现有 `Content-Encoding`/`Transfer-Encoding` + 客户端接受编码时，响应体收齐后压缩并改写响应头；否则回落原文；H1 透明字节桥不压缩）。

### 2.1 `[quic]`（QUIC 传输参数）

此前硬编码在 Worker 初始化处（`worker_ops_init.zig`），现由配置驱动；默认值与历史硬编码一致，未配置时行为不变。修改需重启。

| 键 | 类型 | 默认 | 说明 |
|----|------|------|------|
| `idle_timeout_ms` | u64 | 10000 | 本端通告的 `max_idle_timeout`；0 = 不宣告空闲超时 |
| `initial_rtt_ms` | u64 | 2 | RFC 9002 初始 RTT 猜测，必须 > 0 |
| `max_ack_delay_ms` | u64 | 1 | RFC 9000 `max_ack_delay`，必须 < 2^21 |
| `ack_frequency` | u32 | 4 | 每 N 个包确认一次，取值 1..=255（native 与 ngtcp2 均已接线） |
| `enable_pacing` | bool | true | native 引擎 send pacing 开关；压测 H3 小响应可显式关闭（ngtcp2 内部恒定开启） |
| `pacing_burst_packets` | u16 | 4 | pacing 门控打开后单轮允许连续发送的数据报数（≥1），放宽小响应突发 |
| `initial_ptu` | u16 | 1472 | 初始路径 MTU，取值范围 `[1200, 1536]`（不得超过 worker 出站槽位上限） |
| `max_ptu` | u16 | 1472 | 本端可接收的最大 UDP 载荷，必须 ≥ `initial_ptu` 且 ≤ 65527 |

## 3. `[keepalive]`

| 键 | 默认 | toml | 说明 |
|----|------|------|------|
| `idle_timeout_secs` | 10 | 60 | 连接空闲超时 |
| `max_requests` | 0 | 0 | 单连接最大请求数，0=不限（旧死配置 `max_requests_per_conn` 已删除） |

## 4. `[tuning]`（25 项，默认值 → toml 覆盖）

`control_reap_budget`(4096→8192)、`control_accept_budget`(2048→32768)、`control_outgoing_budget`(2048→8192)、`control_busy_poll_interval`(8→4)、`profile_sample_rate`(128→0)、`zero_copy_tx`(false→按 toml)、`reap_batch_size`(256→1024)、`adaptive_spin_count`(64→64)、`shm_magazine_capacity`(512)、`shm_magazine_batch_refill`(256)、`h2_max_streams`(0→沿用编译期容量)、`tcp_cleanup_interval_ms`(10)、`quic_cleanup_interval_ms`(1)、`h2_max_headers`(128，范围 `[16,128]`)、`h2_max_header_block_bytes`(65536，范围 `[4096,1048576]`)、`h3_max_request_headers`(64，范围 `[8,64]`)、`h3_max_response_headers`(32，范围 `[4,32]`)、`metrics_interval_ms`(1000，范围 `[100,60000]`)、`malloc_trim_every_ticks`(5，范围 `[1,1000]`)、`drain_poll_interval_ms`(100，范围 `[10,1000]`)、`drain_timeout_secs`(5，范围 `[0,3600]`；env 优先)、`idle_sleep_5us_threshold`(2048)、`idle_sleep_20us_threshold`(8192)、`idle_sleep_100us_threshold`(16384)（三者须递增，用于 Worker 空闲退避；默认不变，调整需在目标硬件复测）、`active_spin_count`(32；活跃 TCP 连接下 worker 陷入内核睡眠前的自旋轮次上限，无活跃连接仍固定 64；热加载生效)。逐项语义见 [04-线程模型与调度](04-threading-scheduling.md) §9；调优方法论见 [18-性能与容量规划](18-performance-capacity.md) §5。

- `zero_copy_tx`：默认 **false**；仅 AF_XDP/DPDK 类后端可开启，其他后端必须保持关闭（后端无该方法时静默忽略）。
- `h2_max_streams`：默认 0 = 沿用编译期容量（`-Dh2-max-streams`，上限 128）；非 0 时被钳制到 `[1, 编译期容量]`，同时决定 HTTP/2 SETTINGS 通告值与每连接流槽位数。
- `h2_max_headers` / `h2_max_header_block_bytes` / `h3_max_request_headers` / `h3_max_response_headers`：运行时上限，分别作用于 HPACK 解码后的头字段数、CONTINUATION 聚合字节数与 H3 适配器头拷贝；H2 头字段数组与 H3 threadlocal 缓冲仍按编译期容量分配，配置值只可下调。
- `metrics_interval_ms` / `malloc_trim_every_ticks` / `drain_poll_interval_ms` / `drain_timeout_secs`：后台维护线程与排空阶段节拍；`drain_timeout_secs` 可被 `ZLWEBSERVER_DRAIN_TIMEOUT_SECS` 覆盖。
- 静态头缓存的内联阈值、键长与槽数是**编译期布局**，用 `-Dstatic-inline-max-bytes`（默认 4096）、`-Dstatic-cache-key-max`（默认 256）、`-Dstatic-cache-slots`（默认 4）配置；运行时无法改变定长数组。

## 5. `[tls]`（TlsConfig）

| 键 | 默认 | toml | 说明 |
|----|------|------|------|
| `enabled` | false | **true** | TLS 终止开关（HTTP/3 启用时强依赖该开关为 true） |
| `port` | 8443 | 8443 | HTTPS 监听端口 |
| `cert_file` / `key_file` | `""` | `certs/server.*` | PEM 路径；启动与 SIGHUP 热更阶段执行物理文件存在性与读权限严格校验 |
| `min_version` | — | — | **已移除**：引擎恒为 TLS 1.3；旧配置出现时按未知键告警 |
| `cipher_suite` | `"mlkem768_x25519"` | 同 | 默认后量子混合 `mlkem768_x25519`；经典/国密 `aes_128_gcm` / `aes_256_gcm` / `chacha20_poly1305` / `sm4_gcm` 仅作显式可选项（套件表见 [06-协议栈](06-protocols.md) §4.3） |
| `prefer_hardware_offload` | — | — | **已移除**：加密卸载未接线；旧配置出现时按未知键告警 |
| `client_auth` | `"off"` | — | `off` / `none` / `require`；`require` 时服务端发送 CertificateRequest 并强制客户端证书 |
| `client_ca_file` | `""` | — | 客户端证书 CA（PEM，可含多张）；`client_auth=require` 时必填且须可读 |
| `enable_0rtt` | true | —（开启） | TLS 1.3 0-RTT 早期数据开关（TCP/TLS 与 HTTP/3 下游 native QUIC 服务端）：默认开启，票据携带 `early_data` 扩展，命中票据且 ClientHello 请求时接受早期数据；票据单次消费（binder 校验后原子核销，重放/并发回落完整握手），仍建议仅对幂等请求启用；QUIC 票据 `early_data` 按 RFC 9001 固定 `0xffffffff`、实际由 QUIC 流控限制；可设 `false` 关闭 |
| `max_early_data` | `16384` | —（同默认） | TCP/TLS 单张票据允许的 0-RTT 早期数据上限（字节），运行时钳制 ≤65535；HTTP/3 由 QUIC 流控限制 |

mTLS 同时覆盖 TCP/TLS 与 HTTP/3/QUIC（`client_auth=require` 可与 `enable_http3=true` 同时开启；QUIC 侧在 EE 后发送 CertificateRequest，校验客户端 Certificate/CertificateVerify/Finished）。客户端证书支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65（ML-DSA 走 `client_ca_file` 锚点路径）；CertificateRequest 不携带 CA 名称提示。CA 在启动期预加载为信任库，握手只做内存校验；mTLS 模式/CA 变更需重启（QUIC 站点证书热加载会保留 mTLS 配置）。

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
| `bridge_idle_timeout_ms` | 300000 | 已建桥长连接空闲上限（WS 友好）；同时作为 H2 回源复用会话的空闲回收与卡死判定上限 |
| `max_buffered_request` | 131072 | 请求字节缓存上限，超限 fail-closed |
| `health_check_interval_ms` | 5000 | 主动健康检查间隔 |
| `health_check_timeout_ms` | 2000 | 单次主动探活超时（毫秒），取值 `[100, 60000]` |
| `health_check_healthy_after` | 1 | 主动探活连续成功达到该次数后恢复节点，取值 `[1, 100]`（避免探测抖动反复上下线） |
| `health_check_path` | `""` | HTTP 层主动探活路径（如 `"/healthz"`）；非空时按上游协议探活：明文 H1 发 `GET <path>`；TLS H1 经 TLS(ALPN `http/1.1`) 发 `GET <path>`；H2/H2C 上游经 H2 帧发 GET 并解析响应 `:status`（TLS 时 ALPN `h2`）；`h3://` 节点以 `HEAD <path>` 探活；2xx/3xx 判活；空串 = 仅连接级探测 |
| `sticky_cookie` | `""` | 粘性会话 cookie 名（RFC 6265 token，≤64）；非空时按 Cookie 亲和到原节点，未命中/节点下线回落负载均衡；各上游组可覆盖 |
| `sticky_ttl_secs` | 0 | 粘性 cookie `Max-Age`（秒，≤31536000）；0 = 会话级 cookie |
| `dns_timeout_ms` | 5000 | 上游域名 DNS 解析超时，取值 `[1, 60000]`；同时作用于健康检查与上游注册 |
| `max_upstreams` | 64 | 上游节点表运行时上限，取值 `[1, 64]`；超出部分注册失败并告警 |
| `unhealthy_after` | 3 | 连续失败达到该次数后标记节点不健康，取值 `[1, 100]` |
| `dns_poll_interval_us` | 1000 | 用户态 DNS 轮询间隔（微秒），取值 `[50, 1000000]` |
| `dns_retry_interval_us` | 500 | 用户态 DNS 无结果重试间隔（微秒），取值 `[50, 1000000]` |
| `lb` | `round_robin` | 负载均衡策略：`round_robin`（按节点 `weight` 加权轮询）/ `least_conn`（按 `active_conns / weight` 取最小，计数建桥 +1、关闭 -1）/ `ip_hash`（同客户端 IP 固定落点，未知对端退回轮询）/ `hash`（按 `hash_key` 取键，加权 Rendezvous（HRW）哈希选点，取不到键回落轮询） |
| `hash_key` | `"uri"` | `lb = "hash"` 时的哈希键：`uri`（请求目标 path+query）/ `ip`（客户端 IP）/ `header:<name>`（请求头值）/ `cookie:<name>`（Cookie 值）；头名/Cookie 名须为 token 且 ≤64；各上游组可覆盖 |
| `next_upstream_status` | `""` | 响应级故障转移状态码列表（逗号分隔，如 `"502,503,504"`，每项 100..599，最多 8 个）；空串关闭。仅幂等请求（GET/HEAD/OPTIONS/PUT/DELETE/TRACE）在响应头尚未转发下游时命中即切换组内下一节点（H1/H2/H3 下游与 H1→H2/H3 上游均支持），全部节点尝试完后放行最后一个响应 |
| `slow_start_secs` | 0 | 慢启动窗口（秒，0 = 关闭，≤3600）：节点从下线恢复后，权重在窗口内从 1 线性爬升到配置 `weight`，避免恢复瞬间流量突增；各上游组可覆盖 |
| `upstream_verify_tls` | true | TLS 回源是否校验证书链/主机名；关闭仅用于受控内网调试 |
| `upstream_ca_file` | `""` | TLS 回源 CA 文件（PEM，可含多张）；启动期预加载，空串使用系统信任库 |
| `upstream_client_cert_file` | `""` | 回源 mTLS 客户端证书（PEM）；与 `upstream_client_key_file` 需同时配置，对 TLS/H2 与 `h3://` QUIC 上游均生效 |
| `upstream_client_key_file` | `""` | 回源 mTLS 客户端私钥（PEM；EC P-256 或实验性 ML-DSA-65） |

`[[upstreams]]` 段：`node = "host:port"`（port 缺省 80；`tls://` / `https://` 前缀启用 TLS 回源，port 缺省 443；`h2://` / `grpcs://` 启用 TLS + ALPN `h2`，port 缺省 443；`h2c://` / `grpc://` 启用明文 HTTP/2，port 缺省 80；`h3://` 启用 HTTP/3 over QUIC 回源，port 缺省 443，H1/H2/H3 下游均支持、IPv4/IPv6（IPv6 字面量 `h3://[addr]:port`）、worker 内按节点复用 QUIC 会话（单会话最多 16 并发流，空闲按 `bridge_idle_timeout_ms` 回收）、响应流式回源（支持 >1 MiB 与响应 trailers）），可选 `weight = N`（≥1，须写在对应 `node` 之后，`round_robin` 时生效）；运行时上限由 `max_upstreams` 控制（编译期容量 64）。TLS 回源使用纯 Zig TLS 1.3 客户端，认证遵循 `upstream_verify_tls` / `upstream_ca_file`，并可通过 `upstream_client_cert_file` / `upstream_client_key_file` 出示客户端证书（回源 mTLS，TLS/H2 与 `h3://` QUIC 上游均支持）；下游 H1 与 H2 均可命中代理前缀：H1 走字节级异步桥并可回源 H2/H2C 上游（请求头/体翻译为 stream 1 的 HEADERS/DATA，响应帧翻译回 H1），H2 下游走流级代理并支持 H1 / TLS H1 / H2C / TLS H2 / `h3://` 上游（请求体聚集后构造 H1 请求；H2/H2C/TLS H2 上游经回源会话池多流复用并参与同节点建连合并，TLS H1 经 `upstream_tls` 编解码，响应还原为 H1 明文再增量解析成 HEADERS/DATA/END_STREAM；`h3://` 上游由 zlquic 非阻塞 H3 会话池异步回源（同节点复用 QUIC 连接），响应事件流式合成为 H1 chunked 并分块送入 stage，支持 >1 MiB 与响应 trailers）；H3 下游经 zlquic 延迟响应接口（`Response.deferred`/`http3Respond` 分片 `fin`）走流级异步代理，上游支持 H1/TLS H1/H2C/TLS H2 与 `h3://`，其中 H2/H2C/TLS H2 上游接入回源会话池与同节点建连合并（H1/TLS H1 每流一条连接）；响应增量编码为 H3 帧并经受背压的有界待发缓冲流式写回（支持 >1 MiB、响应 trailers 与小定长可压缩响应压缩；支持 RFC 9220 扩展 CONNECT WebSocket 隧道，仅 native QUIC 引擎，H1/H2/H3 下游均可经 `h3://` 上游的扩展 CONNECT 隧道回源）；H1 下游回源 `h3://` 同样由该非阻塞 H3 会话完成，合成 H1 响应按 tx 缓冲可用空间经 `bridgeForward` 分块写出（`Connection: close` 后关闭下游）。H2/H2C 回源连接复用为**自动**行为，不新增配置键：池容量与 `[tuning].h2_max_streams` 对齐，空闲回收复用 `bridge_idle_timeout_ms`；`h3://` 回源连接复用同为自动行为：worker 内最多 32 条会话、单会话最多 16 并发流，空闲回收同样使用 `bridge_idle_timeout_ms`。限制：同一节点建连在途期间的并发流会自动合并到同一次建连（connect coalescing；发起者节点失败时等待者随新 `tries` 轮换，发起者下游提前断开时等待者直接 502）；TLS H1 与明文 H1 回源（以及 H2/H3 下游 → H1/TLS H1 上游）仍是每请求/每流一条连接（H1 回源响应带 `Connection: close`）；H2/H3 服务端推送由响应 `Link: rel=preload` 触发（每响应 ≤2 条，仅非延迟/非隧道 200）；H2/H3 下游代理对小定长可压缩响应做压缩（H1 透明字节桥不压缩）；上游 H3 在 H1/H2/H3 下游统一支持（`h3://`，见上）；H2 下游代理会把上游 chunked 响应 trailers 透传为 trailing HEADERS(END_STREAM)，请求 trailers 也已透传（H2 下游 `HttpRequest.trailers` → H1 chunked 或 H2 trailing HEADERS）。WebSocket：H2 下游扩展 CONNECT 可回源 H1/TLS H1 与 H2/H2C（后者走扩展 CONNECT 客户端）；H3 下游扩展 CONNECT（RFC 9220，native QUIC 引擎）可回源 H1/TLS H1/H2C/TLS H2 与 `h3://` QUIC 上游；H1/H2 下游 WS 同样支持 `h3://` 上游隧道；H1 下游 `Upgrade: websocket` 支持 H1/TLS H1 与 H2/H2C 上游（后者由 `client.zig` tunnel 模式翻译为扩展 CONNECT 并合成 101）。**热加载不支持，变更需重启**（V1 决策）。

### 6.1 `[[redirects]]`（静态重定向，P1 指令化）

按前缀（段边界，最长匹配）返回 3xx，优先于代理/静态回退。键：`from`（必填，`/` 开头的路径前缀）、`to`（必填，目标基址）、`status`（可选，`301/302/303/307/308`，默认 `302`）。`to`/`status` 须写在对应 `from` 之后（每个 `[[redirects]]` 表内）。运行期 H1 与 H2/H3 一致；**热加载不支持，变更需重启**。

```toml
[[redirects]]
from = "/old"
to = "/new"
status = 308
```

### 6.2 `[[headers]]`（静态响应头注入，P1 指令化）

按前缀（段边界；空前缀 `match = ""` 表示全站）为**静态资源响应**追加响应头。键：`match`（空前缀或 `/` 开头，须先出现）、`name`、`value`。`name`/`value` 禁止 CR/LF（防注入），非法 name 该条跳过。仅静态响应（200/206/304/416）生效，内置路由/代理不适用；H1 与 H2/H3 一致；**重启生效**。

```toml
[[headers]]
match = "/assets"
name = "Cache-Control"
value = "public, max-age=31536000, immutable"
```

### 6.3 `[[rewrites]]`（路径重写，P1 指令化）

静态查找前把前缀 `from` 替换为 `to`（段边界、最长匹配；保留查询串）。键：`from`（`/` 开头、非 `/` 结尾，须先出现）、`to`（`/` 开头）。仅影响**静态资源解析与静态响应头匹配**；代理路径仍转发原始请求字节。H1 与 H2/H3 一致；**重启生效**。

```toml
[[rewrites]]
from = "/assets"
to = "/static"
```

### 6.4 `[[sites]]`（多站点，P2）

按请求 Host（H1 `Host`，H2/H3 `:authority`）选择静态根目录和站点级代理前缀，未命中回退顶层 `static_root`。键：`host`（须先出现；匹配忽略大小写并剥离端口，IPv6 保留方括号）、`root`、`proxy_prefix`（可选，须以 `/` 开头，尾部 `/` 会被归一化）、`cert_file`/`key_file`/`ocsp_file`（可选，三者成组）。站点代理前缀仅在 `[proxy].enabled=true` 时生效，且与全局 `[proxy].path_prefix` 取并集；H1/H2/H3 下游均走异步回源（H2/H3 为流级代理，H3 响应流式写回并支持 trailers）。`root` 与 `proxy_prefix` 至少配置一个。配置站点证书后，TCP/TLS 与 HTTP/3 均按 ClientHello SNI 选择对应凭据（未命中/无 SNI 回退 `[tls]` 默认证书）。`[tls]` 默认证书与 TCP/TLS 站点证书可 SIGHUP 热加载（站点增删随配置重放）；HTTP/3 站点证书集合在启动期确定，SIGHUP 仅按原路径轮换内容，增删站点/改路径需重启。**重启生效**。

```toml
[[sites]]
host = "a.example"
root = "/srv/site-a"

[[sites]]
host = "api.example"
proxy_prefix = "/v1"

[[sites]]
host = "b.example"
root = "/srv/site-b"
cert_file = "certs/site-b.crt"
key_file = "certs/site-b.key"
```

### 6.5 `[[routes]]`（运行期动态路由，P3）

> 补充（[[upstreams]] 的 `group` 键）：每张 `[[upstreams]]` 表须先写 `node`，随后可写
> `group = "name"`（可选，归入 `[[upstream_groups]]` 声明的组；缺省/`"default"` 归入隐式默认组）
> 与 `weight`；`group`/`weight` 只作用于本表最后一条 `node`。未知组名在 `Config.validate()` 拒绝启动。

不重新编译即可注册“路径 → 静态响应”，匹配由 radix 树完成，支持 `:name` 段参数（参数仅参与匹配，不注入正文）。键：`path`（表头，须 `/` 开头，禁止空段/`.`/`..`，支持 `:name`）、`status`（默认 200，范围 100–599）、`body`（默认空）、`content_type`（默认 `text/plain`）。重复 `path` 会被 `validate()` 拒绝。分发顺序：内置精确路由 → 动态路由 → `[[redirects]]` → 代理 → 静态回退。**重启生效**。

```toml
[[routes]]
path = "/healthz"
body = "ok"

[[routes]]
path = "/users/:id"
status = 201
content_type = "application/json"
body = "{\"created\":true}"
```

### 6.6 `[[upstream_groups]]`（上游组，Phase 1）

```toml
[[upstream_groups]]
name = "api"            # 锚点键，须先出现；1..32 字节 [A-Za-z0-9_-]；唯一；"default" 为保留名
lb = "least_conn"       # 可选：round_robin / least_conn / ip_hash；缺省继承 [proxy].lb
unhealthy_after = 2     # 可选：1..100；缺省继承 [proxy].unhealthy_after
sticky_cookie = "api_sid" # 可选：组级粘性 cookie 名；缺省继承 [proxy].sticky_cookie
sticky_ttl_secs = 3600  # 可选：组级粘性 cookie Max-Age；缺省继承 [proxy].sticky_ttl_secs
hash_key = "uri"        # 可选：组级 hash 键（uri/ip/header:<name>/cookie:<name>）；缺省继承 [proxy].hash_key
health_check_path = "/healthz"  # 可选：组级 HTTP 探活路径；缺省继承 [proxy].health_check_path（空串显式关闭该组 HTTP 探活）
health_check_timeout_ms = 1500  # 可选：[100, 60000]；缺省继承 [proxy].health_check_timeout_ms
health_check_healthy_after = 2  # 可选：[1, 100]；缺省继承 [proxy].health_check_healthy_after
slow_start_secs = 10    # 可选：组级慢启动窗口秒数（0 关闭，≤3600）；缺省继承 [proxy].slow_start_secs
```

- 组内节点按配置顺序连续存放，拥有独立 LB 游标、健康阈值、粘性会话、hash 键与探活配置；健康检查/建连失败按节点所属组阈值标记；
- 选点/故障转移只在组内轮换，全灭即按现有语义收敛 502/504，**不跨组回退**；
- 最多 16 个组（含隐式默认组）；显式声明的组允许为空但被 `[[locations]]` 引用时必须非空；
- 支持 SIGHUP 热加载：重建运行时表快照并原子换代，在途请求按捕获代际继续读旧快照；H2/H3 回源会话池按代际隔离（旧空闲会话自动回收）。

### 6.7 `[[locations]]`（按路径代理路由，Phase 1）

```toml
[[locations]]
match = "/api/v1"                    # 锚点键，须先出现；/ 开头、段边界最长前缀、≤256、无尾随 /
host = "api.example"                 # 可选：站点作用域（忽略大小写/端口）；缺省通配
upstream_group = "api"               # 必填：引用已存在且非空的组或 "default"
strip_prefix = ""                    # 可选：把匹配前缀替换为该值（"" 剥离，"/" 等价剥离）
connect_timeout_ms = 2000            # 可选：[1, 60000]，覆盖 [proxy]
bridge_idle_timeout_ms = 60000       # 可选：[1, 3600000]，覆盖 [proxy]
max_buffered_request = 262144        # 可选：[256, 16777216]，覆盖 [proxy]
forwarded_headers = true             # 可选，默认 false：注入 X-Forwarded-For/-Proto/-Host 与 X-Real-IP
set_request_header = "Host: up.internal"    # 可重复；set/add/remove_request_header
remove_request_header = "X-Internal"
set_response_header = "X-Gateway: zl"       # 可重复；set/add/remove_response_header
auth = "ops"                         # 可选：引用 [[auth_policies]].name（location 级鉴权）
allow = "10.0.0.0/8, 2001:db8::/32"  # 可选：CIDR 白名单（可重复键/逗号分隔，最多 16 条）
deny = "10.1.0.0/16"                 # 可选：CIDR 黑名单（可重复键/逗号分隔，最多 16 条）
cache_ttl_secs = 60                  # 可选：[0, 86400]，0/缺省=不缓存（GET 200 定长响应）
```

- 匹配与优先级：仅 `[proxy].enabled=true` 生效；在动态路由/重定向之后、旧式代理前缀之前；先比路径长度（最长优先），同长度带 `host` 的优先于通配；`(host, match)` 重复在校验期拒绝；查询串不参与匹配；
- 头操作：按配置顺序执行；`set/add` 值支持封闭占位符 `{peer_ip}`/`{host}`/`{scheme}`，头名须为 RFC 9110 token（≤64）、头值 ≤512 且禁止 CR/LF/控制符；请求侧禁止改 `Content-Length`/`Transfer-Encoding`/`Connection`/`Keep-Alive`/`Upgrade`/`TE`/`Trailer`/`Proxy-*`，Host 仅允许 `set`；响应侧禁止改 `Content-Length`/`Transfer-Encoding`/`Content-Encoding`/`Connection`/`Keep-Alive`/`Upgrade`/`Trailer`；
- 自动转发头先于显式操作执行（显式操作可覆盖/删除）；`peer_known=false`（如 zlstack 后端，或 H3 引擎无法提供地址族的场景）时不伪造对端相关头；posix 后端支持 IPv4 与 IPv6 对端（H1/H2）；
- 请求侧改写（头操作/`forwarded_headers`/`strip_prefix`/设置 Host）命中时：H1 下游截断为单请求并注入 `Connection: close`（WS Upgrade 例外）；H2/H3 按流独立应用；
- 响应头操作贯通 H1 响应过滤器、H2/H3 流级代理与 H1 下游 `h3://` 回源；H2/H3 WS 握手响应头暂不应用；
- 访问控制与鉴权（Phase 2）：`allow`/`deny` 支持 IPv4/IPv6 CIDR 文本（裸地址视为 /32 或 /128），按「deny 命中拒绝 → allow 非空必须命中 → 否则放行」判定；配置 ACL 时未知对端（`peer_known=false`）fail-closed 拒绝；`auth` 绑定 `[[auth_policies]]` 策略，未命中/无效凭据返回 `401 Unauthorized` + `WWW-Authenticate`（不记录、不回显凭据）；统一分发顺序为 防火墙 → location ACL → 令牌桶限流 → 鉴权（H1/H2/H3 一致，H2/H3 以帧内状态码返回，H1 401 文本响应 + close）；
- 代理缓存（Phase 2）：`cache_ttl_secs > 0` 时启用每 Worker 有界内存 LRU（256 条 / 8 MiB / 单条 ≤512 KiB，无跨核锁）；键含表代际 + location 索引 + 方法 + Host + 路径/查询 + `Accept-Encoding`；仅缓存 GET 200 且带 `Content-Length` 的响应，带 `Set-Cookie`/`Cache-Control: no-store|private|no-cache|max-age=0`/`Transfer-Encoding` 或 `Vary` 含 `Accept-Encoding` 之外字段的响应不缓存；源站 `Cache-Control: max-age` 小于 location TTL 时按更短者缓存；请求携带 `Cache-Control: no-cache|no-store|max-age=0` 或 `Pragma: no-cache` 跳过缓存命中（下次回源覆盖）；不缓存带 `Authorization` 的请求及绑定鉴权的 location；命中时回写 `Age` 头；H1/H2/H3 下游均接入缓存命中/回源捕获（H2/H3 仅对无响应头操作的 location 捕获原始响应，带响应头操作时 H2/H3 回源不写缓存，但可复用 H1 写入的缓存）；缓存内容在 `resp_ops` 之后存储/命中（H1 经响应过滤器，H2/H3 仅无 resp_ops 时原始响应等价）；
- 容量：最多 64 条 location、每方向最多 16 条头操作、每 location 最多 16 条 allow / 16 条 deny；违规/未定义组/空组/非法头操作/未知鉴权策略/非法 CIDR/缓存 TTL 超界均在 `Config.validate()` fail-closed；`[[locations]]`/`[[upstream_groups]]`/`[[auth_policies]]` 支持 SIGHUP 热加载（快照换代）。详见 [09_location_routing_design.md](../09_location_routing_design.md)。

### 6.8 `[[auth_policies]]`（鉴权策略，Phase 2）

```toml
[[auth_policies]]
name = "ops"              # 锚点键，须先出现；1..32 字节 [A-Za-z0-9_-]，唯一
type = "bearer"           # basic / bearer / jwt
realm = "ops"             # 可选，默认 "restricted"；不得含引号/反斜杠/控制字符
tokens = "tok-a, tok-b"   # bearer：逗号分隔静态令牌列表（常量时间比较）

[[auth_policies]]
name = "adm"
type = "basic"
credentials = "alice:pw, bob:secret"   # basic：逗号分隔 user:pass（比对 base64）

[[auth_policies]]
name = "jwt"
type = "jwt"
secret = "shared-hs256-secret"         # jwt：仅 HS256，拒绝 none/其他 alg
issuer = "zl"                          # 可选：校验 iss
audience = "api"                       # 可选：校验 aud（字符串或字符串数组）
leeway_secs = 5                        # 可选：exp/nbf 时钟偏差容忍（0..86400）
```

- `type` 缺省按 `basic`，非法值告警后保持默认；basic 凭据必须含 `:` 且用户名非空，bearer 令牌列表非空，jwt 密钥非空；策略数上限 32。
- `type` 取值非法（非 basic/bearer/jwt）配置校验期直接拒绝（`InvalidAuthPolicyType`），不会静默回退。
- JWT 必须包含 `exp`（过期拒绝），可选 `nbf`；签名使用 HMAC-SHA256 常量时间比较；Authorization 方案须为 `Bearer`（大小写不敏感）。
- 401 响应携带 `WWW-Authenticate: Basic realm="..."`（basic）或 `Bearer realm="..."`（bearer/jwt），正文不包含凭据。
- 支持 SIGHUP 热加载（随运行时表快照换代）；摘要：鉴权仅支持 Basic/Bearer/HS256 JWT，未实现 OAuth/OIDC 与 forward-auth 外发请求。

## 7. `[guard]`（令牌桶限流，默认关）

`enabled`(false)、`rate`(0，req/s)、`burst`(0，取 rate)、`per_ip_rate`(0，0=关 per-IP 维度)、`per_ip_burst`(0)、`per_ip_slots`(4096，2 的幂，范围 `[64,4096]`)、`per_ip_probe`(16，范围 `[1,128]`)。算法与接线见 [09-过滤器与安全](09-filters-security.md)。`per_ip_slots` 变更会清空既有 per-IP 桶状态。

## 8. `[firewall]`（L3/L4 CIDR 黑白名单，默认关）

`enabled`(false)、`blacklist`（逗号分隔 IPv4/IPv6 CIDR 拒绝名单，如 `"192.0.2.10, 10.0.0.0/8, 2001:db8::/32"`；裸地址视为 /32 或 /128）、`allowlist`（逗号分隔 IPv4/IPv6 CIDR 允许名单，可选）、`unknown_peer`（`"reject"` 默认，可选 `"allow"`）、`max_entries`（1024，两个名单各自运行时上限 `[1,1024]`）。判定：`deny` 命中即拒绝；`allowlist` 非空时仅允许命中项且未知对端（`peer_known=false`）一律拒绝；`allowlist` 为空时未知对端按 `unknown_peer` 处理。posix 后端支持 IPv4 与原生 IPv6 对端身份（H1/H2）；H3 对端地址由 QUIC 引擎透传 IPv4 + 原生 IPv6（native/hybrid），zlstack 后端在 daemon peer passthrough v2 下 IPv4/IPv6 可用，仅旧 daemon 仍无对端身份（`enabled=true` 时启动/热加载打印 `[WARN]`：对未知来源 blacklist 不生效，`unknown_peer=reject` 或非空 `allowlist` 将拒绝这些请求）；per-IP 令牌桶支持 IPv6 键。`enabled=false` 时策略不生效；非法 CIDR 条目告警跳过。示例：

```toml
[firewall]
enabled = true
blacklist = "192.0.2.10, 10.1.0.0/16, 2001:db8::/32"
allowlist = "10.0.0.0/8, 2001:db8:1::/48"
unknown_peer = "reject"
```

## 9. `[logging]`、`[access_log]` 与 `[metrics]`

- `[logging] level`（默认 `warn`）：运行期日志级别过滤，取值 `error`/`warn`/`info`；编译期上限为 `info`（`debug`/`trace` 未编入，会被钳制为 `info` 并告警）。启动与 SIGHUP 热加载均经 `core/log_level.zig` 立即生效。其余 `[logging]` 键忽略并告警。
- `[access_log] enabled`（默认 `false`）：启动时注入运行时开关；`[access_log].path` 指定日志绝对路径（默认 `/tmp/zlwebserver_access.log`，0644、`O_NOFOLLOW`）。SIGHUP 会关闭并重开文件，可用于日志轮转（rename 后 reload）。等价环境变量 `ZLWEBSERVER_ACCESS_LOG=true` 与 `ZLWEBSERVER_ACCESS_LOG_PATH`。
- `[access_log]` 内置轮转：`max_size_bytes`（0=不按大小轮转，默认 0）、`keep_files`（保留 `path.1..path.N`，默认 5）、`max_age_secs`（轮转文件按 mtime 清理，0=不清理）。写入时超过 `max_size_bytes` 触发滚动，均在写锁内完成，支持 SIGHUP 热加载。
- `[metrics].proc_dir`（默认 `""`）：proc 快照目录（`metrics`、`timeout`、`app_stage`）。优先级为 **TOML `[metrics].proc_dir` > `ZLWEBSERVER_RUN_DIR` > 按后端默认目录**（zlstack 构建 `/var/run/zlstack`，否则 `/var/run/zlwebserver`）；空值即走后续回退。
- `[metrics]` Prometheus 端点（默认关闭）：`http_enabled`(false) 在主 H1 监听上以 `http_path`（默认 `/metrics`）返回 Prometheus 文本（`zlwebserver_*`，含代理上游组健康水位 `zlwebserver_upstreams_total{group="..."}` 与 `zlwebserver_upstreams_healthy{group="..."}`）。`allowlist` 为逗号分隔 IPv4：**空 = 允许任意已知对端**，未知对端一律 403；非空仅允许所列 IP（其余 403）。`allow_unknown_peer`(false) 决定无 IPv4 身份（`peer_known=false`，如部分 posix/zlstack 后端）的对端是否放行；默认拒绝，需本地/无身份后端访问时显式置 true。仅 H1；独立监听为后续项。启动与 SIGHUP 热加载均生效。

```toml
[metrics]
proc_dir = "/var/run/zlwebserver"
http_enabled = true
http_path = "/metrics"
allowlist = "127.0.0.1,10.0.0.5"
allow_unknown_peer = false
```

## 10. 环境变量覆盖（实测 grep 汇总）

共 66 个 `ZLWEBSERVER_*` 名字（含 `ZLWEBSERVER_CONFIG` / `ZLWEBSERVER_CONFIG_FILE` 两个定位项）。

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
| `ZLWEBSERVER_CLEANUP_INTERVAL_SECS` | 历史字段已废弃；设置时启动告警一次 | 改用 `[tuning].tcp_cleanup_interval_ms` / `ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS` |
| `ZLWEBSERVER_ACCESS_LOG` / `ZLWEBSERVER_ACCESS_LOG_PATH` | 访问日志开关/路径（同 `[access_log]`） | `false` / `/tmp/zlwebserver_access.log` |
| `ZLWEBSERVER_ENABLE_TLS` / `ZLWEBSERVER_TLS_CERT_FILE` / `ZLWEBSERVER_TLS_KEY_FILE` | TLS 开关与证书路径 | cfg.tls |
| `ZLWEBSERVER_IDLE_TIMEOUT_SECS` / `ZLWEBSERVER_KEEPALIVE_TIMEOUT_SECS` | 空闲/KA 超时 | cfg.keepalive |
| `ZLWEBSERVER_KEEPALIVE_MAX_REQUESTS` | 单连接请求上限 | cfg.keepalive |
| `ZLWEBSERVER_MAX_HEADER_BYTES` | H1 请求行 + 头部字节上限 | 16384 |
| `ZLWEBSERVER_STATIC_MAX_AGE_SECS` | H1 静态响应 Cache-Control max-age | 3600 |
| `ZLWEBSERVER_ALT_SVC_MAX_AGE_SECS` / `ZLWEBSERVER_ALT_SVC_PERSIST` | Alt-Svc `ma` / `persist` | 86400 / true |
| `ZLWEBSERVER_DNS_TIMEOUT_MS` | 上游域名解析超时（同 `[proxy].dns_timeout_ms`） | 5000 |
| `ZLWEBSERVER_TCP_CLEANUP_INTERVAL_MS` / `ZLWEBSERVER_QUIC_CLEANUP_INTERVAL_MS` | TCP/QUIC 清理节拍（同 `[tuning]`） | 10 / 1 |
| `ZLWEBSERVER_QUIC_IDLE_TIMEOUT_MS` / `ZLWEBSERVER_QUIC_INITIAL_RTT_MS` / `ZLWEBSERVER_QUIC_MAX_ACK_DELAY_MS` / `ZLWEBSERVER_QUIC_ACK_FREQUENCY` / `ZLWEBSERVER_QUIC_ENABLE_PACING` / `ZLWEBSERVER_QUIC_PACING_BURST_PACKETS` / `ZLWEBSERVER_QUIC_INITIAL_PTU` / `ZLWEBSERVER_QUIC_MAX_PTU` | `[quic]` 传输参数 | 同 `[quic]` 表 |
| `ZLWEBSERVER_PROXY_MAX_UPSTREAMS` / `ZLWEBSERVER_PROXY_UNHEALTHY_AFTER` | 上游表上限 / 不健康阈值 | 64 / 3 |
| `ZLWEBSERVER_PROXY_DNS_POLL_INTERVAL_US` / `ZLWEBSERVER_PROXY_DNS_RETRY_INTERVAL_US` | 用户态 DNS 轮询/重试间隔 | 1000 / 500 |
| `ZLWEBSERVER_GUARD_PER_IP_SLOTS` / `ZLWEBSERVER_GUARD_PER_IP_PROBE` | per-IP 桶槽数 / 探测上限 | 4096 / 16 |
| `ZLWEBSERVER_FIREWALL_MAX_ENTRIES` | 黑名单运行时容量 | 1024 |
| `ZLWEBSERVER_H2_MAX_HEADERS` / `ZLWEBSERVER_H2_MAX_HEADER_BLOCK_BYTES` | H2 头字段数 / 头块字节上限 | 128 / 65536 |
| `ZLWEBSERVER_H3_MAX_REQUEST_HEADERS` / `ZLWEBSERVER_H3_MAX_RESPONSE_HEADERS` | H3 请求/响应头条目上限 | 64 / 32 |
| `ZLWEBSERVER_METRICS_INTERVAL_MS` / `ZLWEBSERVER_MALLOC_TRIM_TICKS` / `ZLWEBSERVER_DRAIN_POLL_INTERVAL_MS` | 维护线程与排空节拍 | 1000 / 5 / 100 |
| `ZLWEBSERVER_TOTAL_CPUS` | 绑核 CPU 数上限 | 进程 affinity 掩码 |
| `ZWSPROXY_DIAG` | 存在即开启：每秒转储桥接态连接诊断 | 关 |

环境变量覆盖仅在**初始加载**时应用（main_env.zig `applyEnvOverrides`，由 main_boot.zig 初始加载调用），SIGHUP 热加载不重放 env。

## 11. 热加载矩阵（SIGHUP）

`ConfigManager` 原子指针交换 + **延迟一代回收**（旧配置保留到下一次 reload 再 free，规避读线程 UAF）；reload 由主循环执行（信号处理器仅置标志）。

| 项 | 热加载 | 依据 |
|----|--------|------|
| `[guard]` 全部（含 `per_ip_slots`/`per_ip_probe`） | ✅ | 主循环重放 `guard.configurePerIpLimits`/`configure`（main_lifecycle.zig `applyHotReload`） |
| `[firewall]`（含 `blacklist`/`allowlist`/`unknown_peer`/`max_entries`） | ✅ | 主循环调用 `setMaxEntries`/`configureRules`，读写同步保护热更新 |
| `max_body_bytes` | ✅ | main_lifecycle.zig `applyHotReload` |
| `max_header_bytes` | ✅ | main_lifecycle.zig `applyHotReload` |
| `static_max_age_secs` / `alt_svc_*` | ✅ | `runtime_tuning.apply` 重写 `ServerContext` 与 Alt-Svc 模板，后续响应生效 |
| `static_runtime_compress` / `static_runtime_compress_{min,max}_bytes` | ✅ | `runtime_tuning.apply` 写入 `ServerContext`（上限钳制到每线程 256 KiB 输出缓冲），后续静态响应立即生效 |
| `[tuning]` 的 `h2_max_headers` / `h2_max_header_block_bytes` / `h3_max_*` / `h2_max_streams` | ✅ | 同上；`h2_max_streams` 只影响新连接 SETTINGS |
| `[proxy]` 的 connect/bridge/buffer 超时、`unhealthy_after`、`health_check_timeout_ms`/`health_check_healthy_after`/`health_check_path`、`next_upstream_status`、DNS 超时与轮询间隔、`enabled`/`path_prefix`/`lb`/`hash_key`/`sticky_cookie`/`sticky_ttl_secs` | ✅ | `runtime_tuning.apply` 更新 `ProxyParams`/探活路径/DNS；`applyHotReload` 更新开关与前缀并重建默认组/上游组快照（`lb`/hash/粘性配置对新建快照生效，健康检查每轮读取最新参数） |
| `[proxy].upstream_verify_tls` / `upstream_ca_file` / mTLS 客户端凭据 | ❌ | 启动期快照进 `ProxyState`（信任库/凭据预加载），变更需重启 |
| `[[upstream_groups]]` / `[[upstreams]]`（节点、组、权重、组级 lb/threshold） | ✅ | `buildRuntimeTables` 重建运行时表快照并原子换代；旧快照保留供在途请求读取；H2/H3 回源会话池按代际过滤并回收旧空闲会话；健康检查读取当前快照 |
| `[[locations]]`（含 `auth`/`allow`/`deny`/`cache_ttl_secs`/头操作/参数覆盖） | ✅ | 同上（运行时表快照换代；缓存键含代际，新请求不命中旧代际条目） |
| `[[auth_policies]]` | ✅ | 同上（策略与凭据拷贝进快照静态池） |
| `[[redirects]]` / `[[headers]]` / `[[rewrites]]` / `[[sites]]` | ✅ | 同上（站点根目录/代理前缀随快照生效；证书轮换仍走既有 TLS 重载路径） |
| `[quic]` 传输参数 | ❌ 需重启 | Worker 初始化时注入 QUIC 引擎 |
| `[tuning]` 的 metrics/trim/drain 节拍、`drain_timeout_secs`、`idle_sleep_*` 退避阈值、`active_spin_count` | ✅ | 维护线程每轮读取原子字段；drain 节拍/超时读取 `ServerContext`；退避阈值与 `active_spin_count` 经 `worker_wait` 原子热更新 |
| `[access_log]` | ✅ | `access_log.configureFor` 关闭并重开文件（支持轮转） |
| `[tls]` 的 `cert_file` / `key_file` / `ocsp_file` | ✅（TCP/TLS 与 HTTP/3） | `applyHotReload` 调用 `TlsEngine.reloadCredentials`（TCP 新握手立即生效，存量连接按引用计数继续用旧凭据），并发布证书代际；各 Worker 在下一轮事件循环重建 QUIC provider（不重建引擎、不丢连接状态） |
| `[tls].client_auth` / `client_ca_file` | ❌ 需重启 | 启动期快照进 TlsEngine；未纳入 SIGHUP 重放 |
| `[keepalive]` / `[tls]` 的启停、端口、套件 / workers / 容量 / `static_root` / `[[routes]]` | ❌ 需重启 | 监听套接字、TLS 引擎启停/套件、Worker 拓扑、静态根目录与动态路由表在启动期装配，未纳入 SIGHUP 重放 |
| `[[sites]]` 站点证书增删/路径变更（HTTP/3） | ❌ 需重启（内容轮换除外） | TCP/TLS 站点证书随 SIGHUP 重放；HTTP/3 站点证书集合启动期确定，SIGHUP 仅按原路径轮换内容 |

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
| `quic_port` | Alt-Svc 重渲染（`runtime_tuning.apply`，启动与热加载共用）与 Worker init | ✅ |
| `max_concurrent_streams` | Worker init → QUIC 引擎 | ✅ |
| `worker_capacity` | `TcpConnPool.init(capacity)` | ✅ |
| `max_conns_per_worker` | Worker 接受连接门限 | TOML 生效；env 优先，并受 worker 容量与缓冲池上限限制 |
| `enable_http3` | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) `initHttp3Resources`（`build_options.http3` 与配置双重门控） | ✅（需 `-Dhttp3=true` 构建） |
| `dual_stack_enabled` | —（键已移除） | ❌ 已移除；旧键按未知键告警 |
| `[access_log]` enabled / path / max_size_bytes / keep_files / max_age_secs | main 启动与 `applyHotReload` 的 `access_log.configureFor`/`configureRotationFor` | ✅（SIGHUP 重开文件 + 轮转参数热加载） |
| `max_body_bytes` | `parser_gen.max_body_bytes`（`runtime_tuning.apply`，启动与热加载共用） | ✅ |
| `max_header_bytes` | `parser_gen.max_header_bytes`（`runtime_tuning.apply`，启动与热加载共用） | ✅ |
| `static_max_age_secs` | `runtime_tuning.apply` → `server_context.setStaticCacheMaxAgeSecs` → `static.zig` 头部构造 | ✅（含热加载） |
| `static_runtime_compress` / `static_runtime_compress_{min,max}_bytes` | `runtime_tuning.apply` → `ServerContext` → [runtime_compress.zig](../../src/handler/runtime_compress.zig)（H1 [static.zig](../../src/handler/static.zig) 与 H2/H3 [router_gen.zig](../../src/router/router_gen.zig) 共用策略） | ✅（含热加载） |
| `alt_svc_max_age_secs` / `alt_svc_persist` | `router_gen.configureAltSvcFor` / H3 `adapter.configureAltSvcFor`（启动与热加载共用 `runtime_tuning.apply`） | ✅（含热加载） |
| `[quic]` 6 键 | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) `initHttp3Resources` → `QuicConfig`；`initial_ptu` 受 worker `QUIC_TX_MTU` 上限约束 | ✅（需重启） |
| `[keepalive]` 两项 | [worker_ops_init.zig](../../src/core/worker_ops_init.zig) | ✅ |
| `[tuning]` 全部 | `decouple_state.applyTuning`（main_boot.zig `wireTuning`，**仅 decouple 模式**）+ pipeline 采样率 + `setZeroCopyTx`；`h2_max_streams`/`h2_max_headers`/`h2_max_header_block_bytes`/`h3_max_*` 经 `runtime_tuning.apply` 写入 `server_ctx`（含热加载）；`metrics_interval_ms`/`malloc_trim_every_ticks`/`drain_poll_interval_ms`/`drain_timeout_secs` 经原子字段与 `ServerContext` 热加载 | ✅（含热加载） |
| `[metrics].proc_dir` | main_lifecycle.zig `resolveRunDir`（高于 `ZLWEBSERVER_RUN_DIR`） | ✅（默认空，走回退） |
| `[metrics].http_enabled` / `http_path` / `allowlist` | main_lifecycle.zig `metrics.configureHttp`（启动 + SIGHUP） | ✅（含热加载；H1） |
| `[tls]` 的 `enabled` / `port` / `cipher_suite` | main_boot.zig `initTlsEngine`（setup 参数） | ✅ |
| `[tls]` 的 `cert_file` / `key_file` / `ocsp_file` | `TlsEngine.setup` → `quic_credentials.createWithOcsp`；握手使用 `credentials.cert_entries`/`ocsp_response` | ✅（EC 链 ≤7600B，ML-DSA 叶+CA 链 ≤12000B；`ocsp_file` 可选，DER staple） |
| `[tls]` 的 `min_version` / `prefer_hardware_offload` | —（键已移除） | ❌ 已移除；旧键按未知键告警 |
| `[proxy]` 全部键 / `[[upstreams]]` (含 `weight`) / `[[upstream_groups]]`（含组级 `lb`/`unhealthy_after`/粘性配置） | `runtime_tuning.apply` → `ProxyParams`/DNS pacing/探活路径；`applyHotReload` 重建运行时表快照（含 `max_upstreams`/`path_prefix`/组与节点） | ✅（运行参数与路由/上游表热加载；`upstream_verify_tls`/CA/客户端凭据需重启） |
| `[[locations]]`（含 `auth`/`allow`/`deny`/`cache_ttl_secs`） / `[[auth_policies]]` / `[firewall].allowlist` | `router/route_table.zig` → `ServerContext` 运行时表快照；`filter/preflight.zig` 门禁；`handler/proxy_cache.zig` 缓存 | ✅（含热加载） |
| `[guard]` / `[firewall]` | main_boot.zig `wireFilters`、main_lifecycle.zig `applyHotReload` | ✅（含热加载） |
| `[logging] level` | `runtime_tuning.apply` → `core/log_level.set`（`main.zig` filterLog 读取） | ✅（启动 + SIGHUP 热加载；编译期上限 info） |
| `driver` 键 | config_parse.zig `setDriver` → main_env.zig `resolveDriver` | ✅（配置优先，`ZLWEBSERVER_DRIVER` 仅兜底） |

关键含义：

1. 想改每 Worker 连接上限：TOML `max_conns_per_worker` 与环境变量 `ZLWEBSERVER_MAX_CONNS_PER_WORKER` 均生效（env 优先），但实际门限仍受 worker 容量与 8192 缓冲池上限约束（见 [18](18-performance-capacity.md) §2）。
2. HTTP/3 需 `-Dhttp3=true` 构建且 `enable_http3=true`（TOML/env）才初始化数据面；两者缺一都不会启用。
3. `[tuning]` 的 `control_*`、`reap_batch_size`、`adaptive_spin_count` 仅在 `ZLWEBSERVER_DRIVER=user`（decoupled）下生效；posix / user-direct 走各自驱动参数。
4. TLS/QUIC 证书由 `[tls].cert_file` / `key_file` 经 `quic_credentials.create` 加载并在握手中使用；文件不存在/不可读会被 `validate()` 阻断，EC 链 >7600B 或 ML-DSA 链 >12000B 会拒绝启动。验证方式为 `openssl s_client`（ML-DSA 需纯 Zig 客户端）。
5. 静态头缓存布局是编译期容量：`-Dstatic-inline-max-bytes` / `-Dstatic-cache-key-max` / `-Dstatic-cache-slots`，默认 4096 / 256 / 4；也可用 `allow-hardcoded` 之外的构建参数整体重建。

## 相关页面

[Home](Home.md) ｜ [04-线程模型与调度](04-threading-scheduling.md) ｜ [10-可观测性与运维](10-observability-operations.md)
