# zlwebserver Wiki 首页

状态：CURRENT（2026-12-31 源码核查）

基于 zlcore 抽象层、可运行于用户态网络后端的 HTTP 服务器（A+B+C 混合架构）。

> 本 Wiki 全部基于源码实测编写（Zig 0.16.0，2026-12-31 源码核查）。量化数据均可通过文中给出的命令复现；
> 未实现/未接线能力在 [12-源码地图与术语表](12-source-map-glossary.md) 中逐文件标注，负面清单汇总于 [15-限制与路线图](15-limitations-roadmap.md)。

## 文档目录

| 编号 | 文档 | 内容 |
|------|------|------|
| 01 | [项目概览](01-overview.md) | 定位、核心特性、功能接入状态、快速开始 |
| 02 | [构建与部署](02-build-deploy.md) | build.zig 选项、双后端、依赖关系、部署脚本 |
| 03 | [架构总览](03-architecture.md) | A+B+C 混合架构、三层模块栈、目录结构 |
| 04 | [线程模型与调度](04-threading-scheduling.md) | main 启动流程、Worker 绑核事件循环、解耦适配器 |
| 05 | [请求流水线](05-request-pipeline.md) | ConnectionState 状态机、Pipeline 驱动、RequestContext |
| 06 | [协议栈](06-protocols.md) | HTTP/1.1 解析器、HTTP/2 会话、HTTP/3+QUIC、TLS 1.3 |
| 07 | [路由与业务处理器](07-routing-handlers.md) | 编译期路由表、分发顺序、静态文件、反向代理 |
| 08 | [配置参考](08-configuration.md) | TOML 全部字段、默认值、环境变量覆盖、热加载矩阵 |
| 09 | [过滤器与安全](09-filters-security.md) | 令牌桶限流、per-IP、防火墙、访问日志、插件示例 |
| 10 | [可观测性与运维](10-observability-operations.md) | 指标输出、proc 导出、Watchdog、优雅关闭、信号 |
| 11 | [测试与验证指南](11-testing-validation.md) | 测试体系、测试计数、e2e 脚本、压测入口 |
| 12 | [源码地图与术语表](12-source-map-glossary.md) | 全量文件清单（含接线状态）、术语表 |
| 13 | [开发者接口与扩展契约](13-api-extension.md) | Handler/Filter 接线点、Socket 后端契约、配置接线流程 |
| 14 | [协议合规矩阵](14-protocol-compliance.md) | RFC 逐项状态、H2 帧矩阵、TLS 能力边界、不支持项汇总 |
| 15 | [限制与路线图](15-limitations-roadmap.md) | 死配置、未接线模块、已知风险、文档漂移、选型建议 |
| 16 | [对外 HTTP 接口参考](16-http-api-reference.md) | 监听入口、路由总表、逐接口响应字节、状态码全集、三协议差异 |
| 17 | [故障排查手册](17-troubleshooting.md) | 日志为何为空、诊断工具箱、症状速查、日志关键字 |
| 18 | [性能与容量规划](18-performance-capacity.md) | 每 Worker 内存、连接上限真相、代理放大、tuning 生效面、压测入口 |
| 19 | [升级、迁移与兼容指南](19-migration-compatibility.md) | 旧配置迁移、构建选项、驱动能力矩阵、契约变化、升级 Runbook、回滚 |
| 20 | [安全加固基线](20-security-hardening.md) | 信任边界与暴露面、无鉴权现状、TLS 证书真相、IP 访问控制、解析硬化、审计缺口、加固清单 |
| 21 | [解耦适配器内部架构](21-decoupled-adapter-internals.md) | 五模块分层、路由表、事件 handoff、数据流转路径、P3-MEM 优化 |
| 22 | [内存管理与缓冲池](22-memory-management.md) | BufferPool mmap 大页、TcpConnPool、RequestContext 内存布局、ConnRoute 路由表、malloc_trim |
| 23 | [并发原语与无锁数据结构](23-concurrency-primitives.md) | Vyukov MPMC Queue、MpscQueue、SpinLock、原子统计、cache-line 对齐 |
| 24 | [错误处理与容错机制](24-error-handling-resilience.md) | 协议/业务/系统三层错误处理、资源耗尽、fail-safe/fail-closed 原则、日志纪律 |
| 25 | [开发指南与代码规范](25-development-guide.md) | P0/P1/P2-fix 标记体系、Phase 拆分规范、fail-safe 原则、双后端验证、Zig 0.16 注意事项 |

## 项目速览（实测数据）

- 源码规模：`src/` 下 **160 个 .zig 文件、54,401 行**（`find src -name '*.zig' | wc -l` / `xargs wc -l`，2026-12-31）
- 顶层测试：**582 个**（580 个命名测试 + 2 个匿名 `test {` 块，2026-12-31）
- 本 Wiki：**27 页**（`docs/wiki/*.md`）
- 依赖边：`build.zig.zon` 仅依赖 `zlcore`；2026-12 起不再直接依赖/链接 zlstack、zlquic，源码中无 `@import("zlstack")`、无 `extern fn`（QUIC 类型由 zlcore 单向拉入）
- 生产路由：`/`、`/api/status`、`/echo` 三条精确路由 + 代理前缀 + 静态回退
- 后端：zlstack（user / user-direct / decoupled）与 posix 内核栈容灾，配置文件 `driver` 键切换（未配置时兼容 `ZLWEBSERVER_DRIVER`）
- 协议：HTTP/1.1 / HTTP/2 / HTTP/3(QUIC) / TLS 1.3（纯 Zig，已移除 OpenSSL）
- 配置：`Config` 顶层字段见 [08](08-configuration.md)；66 个 `ZLWEBSERVER_*` 环境变量名（含 `ZLWEBSERVER_CONFIG` / `ZLWEBSERVER_CONFIG_FILE` 两个定位项）

> 阅读建议：先看 [01-项目概览](01-overview.md) 建立全局认识；调用方看 [16-对外 HTTP 接口参考](16-http-api-reference.md)；从旧版本/旧文档迁移看 [19](19-migration-compatibility.md)；二次开发者直达 [13-开发者接口与扩展契约](13-api-extension.md) 与 [25-开发指南](25-development-guide.md)；选型/上线前必读 [15-限制与路线图](15-limitations-roadmap.md) 与 [20-安全加固基线](20-security-hardening.md)；容量评估看 [18](18-performance-capacity.md)；异常排障直接翻 [17-故障排查手册](17-troubleshooting.md)；深入理解解耦架构看 [21](21-decoupled-adapter-internals.md)、内存管理看 [22](22-memory-management.md)、并发原语看 [23](23-concurrency-primitives.md)、容错机制看 [24](24-error-handling-resilience.md)。

## 相关外部文档

- 中文速览：[../overview.md](../overview.md)
- 英文概览（English overview）：[../overview_en.md](../overview_en.md)
- 原设计文档（保留）：[../08_proxy_wiring_design.md](../08_proxy_wiring_design.md)（代理/WS/gRPC 接线设计稿，TARGET）
- 旧编号文档（`01_guide` / `02_architecture` / `04_config` / `06_operations` / `07_tuning` / `api-alignment` / `flow-request-pipeline` 中英共 14 篇）已移除：内容与 Wiki 重合且部分命令/模块已漂移，统一以本 Wiki 为唯一事实来源。
- 平台层（zlstack）压测与双机基准：[../../../zlstack/scripts/bench/http/run_stepped_bench.sh](../../../zlstack/scripts/bench/http/run_stepped_bench.sh)、[../../../zlstack/docs/dual-host-benchmark.md](../../../zlstack/docs/dual-host-benchmark.md)
- 项目 README：[../../README.md](../../README.md)
