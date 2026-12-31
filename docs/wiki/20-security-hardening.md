# 20 — 安全加固基线

> 读者：安全评审 / 上线前检查。本文只写**代码里能验证的事实**与**据此推导的加固动作**，不宣称任何未实现的安全能力。
> 机制细节见 [09-过滤器与安全](09-filters-security.md)，协议边界见 [14-协议合规矩阵](14-protocol-compliance.md)，错误响应字节见 [16](16-http-api-reference.md) §3.6。

## 1. 信任边界与暴露面

| 入口 | 默认端口 | 协议 | 默认状态 | 可否只绑回环 |
|------|----------|------|----------|--------------|
| HTTP/2 + HTTP/1.1 明文 | 8080 | TCP | **开** | ❌ 无 bind 地址配置 |
| HTTPS（TLS 1.3） | 8443 | TCP | 由 `[tls].enabled`（仓库 toml 为 true） | ❌ 同上 |
| HTTP/3（QUIC） | 9443 | UDP | 编译期 `-Dhttp3` | ❌ 同上 |

监听调用是 `Net.listenOnAllShards(cfg.port)` / `(cfg.tls.port)`（[main_boot.zig](../../src/main_boot.zig) `startListeners`），**配置里没有 bind 地址字段** → 服务必然监听设备全部地址。要限制来源只能靠主机防火墙 / 网络命名空间 / 前置负载均衡（这也是 `[firewall]` 之外的第一道边界）。

本地面（非网络）：
- 指标快照 `/var/run/{zlstack,zlwebserver}/{metrics,timeout,app_stage}`，文件模式 **0644**（[metrics.zig](../../src/filter/metrics.zig) `writeProcFile`）→ 同机任意用户可读（内容为计数，无请求内容）。
- 访问日志（若启用）默认 `/tmp/zlwebserver_access.log`（可由 `[access_log].path` 覆盖），**0644**、`O_NOFOLLOW`（[access_log.zig](../../src/filter/access_log.zig) `AccessLogFilter`）。

**没有管理面**：无 metrics HTTP 端点、无 admin/debug 路由、无远程配置接口（热加载只认 SIGHUP）。

## 2. 认证与授权：**不存在**

- 全仓无鉴权实现：`grep -rn "Authorization" src` 只命中两类——[filter/plugins.zig](../../src/filter/plugins.zig) 里未接线的演示 `AuthFilter` 注释，以及 HPACK 静态表中的 `:authority` 伪头（[hpack.zig](../../src/protocol/http2/hpack.zig) 静态表）；**无任何凭据校验逻辑**。
- [filter/plugins.zig](../../src/filter/plugins.zig) 里的 Auth/Compression 插件是**演示代码、无调用方**，保留作后续插件机制参考（[15](15-limitations-roadmap.md) §3）。
- 也没有写文件能力：`POST /echo` 只回显 body（`text/plain`），无上传落盘路径、无目录列表生成。

→ **结论**：任何需要身份的场景必须在**前置网关**（Nginx/Envoy/API 网关）或**自定义 Handler** 里做，不能指望本服务。

## 3. 传输安全

| 项 | 事实 | 位置 |
|----|------|------|
| 协议版本 | **仅 TLS 1.3**；`min_version` 已移除（旧键按未知键告警，写 1.2 也无效） | [tls_engine.zig](../../src/protocol/tls/tls_engine.zig)、[15](15-limitations-roadmap.md) §2 |
| 可选套件 | `mlkem768_x25519`（默认，后量子混合）/`aes_128_gcm`/`aes_256_gcm`/`chacha20_poly1305`/`sm4_gcm`（经典与国密仅显式可选） | [tls_engine.zig](../../src/protocol/tls/tls_engine.zig) `parseCipherSuite` |
| **套件名拼错** | **静默回落后量子默认 `mlkem768_x25519_sha256`**，不报错 | 同上 `parseCipherSuite` 的 `else` 分支 |
| 记录层 | 入向记录超 RFC 上限 fail-closed 断连；出向按 16KiB 分片 | tls_engine 的 `MAX_RECORD_WIRE` 校验、[06](06-protocols.md) §4.2 |
| **实际出示的证书** | 由 `[tls].cert_file` 经 `quic_credentials.create` 加载，握手 `buildServerHelloResponseWithChain` 使用该证书链；仓库样例为 `certs/server.crt`（ECDSA P-256，CN=`TEST-ONLY-INSECURE-localhost`） | [tls_engine.zig](../../src/protocol/tls/tls_engine.zig) `setup`、[quic_credentials.zig](../../src/core/quic_credentials.zig) |
| `[tls].cert_file` / `key_file` / `ocsp_file` | **参与握手**：`setup` 校验并加载证书链/私钥（EC 链 ≤7600B，ML-DSA 叶+CA/中间 CA 链 ≤12000B；EC 私钥走 OpenSSL 链校验，ML-DSA 由 zlcore 纯 Zig 加载；支持 OCSP `ocsp_file` staple；不支持真实/公共 CA 生态），握手使用加载的 `cert_entries`/`ocsp_response` 或单证书 `cert_der` | [tls_engine.zig](../../src/protocol/tls/tls_engine.zig) `setup`、[quic_credentials.zig](../../src/core/quic_credentials.zig) |
| 仓库 `certs/` | 自签 **ECDSA P-256**、CN=`TEST-ONLY-INSECURE-localhost`、明文注明 TEST-ONLY-INSECURE；作为 `[tls].cert_file/key_file` 时直接生效，仅供测试/mock 夹具 | [certs/](../../certs/)、`openssl x509 -in certs/server.crt -noout -subject -dates` |
| 私钥权限 | `server.key` 为 **0600** | `ls -l certs/` 实测 |
| 证书过期行为 | EC/OpenSSL 路径由 `quic_credentials.create` 对 notBefore/notAfter 严格校验；ML-DSA 单证书路径校验自签签名、公私钥匹配与 notBefore/notAfter，过期或未生效均拒绝；zlcore 内置证书仅用于未注入凭据的测试/回退路径 | `quic_credentials.zig`、`tls_cert.zig` |
| mTLS / 会话恢复 / 0-RTT / OCSP | mTLS 已实现（TCP/TLS 与 HTTP/3/QUIC，含实验性 ML-DSA-65 客户端证书）；会话恢复已实现（256 槽内存票据缓存/24h）；0-RTT 默认开启，票据单次消费（binder 校验后原子核销，重放/并发回落完整握手）；OCSP staple 支持（需 `[tls].ocsp_file`） | [14](14-protocol-compliance.md) §4 |

**实测对照**（posix 构建）：

```bash
openssl s_client -connect 127.0.0.1:8443 -brief
# 期望：协议 TLSv1.3、套件与 [tls].cipher_suite 一致、
#       Peer certificate 的 CN 与 [tls].cert_file 指向的证书一致
```

> 历史记录（2026-10-30）曾观察到恒出示内置 `CN=127.0.0.1`；当前实现已改为使用配置证书链。

加固动作：
1. **mTLS（可选）**：`[tls].client_auth = "require"` + `client_ca_file` 强制客户端证书，服务端校验客户端证书链与 CertificateVerify；支持 X.509 EC/RSA/Ed25519 与实验性 ML-DSA-65（ML-DSA 需 `client_ca_file` 提供 ML-DSA 锚点）；同时覆盖 TCP/TLS 与 HTTP/3/QUIC。
2. **换证可替换 `[tls].cert_file` / `key_file` 后发送 SIGHUP 热加载（TCP/TLS）**：新握手立即使用新凭据，存量连接按引用计数继续完成；HTTP/3 各 Worker 在下一轮事件循环重建 QUIC provider，引擎与连接状态不变。文件需存在且可读、EC 链 ≤7600B、ML-DSA 链 ≤12000B；私钥为 EC P-256，或实验性 ML-DSA-65（单证书/CA 链）；`ocsp_file` 可随叶证书下发 OCSP staple；zlcore 内置证书仅用于未注入凭据的测试/回退路径。
3. 用 **`openssl s_client` 看实际出示的证书与协商套件**，不要看启动日志：`TLS 引擎初始化成功…` 是 `std.log.info`（默认 `.warn` 下不可见），且打印的是配置名而非实际出示证书。
4. 默认即后量子混合 `mlkem768_x25519`；国密/经典套件（`sm4_gcm` / `aes_128_gcm` 等）仅作为可选显式配置并用目标客户端实测握手。
5. 明文 8080 若不对外，用主机防火墙只放行 8443/9443。

## 4. 访问控制（IP 维度）

| 机制 | 容量/默认 | 关键行为（安全相关） |
|------|-----------|----------------------|
| `[firewall]` 黑名单 | 默认 **1024 条**（`[firewall].max_entries` 可下调）、默认关、SIGHUP 热更 | `peer_known=false` 默认放行；`unknown_peer="reject"` 且启用时拒绝，zlstack/未知 IPv6 来源可能全部收到 403 |
| `[guard]` 全局令牌桶 | 默认关（`rate<=0`） | 三个协议都消费同一全局桶（H1 [pipeline.zig](../../src/pipeline/pipeline.zig) `applyRequestGates`；H2 session `respondStream`；H3 adapter `dispatch`） |
| `[guard]` per-IP 令牌桶 | 默认 **4096 槽/16 线性探测**（`per_ip_slots`/`per_ip_probe` 可配）、默认关 | IP 未知（`ip4==0`）或探测耗尽即**放行**（不误杀） |
| 代理外联槽池 | `proxy_slot_capacity=1024` | 满即 **fail-closed** 502，不会无限外联 |

→ 想按已知 IPv4 精确匹配黑名单，需由后端提供对端 IPv4（当前 posix 路径）；未知来源的拒绝策略按身份可用性整体生效。

## 5. 解析与输入硬化（实测）

| 面 | 限制 | 越界行为 |
|----|------|----------|
| 请求行 + 头 | 16 KiB（`max_header_bytes`，[parser_gen.zig](../../src/protocol/http1/parser_gen.zig) L5） | 413 |
| 请求体 | 1 MiB（`max_body_bytes`，可热更） | 413 |
| 定界方式 | `Content-Length` 或精确 `chunked` | 非 chunked/重复 TE → **411**；TE+CL 并存 → 400；chunk 大小/终止符/总长严格校验 |
| 走私四规则 | 多 CL 不一致、TE+CL 并存、obs-fold、非法字符 → 拒绝 | 400 + `Connection: close` |
| HPACK 解压失败 | **fail-closed**（连接级 `COMPRESSION_ERROR`，绝不降级当 `GET /`） | GOAWAY |
| 明文 H2 前体 | 非 PREFACE 即断 | 连接关闭 |
| H2 并发流 | 16（编译期 `h2_max_streams`） | `REFUSED_STREAM` |

## 6. 静态文件安全

[static.zig](../../src/handler/static.zig) 的三层防护（均为 P1-fix 后的现状）：

1. `isSafeRelPath`：拒绝含 `..` 目录段与嵌入 NUL 的路径 → 404。
2. **逐级 `openat` + `O_NOFOLLOW`**：整条路径（含中间目录）不得有软链；`www/assets -> /etc` 这类绕过已被封。
3. **消除 TOCTOU**：校验用的 fd 直接用于读取与缓存查询，不再"校验后按路径二次 open"。

其他：MIME 覆盖 `.html/.htm/.css/.js/.mjs/.json/.map/.xml/.txt/.svg/图片/字体/.wasm/.pdf/.mp4` 等，未知回落 `application/octet-stream`；不生成目录列表（映射不到常规文件即 404）。

> 注意：响应**不带** `X-Content-Type-Options: nosniff`、`Content-Security-Policy`、`HSTS`（全仓 grep 无命中）。若静态目录可能放入用户可控内容（如上传的 SVG/HTML），需在前置层补安全头。

## 7. 审计与日志的现状（缺口最大的一环）

| 项 | 现状 | 影响 |
|----|------|------|
| 访问日志 | `[access_log].enabled` 默认 `false`（[config.zig](../../src/core/config.zig)、[access_log.zig](../../src/filter/access_log.zig)）：启动时注入运行时开关 | 默认**零访问审计**；开启需配置并重启 |
| 日志内容 | `ts/phase/conn/req_seq/peer/method/path/keep_alive/rx_len/tx_len/duration_ns`，complete 行另含 `status`（从 H1 响应首行解析；`logIngress` / `logComplete`） | 含对端 IPv4（未知来源为 `-`）与状态码；无 UA/Referer；H2/H3 帧内响应无 H1 状态行，`status` 为 0 |
| 日志落盘 | `/tmp` 下 0644 + `O_NOFOLLOW` | 同机可读；重启后可能被清理 |
| 运行日志 | 编译期 `.warn`，只留 warn/err | 攻击面相关的拒绝事件多为 debug（如 backpressure），默认不可见（[17](17-troubleshooting.md) §1） |

→ `[access_log]` 已补充 `peer` 与 `status` 字段（H1 状态码可解析；H2/H3 为 0）；UA 与 H2/H3 状态码仍缺失，完整安全审计仍建议依赖**前置网关的 access log**，或按需开启 `[access_log] enabled`。

## 8. 已知安全缺口清单

| 缺口 | 依据 | 缓解 |
|------|------|------|
| 无认证/鉴权 | 全仓无 Authorization 处理；plugins 未接线 | 前置网关 / 自研 Handler |
| 无法限制监听地址 | 无 bind 配置，`listenOnAllShards` | 主机防火墙 / netns / LB |
| 未知来源策略 | 默认 `unknown_peer="reject"`；新 daemon 的 zlstack IPv4/IPv6 已知对端正常匹配，仅旧 daemon 为 `peer_known=false` | 需明确未知来源是拒绝还是放行；旧 daemon 按 IP 防护用 posix 后端/上游 ACL |
| **证书链上限（TCP 单记录）** | EC 链 >7600B 或 ML-DSA 链 >12000B → `TlsCertificateChainTooLarge` | 裁剪中间证书、改用单证书，或前置网关终止 TLS |
| 套件名静默回落 | `parseCipherSuite` 的 `else` → `mlkem768_x25519_sha256` | 用支持混合 KEX 的客户端核对实际协商套件 |
| 访问日志默认关闭且字段少 | `[access_log].enabled=false` | 前置网关审计 |
| 无安全响应头（nosniff/CSP/HSTS） | 全仓 grep 无命中 | 前置层 `add_header` |
| 代理上游为明文 TCP | 桥只做字节转发，不校验上游 TLS | 上游同机/内网；或前置 TLS 终止 |
| 0-RTT 票据重放防护依赖单次核销（默认开启） | [14](14-protocol-compliance.md) §4 | 票据按 worker 独立，跨 worker 未知票据直接回落完整握手；对非幂等端点或强合规场景显式设 `enable_0rtt=false`，或置于仅幂等请求的入口之后 |
| 精确路由不按方法分派（静态已实现 405/OPTIONS，`HEAD` 三协议只回头部） | [16](16-http-api-reference.md) §5 | 不依赖精确路由的方法做鉴权判断 |

## 9. 生产硬化清单（按顺序执行）

**编译期**
- [ ] `-Dhttp3` 按需：不需要 H3 就关掉（`-Dhttp3=false`），减少 UDP 暴露面。
- [ ] 需要访问审计则配置 `[access_log] enabled=true`（并补 `peer_ip4`/状态码字段）。
- [ ] 保持 zlcore 的 `enable_deprecated_direct` 默认 `false`（本仓 `build.zig` 未透出该 CLI 开关，正常构建不会误开）。

**配置**
- [ ] **确认证书来源**：`[tls].cert_file/key_file` 指向预期证书，且 `openssl s_client` 出示的 CN 与之一致。
- [ ] **确认证书未过期**：`quic_credentials.create` 启动时校验 notBefore/notAfter，过期会拒绝加载。
- [ ] `[tls].cipher_suite` 默认 `mlkem768_x25519`；仅兼容旧客户端时显式设为 `aes_128_gcm`（拼错会静默回落后量子默认）。
- [ ] `[guard]` 开启全局 `rate` + `per_ip_rate`（需 posix 后端才有真实 IP）。
- [ ] `[firewall]` 填黑名单并 `kill -HUP` 热更（`max_entries` 上限，默认 1024 条）。
- [ ] `static_root` 指向只读目录，内容来源可信。
- [ ] `max_body_bytes` 按业务下调（默认 1 MiB）。

**系统**
- [ ] 防火墙只放行 8443/9443；8080 仅内网或关闭。
- [ ] `/tmp` 与 `/var/run` 权限收紧；日志目录不要 world-writable。
- [ ] 进程降权（当前启动脚本以调用者身份运行，未做 setuid/chroot/seccomp）。

**前置网关**
- [ ] 认证/鉴权、安全响应头、访问日志、WAF 规则。
- [ ] 若用 zlstack 后端，IP 维度策略全部下沉到网关。

## 10. 验收命令

```bash
# 1) 监听面：确认只暴露预期端口（注意无法只绑回环）
ss -lntup | grep -E ':8080|:8443|:9443'

# 2) 实际协商套件 + 实际出示的证书（唯一可信来源）
echo | openssl s_client -connect 127.0.0.1:8443 -brief 2>&1 | head -8
# 预期：TLSv1.3 / 与 [tls].cipher_suite 一致的套件 / Peer certificate 的 CN 与 certs/server.crt 一致

# 3) 对比仓库证书（说明"配置了但没生效"）
openssl x509 -in certs/server.crt -noout -subject -dates
stat -c '%a %n' certs/server.key

# 4) 静态遍历/软链防护
curl -s -o /dev/null -w '%{http_code}\n' 'localhost:8080/../etc/passwd'   # 404
curl -s -o /dev/null -w '%{http_code}\n' 'localhost:8080/%00'             # 404

# 5) 安全头缺失（预期：无输出）
curl -sI localhost:8443/ -k | grep -Ei 'strict-transport|x-content-type|content-security'

# 6) 无鉴权（预期：无 Authorization 也照常 200）
curl -s localhost:8080/api/status
```

## 相关页面

[Home](Home.md) ｜ [09-过滤器与安全](09-filters-security.md) ｜ [14-协议合规矩阵](14-protocol-compliance.md) ｜ [16-对外 HTTP 接口参考](16-http-api-reference.md) ｜ [19-升级、迁移与兼容指南](19-migration-compatibility.md)
