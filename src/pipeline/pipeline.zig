//! HTTP 请求处理流水线。
// ============================================================================
// HTTP 请求处理流水线 (Pipeline)
// 状态机驱动的请求处理流水线
//
// 状态机驱动的主 Pipeline，按以下状态流转：
//   ReadRxBuffer → ParseComptime → RouteMatch → ProcessHandler → WriteTxBuffer → Close
//
// 工作流程：
// 1. ReadRxBuffer  : 从套接字读取原始字节流到 rx_buffer
// 2. ParseComptime : 编译期代码生成的高性能 HTTP 解析器
// 3. RouteMatch    : 路由匹配，确定目标处理器
// 4. ProcessHandler: 执行处理器逻辑（静态文件、反向代理等）
// 5. WriteTxBuffer : 将响应数据写回套接字（支持大文件流式分发）
// 6. Close         : 关闭连接
//
// 特性：
// - 零拷贝接收路径（recvZc）：直接从内核缓冲区映射，避免数据拷贝
// - 粘包检测：如果缓冲区中已有完整 HTTP 头部，跳过 recv 直接解析
// - Keep-Alive 支持：单连接多请求复用
// - 全链路性能指标采集：recv/parse/handler/send 各阶段耗时统计
// ============================================================================
const std = @import("std");
const metrics = @import("../filter/metrics.zig");
const access_log = @import("../filter/access_log.zig");
const preflight = @import("../filter/preflight.zig");
const ctx_mod = @import("context.zig");
const http_error = @import("../core/http_error.zig");
const parser = @import("../protocol/http1/parser_gen.zig");
const h2_frames = @import("../protocol/http2/session_frames.zig");
const pipeline_parse_error = @import("pipeline_parse_error.zig");
const pipeline_continue = @import("pipeline_continue.zig");
const simd_parser = @import("../protocol/http1/simd_parser.zig").SimdParser;
const router = @import("../router/router_gen.zig");
const static = @import("../handler/static.zig");
const proxy_mod = @import("../handler/proxy.zig");
const path_stage_export = @import("../observability/path_stage_export.zig");
const shared = @import("../core/shared_state.zig");
const tls_engine_mod = @import("../protocol/tls/tls_engine.zig");
const trace = @import("../core/trace.zig");
const guard_mod = @import("../filter/guard.zig");
const firewall_mod = @import("../filter/firewall.zig");
const swallowed = @import("../core/swallowed.zig");
const hot = @import("../core/hot_counters.zig");

/// 设置 profile 采样率（0=关闭阶段打点）；由 runtime_tuning 热更。
pub fn setProfileSampleRate(rate: u32) void {
    stats.setProfileSampleRate(rate);
}

pub fn profileSampleRate() u32 {
    return stats.profileSampleRate();
}

// 冷辅助外提（2026-12-05）：采样门控/阶段时钟/解析耗时记录见 pipeline_stats.zig。
// 以文件级别名保持热路径调用点与内联语义不变。
const stats = @import("pipeline_stats.zig");
const stageNowNs = stats.stageNowNs;
const recordParseTiming = stats.recordParseTiming;
const tls_flow = @import("pipeline_tls.zig");
const http2_flow = @import("pipeline_http2.zig");

/// 线程本地 stage 计数批量提交：避免每个请求对 zlcore `globalStageStats()`
/// 的同一 cache line 做多次全局原子 RMW（4 worker 争用）。随 `step()` 每 64
/// 轮与 `pipeline_steps` 同节拍 flush；指标允许最多滞后 63 个请求/worker。
const StageBatch = struct {
    parse_ok: u64 = 0,
    send_attempts: u64 = 0,
    send_wouldblock: u64 = 0,
    recv_calls: u64 = 0,
    recv_ns: u64 = 0,
};
threadlocal var stage_batch: StageBatch = .{};

inline fn flushStageBatch(comptime Net: type) void {
    if (comptime @hasDecl(Net, "globalStageStats")) {
        const ss = Net.globalStageStats();
        if (stage_batch.parse_ok != 0) {
            _ = ss.app_parse_ok.fetchAdd(stage_batch.parse_ok, .monotonic);
            stage_batch.parse_ok = 0;
        }
        if (stage_batch.send_attempts != 0) {
            _ = ss.app_send_attempts.fetchAdd(stage_batch.send_attempts, .monotonic);
            stage_batch.send_attempts = 0;
        }
        if (stage_batch.send_wouldblock != 0) {
            _ = ss.app_send_wouldblock.fetchAdd(stage_batch.send_wouldblock, .monotonic);
            stage_batch.send_wouldblock = 0;
        }
        if (stage_batch.recv_calls != 0) {
            _ = ss.app_recv_calls.fetchAdd(stage_batch.recv_calls, .monotonic);
            _ = ss.app_recv_ns.fetchAdd(stage_batch.recv_ns, .monotonic);
            stage_batch.recv_calls = 0;
            stage_batch.recv_ns = 0;
        }
    }
}

/// Pipeline 主入口：状态机驱动的迭代式流转
/// 使用 while(true) 循环代替递归调用，避免栈溢出和不必要的函数调用开销
/// 状态机单次流转结果：.loop = 原 while(true) 中的 continue（进入下一状态流转），
/// .stop = 原 return（结束本轮 step，等待下次事件驱动）。
/// 巨型函数拆分（2026-10-27）：step 的 7 个状态分支体经逐行控制流对账提取为同文件
/// stateXxx 函数。数据面热路径不跨文件（约定）；内层循环的 break/continue 未经触碰，
/// 行为与原 668 行单体函数严格等价。
pub const StateFlow = enum { loop, stop };

pub fn step(comptime Net: type, ctx: *ctx_mod.RequestContext) anyerror!void {
    const do_profile = stats.shouldSampleProfile(stats.profileSampleRate());
    const has_stats = @hasDecl(Net, "globalStageStats");

    const StepStats = struct {
        threadlocal var counter: u32 = 0;
    };
    StepStats.counter +%= 1;
    if ((StepStats.counter & 63) == 0) {
        hot.pipelineSteps(64);
        if (comptime has_stats) {
            flushStageBatch(Net);
            _ = Net.globalStageStats().app_pipeline_steps.fetchAdd(64, .monotonic);
        }
    }

    // 迭代式状态机：每次循环处理一个状态，状态处理器返回 .loop 时继续流转
    while (true) {
        const flow: StateFlow = switch (ctx.state) {
            .ReadRxBuffer => try stateReadRxBuffer(Net, has_stats, ctx),
            .ParseRequest => try stateParseRequest(Net, has_stats, do_profile, ctx),
            .ParseComptime => try stateParseComptime(Net, has_stats, do_profile, ctx),
            .RouteMatch => stateRouteMatch(ctx),
            .ProcessHandler => try stateProcessHandler(Net, has_stats, do_profile, ctx),
            .WriteContinue => try pipeline_continue.writeState(Net, has_stats, do_profile, ctx),
            .WriteTxBuffer => try stateWriteTxBuffer(Net, has_stats, do_profile, ctx),
            .Close => stateClose(ctx),
            else => .stop,
        };
        if (flow == .stop) return;
    }
}

/// ReadRxBuffer: 从套接字读取请求数据（零拷贝 / TLS 密文独立缓冲 / 普通 recv 三路，
/// 并驱动 TLS 握手与解密流转）
fn stateReadRxBuffer(
    comptime Net: type,
    comptime has_stats: bool,
    ctx: *ctx_mod.RequestContext,
) anyerror!StateFlow {
    emitRequestBegin(ctx);

    const is_tls_conn = ctx.is_tls or (if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| engine.isTls(ctx.id) else false);
    if (is_tls_conn) ctx.is_tls = true;
    if (tryFastParseFromBuffered(ctx, is_tls_conn)) return .loop;

    if (ctx.rxWriteSlice().len == 0) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    }

    // 零拷贝接收（recvZcTcp 优先，回退 recvZc）
    const zc_result = receiveZeroCopy(Net, ctx, is_tls_conn);
    if (zc_result.flow) |flow| return flow;
    const zc_read = zc_result.data_ready;

    // 已建立 TLS：独立密文缓冲接收并解密到明文缓冲（防密文/半包明文混杂）
    if (receiveEstablishedTls(Net, ctx)) |flow| return flow;

    // 普通 recv 路径
    if (!zc_read) {
        if (receivePlain(Net, has_stats, ctx)) |flow| return flow;
    }

    // TLS 报文解密与握手处理
    if (handleTlsPayload(Net, ctx)) |flow| return flow;

    if (ctx.rxPendingLen() == 0 and !ctx.hasZeroCopyRx()) {
        return .stop;
    }

    ctx.state = .ParseComptime;
    return .loop;
}

/// 首次读取到数据时打点请求开始（trace 采样）。
fn emitRequestBegin(ctx: *ctx_mod.RequestContext) void {
    if (ctx.rx_len != 0 or ctx.trace_begin_emitted) return;
    std.log.debug("[LIFECYCLE] conn={} begin_request next_seq={}", .{ ctx.id, ctx.request_count + 1 });
    ctx.trace_begin_emitted = true;
    // mark 自动 emit http_begin counter + 内部 timeline 采样
    trace.mark(.accept, ctx.id, 1);
}

/// 缓冲区已含完整 HTTP 头时直接进入解析，避免多余的 recv。
fn tryFastParseFromBuffered(ctx: *ctx_mod.RequestContext, is_tls_conn: bool) bool {
    if (is_tls_conn) return false;
    const pending = ctx.requestBytes();
    if (ctx.req_len != 0 and pending.len < ctx.req_len) return false;
    if (simd_parser.findHeaderDelim(pending)) |delim_pos| {
        ctx.header_end_pos = delim_pos;
        ctx.state = .ParseComptime;
        return true;
    }
    return false;
}

/// 零拷贝接收结果：flow 非空表示立即返回；data_ready 表示已把 TLS 密文拷入 rx_buffer，
/// 后续仍需走 TLS 解密流程（等价于原 zc_read 标记）。
const ZeroCopyResult = struct {
    flow: ?StateFlow = null,
    data_ready: bool = false,
};

/// 零拷贝接收路径：recvZcTcp 优先，回退 recvZc。
fn receiveZeroCopy(comptime Net: type, ctx: *ctx_mod.RequestContext, is_tls_conn: bool) ZeroCopyResult {
    const has_zc_tcp = @hasDecl(Net, "recvZcTcp");
    const has_zc = @hasDecl(Net, "recvZc") and !has_zc_tcp;
    if (comptime !(has_zc_tcp or has_zc)) return .{};

    if (!is_tls_conn and ctx.rx_len == 0 and !ctx.hasZeroCopyRx() and !ctx.hasOwnedRx()) {
        const zc = (if (comptime has_zc_tcp) Net.recvZcTcp(ctx.id) else Net.recvZc(ctx.id)) catch |err| blk: {
            // P0-PERF 2026-09-01: 直接 error 值比较，避免 @errorName
            // 字符串转换 + mem.eqlBytes（perf 实测 eqlBytes 占 4.55% CPU）。
            if (err == error.WouldBlock or err == error.NotSupported) {
                break :blk null;
            }
            if (err != error.BadFd) {
                std.log.err("Net.recvZc error for conn={}: {any}", .{ ctx.id, err });
            }
            ctx.close_reason = .pipeline_close;
            ctx.state = .Close;
            return .{ .flow = .loop };
        };
        if (zc) |v| {
            if (v.data.len == 0) {
                std.log.debug("Net.recvZc returned 0 (EOF) for conn={}", .{ctx.id});
                Net.releaseZcBuffer(v.handle);
                ctx.close_reason = .pipeline_close;
                ctx.state = .Close;
                return .{ .flow = .loop };
            }
            if (ctx.is_http2 or (ctx.rx_len > 0 and !ctx.hasZeroCopyRx())) {
                const copy_len = @min(v.data.len, ctx.rx_buffer.len - ctx.rx_len);
                @memcpy(ctx.rx_buffer[ctx.rx_len .. ctx.rx_len + copy_len], v.data[0..copy_len]);
                ctx.rx_len += copy_len;
                Net.releaseZcBuffer(v.handle);
                hot.rxBytes(copy_len);
                ctx.state = .ParseComptime;
                return .{ .flow = .loop };
            }
            if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
                if (ctx.is_tls or (v.data.len >= 3 and (v.data[0] == 0x16 or v.data[0] == 0x17) and v.data[1] == 0x03) or engine.isTls(ctx.id)) {
                    const copy_len = @min(v.data.len, ctx.rx_buffer.len);
                    @memcpy(ctx.rx_buffer[0..copy_len], v.data[0..copy_len]);
                    ctx.rx_len = copy_len;
                    Net.releaseZcBuffer(v.handle);
                    hot.rxBytes(copy_len);
                    return .{ .data_ready = true };
                } else {
                    ctx.setRxZeroCopy(v.data, v.handle, Net.releaseZcBuffer);
                    hot.rxBytes(v.data.len);
                    ctx.state = .ParseComptime;
                    return .{ .flow = .loop };
                }
            } else {
                ctx.setRxZeroCopy(v.data, v.handle, Net.releaseZcBuffer);
                hot.rxBytes(v.data.len);
                ctx.state = .ParseComptime;
                return .{ .flow = .loop };
            }
        }
    }

    return .{};
}

/// 已建立的 TLS 连接：独立密文缓冲接收网络数据并解密到明文缓冲，
/// 彻底防止密文与已解密半包明文混在同一 rx_buffer 中导致 DecryptFailed。
fn receiveEstablishedTls(comptime Net: type, ctx: *ctx_mod.RequestContext) ?StateFlow {
    if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
        if (ctx.tls_established or engine.isEstablished(ctx.id)) {
            ctx.tls_established = true;
            ctx.is_tls = true;
            if (ctx.rxWriteSlice().len > 0) {
                const cached_pt = engine.decrypt(ctx.id, &.{}, ctx.rxWriteSlice(), Net) catch |err| {
                    std.log.err("TLS 解密失败 conn={}: {any}", .{ ctx.id, err });
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    return .loop;
                };
                if (cached_pt > 0) {
                    ctx.commitRxWrite(cached_pt);
                    ctx.state = .ParseComptime;
                    return .loop;
                }
            }
            const prev_rx_len = ctx.rxPendingLen();
            while (ctx.rxPendingLen() == prev_rx_len and ctx.rxWriteSlice().len > 0) {
                var raw_cipher: [16384]u8 = undefined;
                const n = Net.recv(ctx.id, &raw_cipher) catch |err| switch (err) {
                    error.WouldBlock => return .stop,
                    else => {
                        std.log.err("Net.recv TLS error for conn={}: {any}", .{ ctx.id, err });
                        ctx.close_reason = .pipeline_close;
                        ctx.state = .Close;
                        break;
                    },
                };
                if (n == 0) {
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    break;
                }
                hot.rxBytes(n);

                const pt_len = engine.decrypt(ctx.id, raw_cipher[0..n], ctx.rxWriteSlice(), Net) catch |err| {
                    std.log.err("TLS 解密失败 conn={}: {any}", .{ ctx.id, err });
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    break;
                };
                ctx.commitRxWrite(pt_len);
            }
            if (ctx.state == .Close) return .loop;
            if (ctx.rxPendingLen() == prev_rx_len) return .stop;
            ctx.state = .ParseComptime;
            return .loop;
        }
    }
    return null;
}

/// 普通 recv 路径（非零拷贝）。
fn receivePlain(comptime Net: type, comptime has_stats: bool, ctx: *ctx_mod.RequestContext) ?StateFlow {
    const write_slice = ctx.rxWriteSlice();
    if (write_slice.len > 0) {
        const t0 = stageNowNs();
        const n = Net.recv(ctx.id, write_slice) catch |err| switch (err) {
            error.WouldBlock => {
                std.log.debug("[TLS_DBG] Net.recv WouldBlock in plain recv conn={}", .{ctx.id});
                return .stop; // 数据未就绪，等待下次 recv_ready 事件
            },
            else => {
                std.log.err("Net.recv error for conn={}: {any}", .{ ctx.id, err });
                ctx.close_reason = .pipeline_close;
                ctx.state = .Close;
                return .loop;
            },
        };
        std.log.debug("[TLS_DBG] Net.recv returned n={} conn={}", .{ n, ctx.id });
        const dt = stageNowNs() - t0;
        if (n > 0 and ctx.req_t0_ns == 0) {
            // Phase 8 / Task 12.5 埋点：请求开始（首字节到达）。
            ctx.req_t0_ns = t0;
        }
        if (comptime has_stats) {
            stage_batch.recv_calls += 1;
            stage_batch.recv_ns +%= dt;
        }
        if (n == 0) {
            std.log.debug("Net.recv returned 0 (EOF) for conn={}", .{ctx.id});
            ctx.close_reason = .pipeline_close;
            ctx.state = .Close;
            return .loop;
        }
        ctx.commitRxWrite(n);
        // 累计接收字节数到全局统计（修复RX统计为0KB的问题）
        hot.rxBytes(n);
    } else {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    }
    return null;
}

/// TLS 报文解密与握手处理。
fn handleTlsPayload(comptime Net: type, ctx: *ctx_mod.RequestContext) ?StateFlow {
    if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
        const is_tls_flag = ctx.is_tls or engine.isTls(ctx.id);
        const is_handshake_magic = (ctx.rx_len >= 3 and ctx.rx_buffer[0] == 0x16 and ctx.rx_buffer[1] == 0x03);
        const is_appdata_magic = (ctx.rx_len >= 3 and ctx.rx_buffer[0] == 0x17 and ctx.rx_buffer[1] == 0x03);
        if (is_tls_flag or is_handshake_magic or is_appdata_magic) {
            ctx.is_tls = true;
            const established = ctx.tls_established or engine.isEstablished(ctx.id);
            if (!established) {
                std.log.debug("[TLS_DBG] 开始握手 conn={} rx_len={}", .{ ctx.id, ctx.rx_len });
                const finished = engine.handleHandshake(ctx.id, ctx.rx_buffer[0..ctx.rx_len], Net) catch |err| {
                    std.log.err("[TLS_DBG] TLS 握手失败 conn={}: {any}", .{ ctx.id, err });
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    return .loop;
                };
                std.log.debug("[TLS_DBG] handleHandshake 完成 conn={} finished={}", .{ ctx.id, finished });
                ctx.rx_len = 0;
                if (!finished) {
                    // 握手未完成：对端后续握手报文可能紧随其后到达网络缓冲区，立即非阻塞尝试继续读取
                    while (ctx.rx_len < ctx.rx_buffer.len) {
                        const more_n = Net.recv(ctx.id, ctx.rx_buffer[ctx.rx_len..]) catch |err| switch (err) {
                            error.WouldBlock => break,
                            else => {
                                ctx.close_reason = .pipeline_close;
                                ctx.state = .Close;
                                return .stop;
                            },
                        };
                        if (more_n == 0) {
                            ctx.close_reason = .pipeline_close;
                            ctx.state = .Close;
                            return .stop;
                        }
                        ctx.rx_len += more_n;
                    }
                    if (ctx.rx_len > 0) {
                        return .loop; // 缓冲区已吸纳后续数据，重入读取状态继续握手流转
                    }
                    return .stop; // 等待对端后续握手报文
                }

                ctx.tls_established = true;
                // 握手完成，检查对端是否随握手一并发送了应用层数据
                const pt_len = engine.decrypt(ctx.id, &.{}, ctx.rx_buffer, Net) catch |err| {
                    std.log.err("TLS 解密失败 conn={}: {any}", .{ ctx.id, err });
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    return .loop;
                };
                std.log.debug("TLS 握手后即时解密 conn={} pt_len={}", .{ ctx.id, pt_len });
                if (pt_len > 0) {
                    ctx.rx_len = pt_len;
                    ctx.state = .ParseComptime;
                    return .loop;
                }
                // 握手完成但无明文：对端可能紧随握手发送了首个 HTTP GET，
                // 且已到达 Socket 接收队列。立即继续 ReadRxBuffer 尝试接收，
                // 避免因缺少额外事件通知而陷入超时停滞。
                ctx.rx_len = 0;
                ctx.state = .ReadRxBuffer;
                return .loop;
            } else {
                ctx.tls_established = true;
                std.log.debug("TLS 解密应用数据 conn={} rx_len={} b0={x} b1={x}", .{ ctx.id, ctx.rx_len, ctx.rx_buffer[0], ctx.rx_buffer[1] });
                // 已建立的 TLS 连接：解密收到的 TLS Record
                const pt_len = engine.decrypt(ctx.id, ctx.rx_buffer[0..ctx.rx_len], ctx.rx_buffer, Net) catch |err| {
                    if (err == error.PeerClosed or err == error.TlsAlertReceived) {
                        ctx.close_reason = .pipeline_close;
                        ctx.state = .Close;
                        return .loop;
                    }
                    std.log.err("TLS 解密失败 conn={}: {any}", .{ ctx.id, err });
                    ctx.close_reason = .pipeline_close;
                    ctx.state = .Close;
                    return .loop;
                };
                ctx.rx_len = pt_len;
                std.log.debug("TLS 解密成功 conn={} pt_len={}", .{ ctx.id, pt_len });
                if (pt_len == 0) {
                    if (engine.isPeerClosed(ctx.id)) {
                        ctx.close_reason = .pipeline_close;
                        ctx.state = .Close;
                        return .loop;
                    }
                    return .stop; // 记录不完整，等待后续数据
                }
                ctx.state = .ParseComptime;
                return .loop;
            }
        }
    }
    return null;
}

/// ParseRequest: HTTP 请求解析（用于 HTTP/2 协议检测和完整解析路径）
fn stateParseRequest(
    comptime Net: type,
    comptime has_stats: bool,
    do_profile: bool,
    ctx: *ctx_mod.RequestContext,
) anyerror!StateFlow {
    // 识别 HTTP/2 协议
    const h2_magic = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if (std.mem.startsWith(u8, ctx.rx_buffer[0..ctx.rx_len], h2_magic)) {
        ctx.is_http2 = true;
        ctx.state = .ParseComptime;
        return .loop;
    }

    const t0 = if (do_profile) stageNowNs() else 0;
    const parsed = parser.parse(ctx) catch |err| return pipeline_parse_error.reject(ctx, err);
    if (do_profile) {
        const dt = stageNowNs() - t0;
        path_stage_export.recordParse(dt);
        if (comptime has_stats) {
            _ = Net.globalStageStats().app_parse_calls.fetchAdd(1, .monotonic);
            _ = Net.globalStageStats().app_parse_ns.fetchAdd(dt, .monotonic);
        }
    }
    if (parsed) {
        ctx.state = .RouteMatch;
        return .loop;
    }
    if (pipeline_continue.begin(ctx)) return .loop;
    // 解析未完成，等待更多数据
    ctx.state = .ReadRxBuffer;
    return .stop;
}

/// ParseComptime: 编译期代码生成的高性能 HTTP 解析器
/// 这是主要解析路径，由代码生成器根据 HTTP 协议规范预生成解析代码
fn stateParseComptime(
    comptime Net: type,
    comptime has_stats: bool,
    do_profile: bool,
    ctx: *ctx_mod.RequestContext,
) anyerror!StateFlow {
    if (http2_flow.detectHttp2(ctx)) {
        ctx.is_http2 = true;
        return http2_flow.handleHttp2Frames(ctx);
    }
    return parseAndAdvance(Net, has_stats, do_profile, ctx);
}

/// HTTP/1：执行 comptime 解析器并推进状态。
inline fn parseAndAdvance(comptime Net: type, comptime has_stats: bool, do_profile: bool, ctx: *ctx_mod.RequestContext) anyerror!StateFlow {
    const t0 = if (do_profile) stageNowNs() else 0;
    const parsed = parser.parse(ctx) catch |err| return pipeline_parse_error.reject(ctx, err);
    if (do_profile) recordParseTiming(Net, has_stats, stageNowNs() - t0);
    if (parsed) return onRequestParsed(has_stats, ctx);
    return onRequestIncomplete(ctx);
}

/// 解析成功：捕获代理原始字节、脱离零拷贝元数据，进入路由匹配。
fn onRequestParsed(comptime has_stats: bool, ctx: *ctx_mod.RequestContext) anyerror!StateFlow {
    if (comptime has_stats) {
        stage_batch.parse_ok += 1;
    }
    // 捕获本次请求所用运行时表代际：热加载后在途请求继续读旧快照。
    ctx.table_gen = ctx.server_ctx.tablesGeneration();
    // P4: 零拷贝分离前捕获待代理请求的完整原始字节（关闭态零成本）。
    proxy_mod.captureRequestIfProxied(ctx) catch {
        swallowed.note(.proxy_capture);
    };
    if (ctx.hasZeroCopyRx()) {
        try ctx.detachZeroCopyMetadata();
    }
    ctx.state = .RouteMatch;
    return .loop;
}

/// 半包数据：提升到跨 recv 累积缓冲后回到读取态，等待下一次 recv_ready 重入。
fn onRequestIncomplete(ctx: *ctx_mod.RequestContext) anyerror!StateFlow {
    if (pipeline_continue.begin(ctx)) return .loop;
    try ctx.promotePendingRx(parser.max_header_bytes);
    // 头部/累积缓冲已满且仍无完整边界：按超限拒绝，避免静默关闭。
    if (ctx.rxWriteSlice().len == 0) {
        if (http_error.write(ctx, .{ .status = 413, .close = true }) > 0) {
            ctx.state = .WriteTxBuffer;
            return .loop;
        }
        ctx.close_reason = .pipeline_error;
        ctx.state = .Close;
        return .loop;
    }
    ctx.state = .ReadRxBuffer;
    return .stop; // 必须 return，等待对端发送后续数据并由事件循环重新触发，绝对禁止在 while(true) 中死循环忙轮询！
}

/// RouteMatch: 路由匹配，根据请求路径确定对应的处理器
fn stateRouteMatch(ctx: *ctx_mod.RequestContext) StateFlow {
    // mark 自动 emit route_match counter + 更新 timeline.route
    trace.mark(.route, ctx.id, 1);
    ctx.state = .ProcessHandler;
    return .loop;
}

/// ProcessHandler: 执行处理器逻辑
/// 依次执行：指标采集 → 路由匹配 → 处理器回调
/// 处理器负责构造响应数据到 tx_buffer
inline fn stateProcessHandler(
    comptime Net: type,
    comptime has_stats: bool,
    do_profile: bool,
    ctx: *ctx_mod.RequestContext,
) anyerror!StateFlow {
    if (applyRequestGates(ctx)) |flow| return flow;
    dispatchToHandler(Net, has_stats, do_profile, ctx);
    return finalizeHandlerResponse(ctx);
}

/// 处理器收尾：异步建桥旁路、响应阶段标记与状态推进。
fn finalizeHandlerResponse(ctx: *ctx_mod.RequestContext) StateFlow {
    // P2：A 层 handler（反向代理 beginProxy）标记异步建桥 →
    // 不产出响应、不进输出态，由 worker serviceProxyConnects 驱动。
    if (ctx.state == .ProxyConnecting) return .stop;
    // 响应现已构建到 tx_buffer；HEAD 只回头部（保留 Content-Length）。
    ctx.trimBodyForHead();
    // mark 自动 emit response_create counter + 更新 timeline.response
    trace.mark(.response, ctx.id, @intCast(ctx.tx_len));
    ctx.state = .WriteTxBuffer;
    return .stop; // 与原始递归版本一致：ProcessHandler 不自动进入 WriteTxBuffer
}

/// 前置门禁：指标预采集 → 防火墙 → 限流；返回非空表示请求已被拒绝并应结束本轮。
fn applyRequestGates(ctx: *ctx_mod.RequestContext) ?StateFlow {
    if (!metrics.MetricsFilter.preHandle(ctx)) {
        trace.emit(.send_error, ctx.id, 1); // MetricsFilter rejected
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    }
    // WAF L3/L4 + 令牌桶限流：判定顺序收敛到 filter/preflight.zig，
    // 与 H2/H3 共用；拒绝时 H1 明文回 403/429 + close，H2/TLS 关连接。
    switch (preflight.decideCtx(ctx)) {
        .allow => {},
        .firewall_reject, .acl_reject => {
            firewall_mod.reject(ctx);
            return .loop;
        },
        .guard_reject => {
            guard_mod.reject(ctx);
            return .loop;
        },
        .auth_reject => {
            if (preflight.authPolicyFor(ctx.server_ctx, ctx.table_gen, ctx.location_idx)) |policy| {
                @import("../filter/auth.zig").rejectH1(ctx, policy);
            } else {
                firewall_mod.reject(ctx);
            }
            return .loop;
        },
    }
    return null;
}

/// 路由匹配并执行处理器，同时记录 handler 阶段指标（含 threadlocal 批量上报）。
fn dispatchToHandler(comptime Net: type, comptime has_stats: bool, do_profile: bool, ctx: *ctx_mod.RequestContext) void {
    // H1 CONNECT 隧道尚未实现：解析期接受 authority-form，这里明确回 501（与 H3 一致）。
    if (std.mem.eql(u8, ctx.method, "CONNECT")) {
        _ = http_error.write(ctx, .{
            .status = 501,
            .body = "Not Implemented",
            .close = true,
            .content_type = "text/plain",
            .allow_truncated = true,
        });
        return;
    }
    const route_t0 = if (do_profile) stageNowNs() else 0;
    const handler_fn = router.matchRouteByPath(ctx.path);
    const route_dt = if (do_profile) stageNowNs() - route_t0 else 0;
    if (do_profile) path_stage_export.recordHandler(route_dt);
    // scope 自动 emit handler_begin + 记录 latency + 更新 timeline
    const handler_scope = trace.scope(.handler, ctx.id);
    if (comptime has_stats) {
        const HandlerStats = struct {
            threadlocal var counter: u32 = 0;
        };
        HandlerStats.counter +%= 1;
        if ((HandlerStats.counter & 63) == 0) {
            _ = Net.globalStageStats().app_handler_begin.fetchAdd(64, .monotonic);
            _ = Net.globalStageStats().app_handler_end.fetchAdd(64, .monotonic);
        }
    }
    const build_t0 = if (do_profile) stageNowNs() else 0;
    handler_fn(ctx);
    const build_dt = if (do_profile) stageNowNs() - build_t0 else 0;
    // scope.end 自动 emit handler_end + 记录 latency + 更新 timeline
    handler_scope.end();
    if (do_profile) {
        path_stage_export.recordResponseBuild(build_dt);
        const dt = route_dt + build_dt;
        if (comptime has_stats) {
            _ = Net.globalStageStats().app_handler_calls.fetchAdd(1, .monotonic);
            _ = Net.globalStageStats().app_handler_ns.fetchAdd(dt, .monotonic);
        }
    }
}

/// WriteTxBuffer: 将响应数据写回套接字
/// 分三个阶段：
///   1. 发送 HTTP 头部（从 tx_buffer）
///   2. 流式分发大文件（从 tx_file_data，零拷贝文件映射）
///   3. 全部发送完毕，处理 Keep-Alive 或关闭连接
fn stateWriteTxBuffer(
    comptime Net: type,
    comptime has_stats: bool,
    do_profile: bool,
    ctx: *ctx_mod.RequestContext,
) anyerror!StateFlow {
    // TLS 连接响应加密发送分支
    if (tls_flow.writeTlsResponse(Net, ctx)) |flow| return flow;

    // 1. 发送 HTTP 头部
    if (try sendHeaderChunk(Net, has_stats, do_profile, ctx)) |flow| return flow;

    // 2. 异步流式分发大文件
    if (try sendFileChunk(Net, has_stats, do_profile, ctx)) |flow| return flow;

    // 3. 所有数据发送完毕
    return finishResponse(ctx);
}

/// 1. 发送 tx_buffer 中的 HTTP 头部；返回非空表示本轮应结束（.stop/错误）。
fn sendHeaderChunk(comptime Net: type, comptime has_stats: bool, do_profile: bool, ctx: *ctx_mod.RequestContext) anyerror!?StateFlow {
    if (ctx.tx_off >= ctx.tx_len) return null;
    hot.sendAttempt();
    if (comptime has_stats) {
        stage_batch.send_attempts += 1;
    }
    const prep_t0 = if (do_profile) stageNowNs() else 0;
    const tx_chunk = ctx.tx_buffer[ctx.tx_off..ctx.tx_len];
    if (do_profile) {
        const prep_dt = stageNowNs() - prep_t0;
        path_stage_export.recordSendPrepare(prep_dt);
    }
    // scope 自动 emit send_attempt + 记录 latency + 更新 timeline.send
    const send_scope = trace.scope(.tx_send, ctx.id);
    const send_t0 = if (do_profile) stageNowNs() else 0;
    const n = Net.send(ctx.id, tx_chunk) catch |err| switch (err) {
        error.WouldBlock => {
            send_scope.end();
            trace.emit(.send_wouldblock, ctx.id, 1);
            hot.sendWouldBlock();
            if (comptime has_stats) {
                stage_batch.send_wouldblock += 1;
            }
            return .stop;
        },
        else => {
            send_scope.end();
            trace.emit(.send_error, ctx.id, 1);
            return err;
        },
    };
    send_scope.end();
    if (do_profile) {
        const dt = stageNowNs() - send_t0;
        if (comptime has_stats) {
            _ = Net.globalStageStats().app_send_calls.fetchAdd(1, .monotonic);
            _ = Net.globalStageStats().app_send_ns.fetchAdd(dt, .monotonic);
        }
    }
    ctx.tx_off += n;
    if (ctx.tx_off >= ctx.tx_len and ctx.tx_file_data.len == 0) {
        hot.responseSingleSend();
    } else {
        hot.responsePartialSend();
    }

    if (ctx.tx_off < ctx.tx_len) return .stop;
    return null;
}

/// 2. 异步流式分发大文件；返回非空表示本轮应结束（.stop/错误）。
fn sendFileChunk(comptime Net: type, comptime has_stats: bool, do_profile: bool, ctx: *ctx_mod.RequestContext) anyerror!?StateFlow {
    if (!(ctx.tx_file_data.len > 0 and ctx.tx_file_off < ctx.tx_file_data.len) or ctx.isHead()) return null;
    hot.sendAttempt();
    if (comptime has_stats) {
        stage_batch.send_attempts += 1;
    }
    const prep_t0 = if (do_profile) stageNowNs() else 0;
    const tx_file_chunk = ctx.tx_file_data[ctx.tx_file_off..];
    if (do_profile) {
        const prep_dt = stageNowNs() - prep_t0;
        path_stage_export.recordSendPrepare(prep_dt);
    }
    const file_send_scope = trace.scope(.tx_send, ctx.id);
    const t1 = if (do_profile) stageNowNs() else 0;
    const n = Net.send(ctx.id, tx_file_chunk) catch |err| switch (err) {
        error.WouldBlock => {
            file_send_scope.end();
            trace.emit(.send_wouldblock, ctx.id, 1);
            hot.sendWouldBlock();
            if (comptime has_stats) {
                stage_batch.send_wouldblock += 1;
            }
            return .stop;
        },
        else => {
            file_send_scope.end();
            trace.emit(.send_error, ctx.id, 1);
            return err;
        },
    };
    file_send_scope.end();
    if (do_profile) {
        const dt = stageNowNs() - t1;
        if (comptime has_stats) {
            _ = Net.globalStageStats().app_send_calls.fetchAdd(1, .monotonic);
            _ = Net.globalStageStats().app_send_ns.fetchAdd(dt, .monotonic);
        }
    }
    hot.responsePartialSend();
    ctx.tx_file_off += n;

    if (ctx.tx_file_off < ctx.tx_file_data.len) return .stop;
    return null;
}

/// 3. 所有数据发送完毕：完成打点 + Keep-Alive 判定。
fn finishResponse(ctx: *ctx_mod.RequestContext) StateFlow {
    markResponseComplete(ctx);
    if (!keepAliveAllowed(ctx)) {
        ctx.close_reason = .pipeline_close;
        ctx.state = .Close;
        return .loop;
    }
    ctx.resetForNextRequest();
    if (ctx.is_http2) {
        // H2：tx_buffer 排空只代表本批帧发出；把窗口允许的滞留响应体继续灌入
        // tx_buffer 并保持 WriteTxBuffer 状态继续发送（大静态文件不再停在 4KB）。
        h2_frames.flushAllPendingStreams(ctx);
        if (ctx.tx_len > 0) {
            ctx.tx_off = 0;
            ctx.state = .WriteTxBuffer;
            return .loop;
        }
    }
    if (ctx.rx_len > 0) {
        ctx.state = .ParseComptime;
        return .loop;
    }
    ctx.state = .ReadRxBuffer;
    if (ctx.is_http2) {
        return .loop;
    }
    return .stop;
}

/// 响应完成打点：请求计数、耗时分布、指标与 trace。
pub fn markResponseComplete(ctx: *ctx_mod.RequestContext) void {
    if (!ctx.is_http2) {
        ctx.request_count += 1;
        hot.responseComplete();
    }
    // Phase 8 / Task 12.5 埋点：per-worker 请求分布
    // （首字节→响应完成；慢阈值 5ms；读走重置见 logReport）。
    if (ctx.req_t0_ns != 0) {
        metrics.noteWorkerRequest(stageNowNs() - ctx.req_t0_ns);
        ctx.req_t0_ns = 0;
    }
    metrics.MetricsFilter.postHandle(ctx);
    std.log.debug("[LIFECYCLE] conn={} response_complete req_seq={} keep_alive={}", .{ ctx.id, ctx.request_count, ctx.keep_alive });
    // mark 自动 emit http_end counter + 更新 timeline.complete + 输出 timeline 日志
    trace.mark(.complete, ctx.id, 1);
}

/// Keep-Alive 准入：排空期 / 客户端关闭 / 达到上限时不再复用连接。
pub fn keepAliveAllowed(ctx: *const ctx_mod.RequestContext) bool {
    return !shared.global_state.draining.load(.acquire) and ctx.keep_alive and (ctx.max_keepalive_requests == 0 or ctx.request_count < ctx.max_keepalive_requests);
}

/// Close: 连接关闭前的 TLS 会话清理（Socket 关闭由 Worker 统一执行）
fn stateClose(ctx: *ctx_mod.RequestContext) StateFlow {
    if (tls_engine_mod.engineFor(ctx.server_ctx)) |engine| {
        engine.removeConn(ctx.id);
    }
    return .stop;
}
