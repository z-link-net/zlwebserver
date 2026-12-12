//! Worker UDP 与 QUIC 数据面操作群。
// ============================================================================
// Worker UDP / QUIC 数据面操作群 (UDP / QUIC Datapath Ops)
//
// Phase 3 拆分（2026-12-05）：自 core/worker.zig 的 Worker(Net) 结构体内
// 外提「UDP 入站批处理 / peer ring 跨核分发 / SHM sub-ring 拉取 /
// DCID 亲和路由 / QUIC 出站排空」职责。函数体逐行原样搬运，仅做机械改写：
//   - `self: *Self` → `self: anytype`（类型由调用方推导），方法增加 `comptime Net: type` 首参；
//   - 原 `self.<本模块内部方法>()` 改为本模块同名函数调用；
//   - worker.zig 保留 drainUdpPackets / drainQuicTx 同名薄转发（仍有调用点）。
//
// 2026-12-05 二次拆分：DCID 亲和路由与纯函数测试 →
// worker_ops_udp_route.zig；本文件保留入站/出站排空与 re-export。
//
// 依赖方向：worker.zig → 本模块单向依赖，避免 worker ⇄ 操作群的循环 import。
// ============================================================================

const std = @import("std");
const zlcore = @import("zlcore");
const build_options = @import("build_options");

const route = @import("worker_ops_udp_route.zig");

/// QUIC 引擎抽象句柄（与 worker.zig 中同名别名保持一致）
const QuicEngineV2 = zlcore.quic.engine.QuicEngineV2;

// 路由符号 re-export（worker.zig / worker_ops_test.zig 经本模块引用）。
pub const max_routable_workers = route.max_routable_workers;
pub const quic_max_cid_len = route.quic_max_cid_len;
pub const UdpRouteTarget = route.UdpRouteTarget;
pub const decideShortHeaderRoute = route.decideShortHeaderRoute;
pub const decideLongHeaderRoute = route.decideLongHeaderRoute;
pub const routeUdpBatch = route.routeUdpBatch;

/// 入站 view 批量 ingest；UDP_GRO 合批的 view 先按 gso_size 拆分为独立 QUIC 数据报。
/// 同一 GRO 批次来自同一 flow，路由已按首包完成，拆分后共享原 view 的生命周期。
fn ingestViews(engine: QuicEngineV2, views: anytype, now: u64) !void {
    for (views) |v| {
        const gso = v.gso_size;
        if (gso == 0 or gso >= v.data.len) {
            _ = try engine.ingestBatch(&[_]@TypeOf(v){v}, now);
            continue;
        }
        var off: usize = 0;
        while (off < v.data.len) : (off += gso) {
            var sub = v;
            sub.data = v.data[off..@min(off + @as(usize, gso), v.data.len)];
            sub.gso_size = 0;
            sub.release_fn = null;
            sub.lease_handle = null;
            _ = try engine.ingestBatch(&[_]@TypeOf(v){sub}, now);
        }
    }
}

/// V2 出站排空：拉取引擎 pollTransmit 产出的数据报，逐槽经 transport.sendToAddr
/// 发出，再按成功提交的前缀回报 onTxCommitted（offer-then-consume），循环到本轮
/// 无更多产出。返回累计发出报文数。不变式：返回时引擎 tx_offered_count 已归零，
/// 之后才能进入下一轮 ingestBatch。socket 短写（sent<produced）即停发，残余交下轮
/// 重试（native 保留未发尾复投；ngtcp2 尾包由 C 侧记账 + PTO 重传兜底）。
pub fn drainQuicTx(comptime Net: type, self: anytype, engine: QuicEngineV2, transport: *zlcore.quic.transport.UdpTransport, now: u64) usize {
    var total_sent: usize = 0;
    while (true) {
        const produced = engine.pollTransmit(&self.quic_tx_slots, now);
        if (produced == 0) break;
        const sent = transport.sendTransmitBatch(self.quic_tx_slots[0..produced]);
        engine.onTxCommitted(@intCast(sent));
        total_sent += sent;
        if (sent > 0) {
            self.hot.cached_quic_has_deadline = true;
        }

        if (comptime @hasDecl(Net, "udpAllocTxBuffer")) {
            for (0..sent) |i| {
                const slot = &self.quic_tx_slots[i];
                slot.data = if (Net.udpAllocTxBuffer()) |shm_buf| shm_buf else &self.quic_tx_slot_buf[i];
            }
        }

        if (sent < produced) break;
    }
    return total_sent;
}

pub inline fn drainUdpPackets(comptime Net: type, self: anytype, loop_iter: usize) bool {
    if (comptime !build_options.http3) return false;
    if (self.udp_transport == null) return false;
    // P1-opt: udp_pending 位于 L1 Cache Line 0。仅在被置位（跨核转发或套接字通知）时才穿透访问堆上 udp_peer_ring
    const peer_has = self.hot.udp_pending.load(.monotonic) and (if (self.udp_peer_ring) |pr| pr.count() > 0 else false);
    var shm_has = false;
    const rings_cnt = self.hot.assigned_udp_sub_rings_count;
    if (rings_cnt == 2) {
        const sr0 = self.hot.assigned_udp_sub_rings[0].?;
        shm_has = (sr0.read_index.load(.monotonic) != sr0.write_index.load(.monotonic));
        if (!shm_has) {
            const sr1 = self.hot.assigned_udp_sub_rings[1].?;
            shm_has = (sr1.read_index.load(.monotonic) != sr1.write_index.load(.monotonic));
        }
    } else if (rings_cnt == 1) {
        const sr0 = self.hot.assigned_udp_sub_rings[0].?;
        shm_has = (sr0.read_index.load(.monotonic) != sr0.write_index.load(.monotonic));
    } else if (rings_cnt > 0) {
        for (self.hot.assigned_udp_sub_rings[0..rings_cnt]) |maybe_sr| {
            if (maybe_sr) |sr| {
                if (sr.read_index.load(.monotonic) != sr.write_index.load(.monotonic)) {
                    shm_has = true;
                    break;
                }
            }
        }
    } else if (@hasDecl(Net, "udpWorkerSubRingHasPending")) {
        shm_has = Net.udpWorkerSubRingHasPending(@intCast(self.cpu_id));
    } else {
        // 无 SHM 子环、也无查询接口（posix 内核 UDP）：收包由 epoll 事件驱动，
        // 事件回调直接走 drainUdpEvent；此处不再每轮盲目 recvmmsg 空转。
        shm_has = false;
    }
    if (!peer_has and !shm_has) {
        if (self.hot.udp_pending.load(.monotonic)) {
            self.hot.udp_pending.store(false, .release);
        }
        return false;
    }
    return drainUdpPacketsSlow(Net, self, peer_has, loop_iter);
}

/// 事件驱动的 UDP 收包（posix epoll 通知）：跳过每轮空转门控，直接排空套接字。
pub inline fn drainUdpEvent(comptime Net: type, self: anytype, loop_iter: usize) bool {
    if (comptime !build_options.http3) return false;
    if (self.udp_transport == null) return false;
    const peer_has = if (self.udp_peer_ring) |pr| pr.count() > 0 else false;
    return drainUdpPacketsSlow(Net, self, peer_has, loop_iter);
}

fn drainUdpPacketsSlow(comptime Net: type, self: anytype, peer_has: bool, loop_iter: usize) bool {
    const transport = &(self.udp_transport.?);
    const engine_opt = self.quic_engine;
    // V2 时钟：本批共享一个 CLOCK_MONOTONIC 纳秒时间戳（Single-Tick 时钟折叠）。
    const now: u64 = self.getMonoTimeNs(loop_iter);

    var udp_budget: usize = 1024;
    var has_packets = false;

    // 1. 优先消费 Peer Worker 派发过来的 UDP 数据报（peer ring 内皆本核目的包）
    if (peer_has) {
        drainPeerUdpPackets(Net, self, transport, engine_opt, now, &udp_budget, &has_packets);
    }

    // 2. 从自身绑定的 SHM sub-ring 批量拉取 UDP 数据报
    drainOwnUdpPackets(Net, self, transport, engine_opt, now, &udp_budget, &has_packets);

    if (has_packets) {
        self.hot.cached_quic_has_deadline = true;
        self.hot.udp_pending.store(true, .release);
        // 每批 ingest 后已 drainQuicTx 排空出站；此处只 flush 底层 zlstack 发送缓冲。
        transport.flushTx();
        if (comptime @hasDecl(Net, "flushPendingTxNotify")) {
            Net.flushPendingTxNotify();
        }
    } else {
        self.hot.udp_pending.store(false, .release);
    }
    return has_packets;
}

/// Peer Worker 移交的 UDP 数据报：就地压实后批量 ingest，并立即排空出站。
fn drainPeerUdpPackets(
    comptime Net: type,
    self: anytype,
    transport: *zlcore.quic.transport.UdpTransport,
    engine_opt: ?QuicEngineV2,
    now: u64,
    udp_budget: *usize,
    has_packets: *bool,
) void {
    self.hot.udp_pending.store(false, .release);
    if (self.udp_peer_ring) |peer_ring| {
        while (udp_budget.* > 0) {
            const peer_got = peer_ring.popBatch(&self.udp_recv_views);
            if (peer_got == 0) break;
            // 对端 worker 移交过来的报文：与 peer_forwarded 构成移交-消费两侧
            // 交叉校验（不等 ⇒ 有包滞留在 peer_ring 里未被唤醒消费）。
            self.path_diag.peer_consumed.raw += peer_got;
            // 单批最多 UDP_RECV_BATCH 包，可能大于剩余额度；udp_budget 只是
            // 本轮排空上界，收到的批次必须全处理，故夹取扣减防止 usize 下溢。
            udp_budget.* -= @min(udp_budget.*, peer_got);
            has_packets.* = true;
            // 就地压实本地包为前缀子数组（空包释放后跳过），随后一次 ingestBatch。
            var local_n: usize = 0;
            for (self.udp_recv_views[0..peer_got], 0..) |*pkt, pkt_idx| {
                if (pkt_idx + 2 < peer_got) {
                    const next_data = self.udp_recv_views[pkt_idx + 2].data;
                    if (next_data.len > 0) {
                        @prefetch(next_data.ptr, .{ .cache = .data, .locality = 3 });
                    }
                }
                if (pkt.data.len == 0) {
                    pkt.release();
                    continue;
                }
                if (local_n != pkt_idx) self.udp_recv_views[local_n] = pkt.*;
                local_n += 1;
            }
            if (engine_opt) |engine| {
                if (local_n > 0) {
                    if (ingestViews(engine, self.udp_recv_views[0..local_n], now)) |_| {} else |err| {
                        self.udp_ingest_failed +|= 1;
                        if (self.udp_ingest_failed == 1 or self.udp_ingest_failed % 1024 == 0) {
                            std.log.warn("[Worker {}] peer ingestBatch failed (accumulated {}): {any}", .{ self.cpu_id, self.udp_ingest_failed, err });
                        }
                    }
                    for (self.udp_recv_views[0..local_n]) |*v| v.release();
                    // 本批入站后立即排空出站（offer-then-consume 不变式：
                    // drain 至 tx_offered_count==0 才进入下一轮 ingestBatch）。
                    _ = drainQuicTx(Net, self, engine, transport, now);
                }
            } else {
                for (self.udp_recv_views[0..local_n]) |*v| v.release();
            }
        }
    }
}

/// 自身 SHM sub-ring 的 UDP 数据报：批量接收 → 路由/压实 → ingest → 排空出站。
fn drainOwnUdpPackets(
    comptime Net: type,
    self: anytype,
    transport: *zlcore.quic.transport.UdpTransport,
    engine_opt: ?QuicEngineV2,
    now: u64,
    udp_budget: *usize,
    has_packets: *bool,
) void {
    while (udp_budget.* > 0) {
        const got = transport.recvBatch(&self.udp_recv_views) catch |err| {
            // WouldBlock = 本轮收完；其余是真实故障，不能静默
            if (err != error.WouldBlock) {
                std.log.err("[Worker {}] UDP recvBatch failed: {any}", .{ self.cpu_id, err });
            }
            break;
        };
        if (got == 0) break;
        // 同上：recvBatch 单批最多 UDP_RECV_BATCH 包，不受剩余额度约束，
        // 额度耗尽前若来整批会令 udp_budget 下溢（历史 H3 掉 worker/尾延抖动根因）。
        udp_budget.* -= @min(udp_budget.*, got);
        has_packets.* = true;

        const local_n = route.routeUdpBatch(Net, self, got);
        if (engine_opt) |engine| {
            if (local_n > 0) {
                if (ingestViews(engine, self.udp_recv_views[0..local_n], now)) |_| {} else |err| {
                    self.udp_ingest_failed +|= 1;
                    if (self.udp_ingest_failed == 1 or self.udp_ingest_failed % 1024 == 0) {
                        std.log.warn("[Worker {}] ingestBatch failed (accumulated {}): {any}", .{ self.cpu_id, self.udp_ingest_failed, err });
                    }
                }
                for (self.udp_recv_views[0..local_n]) |*v| v.release();
                _ = drainQuicTx(Net, self, engine, transport, now);
            }
        } else {
            for (self.udp_recv_views[0..local_n]) |*v| v.release();
        }
    }
}
