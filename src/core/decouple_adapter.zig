//! DecoupledSocketAdapter 适配器门面。
// DecoupledSocketAdapter：worker 侧适配器，将 zlwebserver
// Worker 线程通过共享环形缓冲表连接到 zlstack 分片。
//
// 2026-12-05 拆分：全局状态初始化 → decouple_adapter_state.zig，控制面 →
// decouple_adapter_control.zig，数据面 I/O → decouple_adapter_io.zig，事件
// 收割/accept 分发 → decouple_adapter_dispatch.zig。本文件保留门面与同名
// 薄转发，`DecoupledSocketAdapter` 类型与所有 trait 方法保持不变。

const std = @import("std");
const zlcore = @import("zlcore");
pub const SocketApiAdapter = zlcore.impl.socket;
const socket_traits = zlcore.traits.socket;
const zabi = zlcore.zabi;
const decouple_queues = @import("decouple_queues.zig");
const OutgoingBuffer = decouple_queues.OutgoingBuffer;

const state = @import("decouple_adapter_state.zig");
const control = @import("decouple_adapter_control.zig");
const io = @import("decouple_adapter_io.zig");
const dispatch = @import("decouple_adapter_dispatch.zig");

pub const ZcBuffer = SocketApiAdapter.ZcBuffer;
pub const ConnState = SocketApiAdapter.ConnState;

pub const DecoupledSocketAdapter = struct {
    // ============================================================================
    // 全局状态
    // ============================================================================
    pub fn globalInit(allocator: std.mem.Allocator, webserver_workers: usize) anyerror!void {
        return state.globalInit(allocator, webserver_workers);
    }

    pub fn globalDeinit(allocator: std.mem.Allocator) void {
        state.globalDeinit(allocator);
    }

    // ============================================================================
    // 控制面
    // ============================================================================
    pub fn initRuntime() void {
        control.initRuntime();
    }

    pub fn registerWorker(config: socket_traits.WorkerConfig) anyerror!u32 {
        return control.registerWorker(config);
    }

    pub fn unregisterWorker(queue_id: u32) void {
        control.unregisterWorker(queue_id);
    }

    pub fn listen(port: u16) anyerror!u64 {
        return control.listen(port);
    }

    pub fn listenOnAllShards(port: u16) anyerror!u64 {
        return control.listenOnAllShards(port);
    }

    pub fn accept(listener_id: u64) anyerror!u64 {
        return control.accept(listener_id);
    }

    pub fn connectWithProto(proto: u8, host: []const u8, port: u16) anyerror!u64 {
        return control.connectWithProto(proto, host, port);
    }

    /// 外联连接 owner 选择：无线程绑定时在 1..workers 间轮询，单 worker 时固定 0。
    pub fn chooseOutgoingOwner(rr: usize, workers: usize) u16 {
        return control.chooseOutgoingOwner(rr, workers);
    }

    pub fn connect(host: []const u8, port: u16) anyerror!u64 {
        return control.connect(host, port);
    }

    /// P2 异步建桥：把外联 conn 的 owner 收编到指定 worker。
    pub fn adoptOutgoingConn(conn_id: u64, owner_worker: u16) void {
        control.adoptOutgoingConn(conn_id, owner_worker);
    }

    /// Plan v2.2 P1.2: 非阻塞外联直接由 Worker 线程发起进入 POSIX 传输层。
    pub fn connectAsync(req: anytype) !void {
        return control.connectAsync(req);
    }

    /// Plan v2.2: 驱动本地 POSIX 外联状态机（由 Worker 主循环阶段调用）。
    pub fn serviceConnects() void {
        control.serviceConnects();
    }

    /// Plan v2.2: 重新武装 POSIX 套接字边沿。
    pub fn rearm(conn_id: u64) void {
        control.rearm(conn_id);
    }

    /// Plan v2.2: 半关闭（Half-Close / FIN）。
    pub fn shutdownWrite(conn_id: u64) anyerror!void {
        return control.shutdownWrite(conn_id);
    }

    pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
        control.setConnWorker(conn_id, worker_id);
    }

    pub fn getConnWorker(conn_id: u64) ?u16 {
        return control.getConnWorker(conn_id);
    }

    pub fn pushIncomingEvent(target_worker: usize, ev: socket_traits.SocketEvent) void {
        control.pushIncomingEvent(target_worker, ev);
    }

    pub fn wakeWorker(worker_id: u16) void {
        control.wakeWorker(worker_id);
    }

    pub fn udpWorkerSubRingHasPending(wid: ?u16) bool {
        return control.udpWorkerSubRingHasPending(wid);
    }

    pub fn handoffTakeover(old_pid: i32, port: u16) !u32 {
        return control.handoffTakeover(old_pid, port);
    }

    // ============================================================================
    // 数据面 I/O
    // ============================================================================
    pub fn send(conn_id: u64, buf: []const u8) anyerror!usize {
        return io.send(conn_id, buf);
    }

    pub fn flushPendingTxNotify() void {
        io.flushPendingTxNotify();
    }

    pub fn recv(conn_id: u64, out: []u8) anyerror!usize {
        return io.recv(conn_id, out);
    }

    pub fn recvZc(conn_id: u64) anyerror!ZcBuffer {
        return io.recvZc(conn_id);
    }

    pub inline fn allocTxBuffer() ?[]u8 {
        return io.allocTxBuffer();
    }

    pub inline fn releaseTxBuffer(slice: []u8) void {
        io.releaseTxBuffer(slice);
    }

    pub inline fn udpAllocTxBuffer() ?[]u8 {
        return io.udpAllocTxBuffer();
    }

    pub inline fn udpReleaseTxBuffer(slice: []u8) void {
        io.udpReleaseTxBuffer(slice);
    }

    pub fn configureShmMagazine(capacity: usize, refill: usize) void {
        io.configureShmMagazine(capacity, refill);
    }

    pub fn releaseZcBuffer(handle: *anyopaque) void {
        io.releaseZcBuffer(handle);
    }

    pub fn close(conn_id: u64) anyerror!void {
        return io.close(conn_id);
    }

    pub fn getStateById(conn_id: u64) ConnState {
        return io.getStateById(conn_id);
    }

    pub fn peerAddr(conn_id: u64) ?socket_traits.PeerAddr {
        return io.peerAddr(conn_id);
    }

    /// 发送进度：complete=false 时 item 携带更新后的偏移，供剩余部分继续发送。
    pub const SendProgress = io.SendProgress;

    pub fn advanceOutgoing(item: OutgoingBuffer, sent: usize) SendProgress {
        return io.advanceOutgoing(item, sent);
    }

    pub fn sendBatchMulti(reqs: []const socket_traits.SendRequest) anyerror!usize {
        return io.sendBatchMulti(reqs);
    }

    pub fn globalStageStats() *SocketApiAdapter.StageStats {
        return io.globalStageStats();
    }

    pub fn driveOnce() anyerror!usize {
        return io.driveOnce();
    }

    pub fn driveAndPublish() anyerror!usize {
        return io.driveAndPublish();
    }

    pub fn driveAndPublishOn(worker_id: u16) anyerror!usize {
        return io.driveAndPublishOn(worker_id);
    }

    pub noinline fn reapOn(worker_id: u16) ?socket_traits.SocketEvent {
        return io.reapOn(worker_id);
    }

    pub noinline fn reapOnBatch(worker_id: u16, out: []socket_traits.SocketEvent) usize {
        return io.reapOnBatch(worker_id, out);
    }

    // ============================================================================
    // 事件收割 / accept 分发
    // ============================================================================
    pub noinline fn waitOn(worker_id: u16, timeout_ms: i32) anyerror!usize {
        return dispatch.waitOn(worker_id, timeout_ms);
    }

    /// 单批 reap 容量：配置值至少为 1，且不超过调用方缓冲区。
    pub fn reapBatchCap(configured: usize, buf_len: usize) usize {
        return dispatch.reapBatchCap(configured, buf_len);
    }

    /// 扣减 accept 预算；批量可能超过剩余预算，最低归零。
    pub fn consumeBudget(budget: *usize, used: usize) void {
        dispatch.consumeBudget(budget, used);
    }

    /// known_listeners 探测节流：accept 突发期、每 256 轮兜底、或 SHM 有就绪连接时才探测。
    pub fn shouldProbeKnownListeners(burst_remaining: usize, probe_tick: u64, has_shm_accepts: bool) bool {
        return dispatch.shouldProbeKnownListeners(burst_remaining, probe_tick, has_shm_accepts);
    }

    /// 无 owner 的连接类事件中，send_ready/closed/reset/err 属于孤儿事件。
    pub fn isOrphanSocketEvent(typ: zabi.EventType) bool {
        return dispatch.isOrphanSocketEvent(typ);
    }

    /// touched-shard 掩码位；shard 索引超出 64 位时返回 0。
    pub fn shardMaskBit(index: usize) u64 {
        return dispatch.shardMaskBit(index);
    }
};
