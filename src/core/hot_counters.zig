//! Worker-thread hot-path counters.
// ============================================================================
// Hot Path Counters
//
// 请求热路径只更新线程本地计数，由所属 Worker 周期性批量刷新到
// shared.global_state，避免每个请求都对全局原子执行 fetchAdd。
// 每个 Worker 是独立线程，threadlocal 与其 flush 点同线程，无需加锁。
// ============================================================================
const shared = @import("shared_state.zig");

const Counters = struct {
    pipeline_steps: u64 = 0,
    app_send_attempts: u64 = 0,
    app_send_wouldblock: u64 = 0,
    response_single_send: u64 = 0,
    response_partial_send: u64 = 0,
    response_complete: u64 = 0,
    rx_bytes: u64 = 0,
};

threadlocal var local: Counters = .{};

pub inline fn pipelineSteps(n: u64) void {
    local.pipeline_steps += n;
}

pub inline fn sendAttempt() void {
    local.app_send_attempts += 1;
}

pub inline fn sendWouldBlock() void {
    local.app_send_wouldblock += 1;
}

pub inline fn responseSingleSend() void {
    local.response_single_send += 1;
}

pub inline fn responsePartialSend() void {
    local.response_partial_send += 1;
}

pub inline fn responseComplete() void {
    local.response_complete += 1;
}

pub inline fn rxBytes(n: u64) void {
    local.rx_bytes += n;
}

/// 批量提交本线程累计值。仅在计数非零时执行全局原子操作。
pub fn flush() void {
    if (local.pipeline_steps != 0) {
        _ = shared.global_state.pipeline_steps.fetchAdd(local.pipeline_steps, .monotonic);
        local.pipeline_steps = 0;
    }
    if (local.app_send_attempts != 0) {
        _ = shared.global_state.app_send_attempts.fetchAdd(local.app_send_attempts, .monotonic);
        local.app_send_attempts = 0;
    }
    if (local.app_send_wouldblock != 0) {
        _ = shared.global_state.app_send_wouldblock.fetchAdd(local.app_send_wouldblock, .monotonic);
        local.app_send_wouldblock = 0;
    }
    if (local.response_single_send != 0) {
        _ = shared.global_state.response_single_send.fetchAdd(local.response_single_send, .monotonic);
        local.response_single_send = 0;
    }
    if (local.response_partial_send != 0) {
        _ = shared.global_state.response_partial_send.fetchAdd(local.response_partial_send, .monotonic);
        local.response_partial_send = 0;
    }
    if (local.response_complete != 0) {
        _ = shared.global_state.response_complete.fetchAdd(local.response_complete, .monotonic);
        local.response_complete = 0;
    }
    if (local.rx_bytes != 0) {
        _ = shared.global_state.rx_bytes.fetchAdd(local.rx_bytes, .monotonic);
        local.rx_bytes = 0;
    }
}

test "hot counters: batch into global state" {
    const before = shared.global_state.response_complete.load(.monotonic);
    responseComplete();
    responseComplete();
    flush();
    try @import("std").testing.expectEqual(before + 2, shared.global_state.response_complete.load(.monotonic));
}
