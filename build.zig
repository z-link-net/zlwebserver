const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_zlstack = b.option(bool, "enable-zlstack", "Enable zlstack user-space protocol stack driver") orelse true;
    // zlstack 后端通过 UDS 与 daemon 通信，并使用 zlcore 的进程内 hook provider。
    // 默认 hooks 仅走 IPC，因此本二进制不链接 libzlstack。需要进程内快速路径的
    // 嵌入方应在启动前安装 libzlstack/SDK 导出的 hooks。生产环境仍需
    // 支持 AF_XDP 的网卡、已加载的 XDP/BPF 程序，以及 daemon 上的 HugePages。
    // 若要在没有该数据面的情况下测试，使用 posix 后端（-Denable-zlstack=false）。
    const http1 = b.option(bool, "http1", "Enable HTTP/1.1 protocol and TCP stack") orelse true;
    const http2 = b.option(bool, "http2", "Enable HTTP/2 protocol") orelse true;
    const http3 = b.option(bool, "http3", "Enable HTTP/3 protocol and QUIC stack") orelse true;
    // QUIC 引擎：默认 native（自研纯 Zig，不链接 ngtcp2）；回退 ngtcp2 需显式 -Dengine=hybrid
    const engine_type = b.option([]const u8, "engine", "QUIC engine implementation (native or hybrid), default native") orelse "native";
    const native_tracked_packets = b.option(usize, "native-tracked-packets", "Native QUIC per-packet-space tracking capacity") orelse 64;
    // HTTP/2 单连接并发流上限（同时决定每连接定长流槽数组；内存随该值线性增长）。
    const h2_max_streams = b.option(usize, "h2-max-streams", "HTTP/2 MAX_CONCURRENT_STREAMS and per-connection stream slots, 1..=128 (default 16)") orelse 16;
    // 静态文件头缓存布局（编译期容量）：运行时配置无法改变定长数组尺寸。
    const static_inline_max_bytes = @max(1, b.option(usize, "static-inline-max-bytes", "Static response inline body threshold in bytes (default 4096)") orelse 4096);
    const static_cache_key_max = @max(1, b.option(usize, "static-cache-key-max", "Static header-cache key length in bytes (default 256)") orelse 256);
    const static_cache_slots = @max(1, b.option(usize, "static-cache-slots", "Static header-cache ring slots per worker thread (default 4)") orelse 4);
    // 静态路径拼接缓冲大小（编译期，栈上定长数组；过大将增加栈占用）。
    const static_path_max = @max(64, b.option(usize, "static-path-max", "Static path buffer size in bytes (default 512)") orelse 512);
    // Worker 单轮 flush 批量上限（编译期循环上限）。
    const worker_flush_batch = @max(1, b.option(usize, "worker-flush-batch", "Worker flush batch capacity (default 1024)") orelse 1024);
    // Worker 队列/池容量（默认与历史常量一致）。
    const worker_buffer_pool = @max(1, b.option(usize, "worker-buffer-pool", "Worker buffer/send pool capacity (default 8192)") orelse 8192);
    const worker_task_queue = @max(1, b.option(usize, "worker-task-queue", "Cross-worker task queue capacity (default 65536)") orelse 65536);
    const worker_udp_queue = @max(1, b.option(usize, "worker-udp-queue", "QUIC UDP event queue capacity (default 8192)") orelse 8192);
    // decouple 队列容量（定长环形缓冲；默认与历史常量一致）。
    const decouple_conn_queue = @max(1, b.option(usize, "decouple-conn-queue", "Decouple per-connection queue capacity (default 1024)") orelse 1024);
    const decouple_listener_queue = @max(1, b.option(usize, "decouple-listener-queue", "Decouple listener queue capacity (default 65536)") orelse 65536);
    const decouple_event_queue = @max(1, b.option(usize, "decouple-event-queue", "Decouple event queue capacity (default 65536)") orelse 65536);

    const options = b.addOptions();
    options.addOption(bool, "enable_zlstack", enable_zlstack);
    options.addOption(bool, "http1", http1);
    options.addOption(bool, "http2", http2);
    options.addOption(bool, "http3", http3);
    options.addOption(usize, "h2_max_streams", h2_max_streams);
    options.addOption(usize, "static_inline_max_bytes", static_inline_max_bytes);
    options.addOption(usize, "static_cache_key_max", static_cache_key_max);
    options.addOption(usize, "static_cache_slots", static_cache_slots);
    options.addOption(usize, "static_path_max", static_path_max);
    options.addOption(usize, "worker_flush_batch", worker_flush_batch);
    options.addOption(usize, "worker_buffer_pool", worker_buffer_pool);
    options.addOption(usize, "worker_task_queue", worker_task_queue);
    options.addOption(usize, "worker_udp_queue", worker_udp_queue);
    options.addOption(usize, "decouple_conn_queue", decouple_conn_queue);
    options.addOption(usize, "decouple_listener_queue", decouple_listener_queue);
    options.addOption(usize, "decouple_event_queue", decouple_event_queue);

    const options_witness = b.addModule("build_options_witness", .{
        .root_source_file = b.path("src/build_options_witness.zig"),
        .target = target,
        .optimize = optimize,
    });
    options_witness.addOptions("build_options", options);

    const Backend = enum { posix, zlstack };
    // 引擎取值透传给 zlcore：zlcore 内部也引用 zlquic，两侧必须同一取值，
    // 否则同一编译图内 zlquic 会被实例化为两个不同根模块而报错。
    const zlcore_dep = b.dependency("zlcore", .{
        .target = target,
        .optimize = optimize,
        .backend = if (enable_zlstack) @as(Backend, .zlstack) else @as(Backend, .posix),
        .engine = engine_type,
        .@"native-tracked-packets" = native_tracked_packets,
    });

    // 依赖收敛：zlwebserver 不再直接依赖 zlquic。QUIC 引擎 / 传输 / 配置 / HTTP3 一律
    // 经 zlcore.quic facade 访问；引擎选项 engine_type 已透传给 zlcore（见上），由 zlcore
    // 单向拉入 zlquic，彻底消除同一编译图内 zlquic 被实例化为两个不同根模块的冲突。

    const server_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .omit_frame_pointer = false,
    });
    server_mod.addOptions("build_options", options);
    server_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
    server_mod.linkSystemLibrary("crypto", .{});

    const export_mod = b.addModule("zlwebserver", .{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    export_mod.addOptions("build_options", options);
    export_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
    export_mod.linkSystemLibrary("crypto", .{});

    const exe = b.addExecutable(.{
        .name = "zlwebserver",
        .root_module = server_mod,
        .use_llvm = true,
    });

    b.installArtifact(exe);

    const verify_mod = b.createModule(.{
        .root_source_file = b.path("src/verify_proxy_dns.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    verify_mod.addOptions("build_options", options);
    verify_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
    verify_mod.linkSystemLibrary("crypto", .{});
    const verify_exe = b.addExecutable(.{
        .name = "verify_proxy_dns",
        .root_module = verify_mod,
    });
    b.installArtifact(verify_exe);

    const tests_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    tests_mod.addOptions("build_options", options);
    tests_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
    tests_mod.linkSystemLibrary("crypto", .{});

    const unit_tests = b.addTest(.{
        .root_module = tests_mod,
    });

    const run_unit_tests = b.addRunArtifact(unit_tests);
    run_unit_tests.setCwd(b.path("."));
    if (b.args) |args| {
        run_unit_tests.addArgs(args);
    }
    const test_step = b.step("test", "Run unit tests");

    const style_check = b.addSystemCommand(&.{ "python3", "zlstack-abi/tools/workspace/check_style.py", "--workspace-root", ".", "--project", "zlwebserver" });
    style_check.setCwd(b.path(".."));
    test_step.dependOn(&style_check.step);
    test_step.dependOn(&run_unit_tests.step);

    // P1 门禁：以生产优化模式完整实例化入口编译图。
    // Debug 测试按需分析，跨文件私有访问等错误可能被惰性分析掩盖；
    // 该步骤不运行测试，只强制 ReleaseFast 编译，捕获仅完整实例化时暴露的问题。
    const release_check_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
        .omit_frame_pointer = false,
    });
    release_check_mod.addOptions("build_options", options);
    release_check_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
    release_check_mod.linkSystemLibrary("crypto", .{});
    const release_check_exe = b.addExecutable(.{
        .name = "zlwebserver-release-check",
        .root_module = release_check_mod,
        .use_llvm = true,
    });
    const release_check_step = b.step("check-release", "Compile the server with ReleaseFast to catch optimization-only errors");
    release_check_step.dependOn(&release_check_exe.step);
    test_step.dependOn(&release_check_exe.step);

    const h3_tests = b.addTest(.{
        .root_module = tests_mod,
        .filters = &.{"Http3Adapter"},
    });
    const run_h3_tests = b.addRunArtifact(h3_tests);
    const h3_test_step = b.step("test-http3", "Run Http3Adapter unit tests");
    h3_test_step.dependOn(&run_h3_tests.step);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }
    const run_step = b.step("run", "Run the zlwebserver");
    run_step.dependOn(&run_cmd.step);
}
