//! 流水线连接状态定义。
// ============================================================================
// 流水线连接状态定义 (Pipeline Connection State Definitions)
//
// 本文件是 ConnectionState 枚举的唯一定义源，且不引用其他流水线模块
// （叶子模块）。RequestContext 定义在 pipeline/context.zig，按需直接引用。
//
// 状态流转：
//   Accept → ReadRxBuffer → ParseComptime(C) → RouteMatch(C)
//   → FilterBefore(A) → ProcessHandler(A) → FilterAfter(A)
//   → WriteTxBuffer → (循环/Close)
//
// 三层架构说明：
// - A (Application): Filter/Handler 层，处理业务逻辑
// - B (Bridge): Pipeline 核心层，管理缓冲区、零拷贝、指标
// - C (Comptime): 编译期代码生成层，高性能解析和路由
// ============================================================================
const std = @import("std");

/// 连接状态枚举（统一定义，含完整的三层架构状态流转）
/// 这是唯一的 ConnectionState 定义，其他模块通过 re-export 使用
pub const ConnectionState = enum {
    Accept, // 初始状态：连接刚被接受，等待开始处理（A 层）
    ReadRxBuffer, // 读取状态：从套接字读取数据到接收缓冲区
    ParseRequest, // HTTP 请求解析（完整路径，含 HTTP/2 检测）
    ParseComptime, // 触发 C 层解析：编译期代码生成的高性能 HTTP 解析器
    RouteMatch, // 触发 C 层路由匹配：根据请求路径确定处理器
    RouteRequest, // （保留）备用路由路径
    ProcessHandler, // 触发 A 层 Handler：执行业务处理器逻辑
    ProcessRequest, // （保留）备用处理器路径
    FilterBefore, // 触发 A 层 Filter：在处理器执行前运行的预检链
    FilterAfter, // 触发 A 层 Filter：在处理器执行后运行的后置链
    WriteContinue, // 写入状态：发送 100 Continue 后继续读取请求体
    WriteTxBuffer, // 写入状态：将响应数据发送回客户端
    ProxyConnecting, // P2 异步建桥：等待上游 connect 完成（worker serviceProxyConnects 驱动）
    Bridged, // P2 桥已建立：recv 事件经 bridgeData 透传，不再进入 HTTP 解析
    Close, // 关闭状态：清理资源并关闭连接
};

// RequestContext 统一定义在 context.zig；本文件不再反向 re-export，
// 以保持 state.zig 为叶子模块（context → state 单向依赖）。
