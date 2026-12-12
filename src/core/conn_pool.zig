//! TCP 连接池导出。
// ============================================================================
// TCP 连接池 (Connection Pool)
//
// 对 zlcore 连接池模块的导出。
// 预分配 TCP 连接对象，避免高频创建/销毁的开销。
// 每个 Worker 持有独立的连接池实例。
// ============================================================================
const zlcore = @import("zlcore");
pub const TcpConn = zlcore.utils.conn_pool.TcpConn;
pub const TcpConnPool = zlcore.utils.conn_pool.TcpConnPool;
