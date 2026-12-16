//! 默认监听端口与 HTTP 运行时默认值（配置与运行时上下文的单一事实源）。
pub const default_http_port: u16 = 8080; // allow-hardcoded: 默认值单一事实源
pub const default_https_port: u16 = 8443; // allow-hardcoded: 默认值单一事实源
pub const default_quic_port: u16 = 9443; // allow-hardcoded: 默认值单一事实源

/// Alt-Svc 的 ma（秒）默认值。
pub const default_alt_svc_max_age_secs: u32 = 86400; // allow-hardcoded: 默认值单一事实源
/// Alt-Svc 是否携带 persist=1。
pub const default_alt_svc_persist: bool = true;
/// 静态文件 Cache-Control max-age（秒）。
pub const default_static_max_age_secs: u32 = 3600; // allow-hardcoded: 默认值单一事实源
/// 运行期静态资源压缩的最小实体字节数（小响应压缩收益不抵 CPU）。
pub const default_runtime_compress_min_bytes: usize = 1024; // allow-hardcoded: 默认值单一事实源
/// 运行期静态资源压缩的最大实体字节数（与 runtime_compress.scratch_capacity 一致）。
pub const default_runtime_compress_max_bytes: usize = 1 << 18;

/// HTTP/1 请求行 + 头部字节上限。
pub const default_max_header_bytes: usize = 16 * 1024; // allow-hardcoded: 默认值单一事实源
/// H1/H2 请求体字节上限。
pub const default_max_body_bytes: usize = 1024 * 1024; // allow-hardcoded: 默认值单一事实源

/// QUIC 出站槽位单报文上限（worker.zig QUIC_TX_MTU）。
/// native 引擎 pollTransmit 要求槽位不小于实际报文长度，否则发送会断流。
pub const max_quic_tx_payload: u16 = 1536; // allow-hardcoded: 默认值单一事实源
