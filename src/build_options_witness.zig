//! 编译期 build_options 能力位见证，供条件编译引用。
const options = @import("build_options");

pub const enable_zlstack = options.enable_zlstack;
pub const http3 = options.http3;
