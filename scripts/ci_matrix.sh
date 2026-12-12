#!/usr/bin/env bash
# zlwebserver 无硬件构建矩阵（CI 用）：
#   默认（zlstack + zlcore）→ 关闭 zlstack（posix）→ 再关闭 http3。
# 仅覆盖无需 AF_XDP 网卡 / XDP 程序 / HugePages 的编译与单测组合；
# 需要真实数据面的校验仍由 scripts/check_all.sh 负责。
#
# 用法：./scripts/ci_matrix.sh
# 退出码：0 = 全部通过；非 0 = 任一步骤失败（set -e 立即停止）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Worker 集成用例以 zlstackd socket 是否存在作为开关，但用例本身使用 mock transport。
# 放置一个占位文件即可让这些用例在无 daemon 的 CI 上真正执行，而不是被静默跳过。
MOCK_SOCK="${ZLSTACK_IPC_PATH:-/tmp/zlstack-mock.sock}"
: >"$MOCK_SOCK"
export ZLSTACK_IPC_PATH="$MOCK_SOCK"
trap 'rm -f "$MOCK_SOCK"' EXIT

echo "==> [1/3] default: zlstack + zlcore"
zig build test --summary all

echo "==> [2/3] posix: -Denable-zlstack=false"
zig build test -Denable-zlstack=false --summary all

echo "==> [3/3] posix + http3-off: -Denable-zlstack=false -Dhttp3=false"
zig build test -Denable-zlstack=false -Dhttp3=false --summary all

echo "RESULT PASS"
