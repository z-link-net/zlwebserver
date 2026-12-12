#!/usr/bin/env bash
# zlwebserver 聚合校验入口（AF_XDP 模式）：
#   AF_XDP 环境预检 → AF_XDP/zlstack 后端单测 → posix 兼容性 → http3-off → 风格 → 格式 → 文档链接。
#
# 前置条件：zlstackd 以 AF_XDP 后端启动（zlstack/scripts/ops/start_af_xdp.sh start），
#           zlstack.toml [network].backend = "af_xdp" 且网卡已挂载 XDP 程序。
#
# 用法：./scripts/check_all.sh
# 退出码：0 = 全部通过；非 0 = 任一步骤失败（set -e 立即停止）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> [1/7] AF_XDP preflight"
python3 - <<'PY'
import os
import subprocess
import sys
import tomllib

cfg = tomllib.load(open("zlstack.toml", "rb"))
net = cfg.get("network", {})
backend = net.get("backend")
iface = net.get("interface")
if backend != "af_xdp":
    sys.exit(f"zlstack.toml [network].backend={backend!r}, expected 'af_xdp'")
if not iface:
    sys.exit("zlstack.toml [network].interface is missing")
try:
    link = subprocess.run(["ip", "link", "show", iface], capture_output=True, text=True, check=False)
except FileNotFoundError:
    sys.exit("ip command not found (iproute2 required)")
if link.returncode != 0 or "prog/xdp" not in link.stdout:
    sys.exit(f"no XDP program attached to {iface}; run zlstack/scripts/ops/start_af_xdp.sh start")
sock = os.environ.get("ZLSTACK_IPC_PATH", "/var/run/zlstack.sock")
if not os.path.exists(sock):
    sys.exit(f"zlstack app socket missing: {sock}; run zlstack/scripts/ops/start_af_xdp.sh start")
queues = cfg.get("af_xdp", {}).get("queue_count")
print(f"backend=af_xdp iface={iface} queues={queues} app_socket={sock}")
PY

echo "==> [2/7] AF_XDP / zlstack backend: zig build test"
zig build test --summary all

echo "==> [3/7] posix compatibility: zig build test -Denable-zlstack=false"
zig build test -Denable-zlstack=false --summary all

echo "==> [4/7] posix + http3-off: zig build test -Denable-zlstack=false -Dhttp3=false"
zig build test -Denable-zlstack=false -Dhttp3=false --summary all

echo "==> [5/7] style gate: check_style.py --project zlwebserver"
python3 ../zlstack-abi/tools/workspace/check_style.py --workspace-root .. --project zlwebserver

echo "==> [6/7] format: zig fmt --check src build.zig"
zig fmt --check src build.zig

echo "==> [7/7] docs: internal markdown links"
python3 - <<'PY'
import os
import re

files = ["README.md"]
for dp, _, fs in os.walk("docs"):
    files.extend(os.path.join(dp, f) for f in fs if f.endswith(".md"))

bad = []
for path in files:
    text = open(path, encoding="utf-8", errors="ignore").read()
    for target in re.findall(r"\]\(([^)]+)\)", text):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = target.split("#", 1)[0]
        if not rel.endswith(".md"):
            continue
        resolved = os.path.normpath(os.path.join(os.path.dirname(path), rel))
        if not os.path.exists(resolved):
            bad.append(f"{path} -> {target}")

if bad:
    print("broken markdown links:")
    for item in bad:
        print("  " + item)
    raise SystemExit(1)
print(f"checked {len(files)} markdown files: 0 broken links")
PY

echo "RESULT PASS"
