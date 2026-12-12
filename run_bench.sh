#!/bin/bash
# =============================================================================
# zlwebserver 极简本地压测拉起脚本（设置大页并启动单实例）
# 生产运维启停请使用 zlstack/scripts/start_af_xdp.sh
# =============================================================================
export ZLSTACK_DEBUG=false

MAX_RUNTIME_SECS="${ZLWEBSERVER_MAX_RUNTIME_SECS:-3600}"
export ZLWEBSERVER_MAX_RUNTIME_SECS="$MAX_RUNTIME_SECS"

echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages 2>/dev/null || true

./zig-out/bin/zlwebserver &
SERVER_PID=$!

cleanup() {
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null
        sleep 2
        kill -9 "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

wait "$SERVER_PID"
