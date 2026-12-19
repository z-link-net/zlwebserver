#!/usr/bin/env bash
# H1 下游 → H2C 上游会话池 + 运行期压缩回归。
# 覆盖：200/404、1 MiB 校验、gzip 响应、连续请求复用同一上游连接。
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZWS_DIR="${ZWS_DIR:-${REPO_ROOT}}"
BIN="${BIN:-${ZWS_DIR}/zig-out-posix/bin/zlwebserver}"
UP_PORT="${UP_PORT:-18182}"
PROXY_PORT="${PROXY_PORT:-18180}"
WORK="$(mktemp -d /tmp/h1_h2_proxy.XXXXXX)"
UP_PID=""; ZWS_PID=""; FAIL=0

cleanup() {
  [ -n "${ZWS_PID}" ] && kill "${ZWS_PID}" 2>/dev/null || true
  [ -n "${UP_PID}" ] && kill "${UP_PID}" 2>/dev/null || true
  wait 2>/dev/null || true
  if [ "${FAIL}" = "0" ]; then rm -rf "${WORK}"; else echo "  [保留] WORK=${WORK}"; fi
}
trap cleanup EXIT

pass(){ echo "  [PASS] $1"; }
fail(){ echo "  [FAIL] $1"; FAIL=1; }

if [ ! -x "${BIN}" ]; then
  ( cd "${ZWS_DIR}" && zig build -Denable-zlstack=false --prefix zig-out-posix )
fi

mkdir -p "${WORK}/upwww/api" "${WORK}/empty"
cp "${ZWS_DIR}/www/index.html" "${WORK}/upwww/api/index.html"
python3 - "${WORK}" <<'PY'
import sys
w=sys.argv[1]
open(w+'/upwww/api/text.txt','wb').write(b'a'*4096)
open(w+'/upwww/api/big.bin','wb').write(bytes(range(256))*4096)
PY

cat > "${WORK}/up.toml" <<TOML
workers = 1
port = ${UP_PORT}
enable_http3 = false
static_root = "${WORK}/upwww"
TOML

cat > "${WORK}/proxy.toml" <<TOML
workers = 1
port = ${PROXY_PORT}
enable_http3 = false
static_root = "${WORK}/empty"
static_runtime_compress = true
static_runtime_compress_min_bytes = 0

[proxy]
enabled = true
path_prefix = "/api"
connect_timeout_ms = 3000

[[upstreams]]
node = "h2c://127.0.0.1:${UP_PORT}"
TOML

export ZLWEBSERVER_DRIVER=posix
ZLWEBSERVER_CONFIG="${WORK}/up.toml" "${BIN}" >"${WORK}/up.log" 2>&1 &
UP_PID=$!
ZLWEBSERVER_CONFIG="${WORK}/proxy.toml" "${BIN}" >"${WORK}/proxy.log" 2>&1 &
ZWS_PID=$!

for _ in $(seq 1 80); do
  if curl -fsS --max-time 1 "http://127.0.0.1:${UP_PORT}/api/index.html" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
if ! curl -fsS --max-time 3 "http://127.0.0.1:${PROXY_PORT}/api/index.html" >/dev/null 2>&1; then
  fail "代理/上游未就绪（查看 ${WORK} 日志）"
  exit 1
fi

code=$(curl -sS --max-time 5 -o "${WORK}/idx" -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/index.html")
[ "${code}" = "200" ] && cmp -s "${WORK}/idx" "${WORK}/upwww/api/index.html" \
  && pass "H2C 回源 200 且正文一致" || fail "H2C 回源 200/正文不一致 code=${code}"

code=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/missing")
[ "${code}" = "404" ] && pass "H2C 回源 404 透传" || fail "H2C 404 透传异常 code=${code}"

curl -sS --max-time 10 "http://127.0.0.1:${PROXY_PORT}/api/big.bin" -o "${WORK}/big"
if cmp -s "${WORK}/big" "${WORK}/upwww/api/big.bin"; then
  pass "1 MiB 大响应校验一致"
else
  fail "1 MiB 大响应不一致"
fi

curl -sS --max-time 5 -H 'Accept-Encoding: gzip' -D "${WORK}/hdr" \
  "http://127.0.0.1:${PROXY_PORT}/api/text.txt" -o "${WORK}/text.gz"
if grep -qai '^content-encoding: gzip' "${WORK}/hdr" && gzip -dc "${WORK}/text.gz" > "${WORK}/text.out" \
   && cmp -s "${WORK}/text.out" "${WORK}/upwww/api/text.txt"; then
  pass "H1→H2 会话流响应 gzip 且解压一致"
else
  fail "H1→H2 响应压缩异常"
fi

for _ in $(seq 1 10); do
  curl -sS --max-time 5 -o /dev/null "http://127.0.0.1:${PROXY_PORT}/api/index.html"
done
conns=$(ss -Htn state established "dport = :${UP_PORT}" 2>/dev/null | grep -c . || true)
if [ "${conns}" = "1" ]; then
  pass "连续 10 次请求复用 1 条上游连接"
else
  fail "上游连接复用异常 conns=${conns}"
fi

echo "== 结果 FAIL=${FAIL} =="
exit "${FAIL}"
