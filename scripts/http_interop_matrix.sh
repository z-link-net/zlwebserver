#!/usr/bin/env bash
# Cross-language HTTP/1.1, HTTP/2, HTTP/3 interop matrix against zlwebserver
# (posix backend, local loopback).
#
# Dependencies: zig, gcc, curl, go, cargo/rustc, node, python3 with h2 + aioquic.
# Skips are explicit: C/Node have no HTTP/3 client stack here; the Rust reqwest
# H3 path needs its built-in rustls provider, which conflicts with the X25519
# pin used to work around the server's hybrid-group interop gap.
set -euo pipefail
export NODE_NO_WARNINGS=1

ZLWEB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(cd "${ZLWEB_DIR}/.." && pwd)"
SDK_INTEROP="${ROOT}/zlstack-sdk/tests/http_interop"
TMP="$(mktemp -d /tmp/zlweb-interop-XXXXXX)"
H1_PORT="${H1_PORT:-18080}"
H2_PORT="${H2_PORT:-18443}"
H3_PORT="${H3_PORT:-19443}"
SERVER_PID=""
PASS=0
FAIL=0
SKIP=0

cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP}"
}
trap cleanup EXIT

cat > "${TMP}/zlwebserver.toml" <<EOF
workers = 2
port = ${H1_PORT}
http2_port = ${H2_PORT}
http3_port = ${H3_PORT}
enable_http3 = true
static_root = "${ZLWEB_DIR}/www"
worker_capacity = 1024
max_conns_per_worker = 1024

[tuning]
zero_copy_tx = false

[tls]
enabled = true
cert_file = "${ZLWEB_DIR}/certs/server.crt"
key_file = "${ZLWEB_DIR}/certs/server.key"
cipher_suite = "aes_128_gcm"

[proxy]
enabled = false

[firewall]
enabled = false
EOF

echo "==> build server (posix, http3)"
(cd "${ZLWEB_DIR}" && zig build -Denable-zlstack=false -Dhttp3=true)

echo "==> build clients"
gcc -O2 -o "${TMP}/c_h1" "${SDK_INTEROP}/c_http.c"
if command -v go >/dev/null 2>&1; then
    (cd "${SDK_INTEROP}/go_http" && go build -o "${TMP}/gohttp" .)
else
    echo "SKIP go client build (go missing)" >&2
fi
if command -v cargo >/dev/null 2>&1; then
    (cd "${SDK_INTEROP}/rust_http" && RUSTFLAGS='--cfg reqwest_unstable' cargo build --release --quiet)
else
    echo "SKIP rust client build (cargo missing)" >&2
fi

echo "==> start zlwebserver"
ZLWEBSERVER_CONFIG="${TMP}/zlwebserver.toml" "${ZLWEB_DIR}/zig-out/bin/zlwebserver" >"${TMP}/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:${H1_PORT}/" >/dev/null 2>&1; then break; fi
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
        echo "server exited early:" >&2
        tail -30 "${TMP}/server.log" >&2
        exit 1
    fi
    sleep 0.1
done

run_cell() {
    local lang="$1" proto="$2" expect="$3"
    shift 3
    local out rc=0
    out="$(timeout 20 "$@" 2>&1)" || rc=$?
    if [[ ${rc} -ne 0 || "${out}" != 200* || "${out}" != *"${expect}"* ]]; then
        printf '%-8s %-3s FAIL  rc=%s out=%s\n' "${lang}" "${proto}" "${rc}" "${out//$'\n'/ }"
        FAIL=$((FAIL + 1))
        return
    fi
    printf '%-8s %-3s PASS  %s\n' "${lang}" "${proto}" "${out//$'\n'/ }"
    PASS=$((PASS + 1))
}

skip_cell() {
    printf '%-8s %-3s SKIP  %s\n' "$1" "$2" "$3"
    SKIP=$((SKIP + 1))
}

H1="http://127.0.0.1:${H1_PORT}/"
H2="https://127.0.0.1:${H2_PORT}/"
H3="https://127.0.0.1:${H3_PORT}/"

# C
run_cell c h1 1.1 "${TMP}/c_h1" 127.0.0.1 "${H1_PORT}"
run_cell c h2 2 curl -sS --http2 -k -o /dev/null -w '%{http_code} %{http_version}' "${H2}"
skip_cell c h3 "no HTTP/3 client stack available"

# Rust
if [[ -x "${SDK_INTEROP}/rust_http/target/release/rust_http" ]]; then
    RUST_BIN="${SDK_INTEROP}/rust_http/target/release/rust_http"
    run_cell rust h1 1.1 "${RUST_BIN}" h1 "${H1}"
    run_cell rust h2 2.0 "${RUST_BIN}" h2 "${H2}"
    skip_cell rust h3 "reqwest H3 cannot use the X25519-pinned rustls config"
else
    skip_cell rust h1 "cargo unavailable"
    skip_cell rust h2 "cargo unavailable"
    skip_cell rust h3 "cargo unavailable"
fi

# Go
if [[ -x "${TMP}/gohttp" ]]; then
    run_cell go h1 1.1 "${TMP}/gohttp" h1 "${H1}"
    run_cell go h2 2.0 "${TMP}/gohttp" h2 "${H2}"
    run_cell go h3 3.0 "${TMP}/gohttp" h3 "${H3}"
else
    skip_cell go h1 "go missing"
    skip_cell go h2 "go missing"
    skip_cell go h3 "go missing"
fi

# Node.js
run_cell node h1 1.1 node "${SDK_INTEROP}/node_http.js" h1 "${H1}"
run_cell node h2 2.0 node "${SDK_INTEROP}/node_http.js" h2 "${H2}"
skip_cell node h3 "Node has no built-in HTTP/3 client"

# Python
run_cell python h1 1.1 python3 "${SDK_INTEROP}/python_http.py" h1 "${H1}"
run_cell python h2 2.0 python3 "${SDK_INTEROP}/python_http.py" h2 "${H2}"
run_cell python h3 3.0 python3 "${SDK_INTEROP}/python_http.py" h3 "${H3}"

echo
echo "summary: pass=${PASS} fail=${FAIL} skip=${SKIP}"
if [[ ${FAIL} -ne 0 ]]; then
    echo "HTTP_INTEROP_FAIL"
    exit 1
fi
echo "HTTP_INTEROP_PASS"
