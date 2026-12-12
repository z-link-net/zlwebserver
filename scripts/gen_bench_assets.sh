#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WWW_DIR="${SCRIPT_DIR}/../www"

mkdir -p "$WWW_DIR"

dd if=/dev/zero of="${WWW_DIR}/big16k.bin" bs=1024 count=16 status=none
dd if=/dev/zero of="${WWW_DIR}/big64k.bin" bs=1024 count=64 status=none
dd if=/dev/zero of="${WWW_DIR}/big256k.bin" bs=1024 count=256 status=none

echo "Generated benchmark payload files in ${WWW_DIR}"
