#!/usr/bin/env bash
set -euo pipefail

# Clean rebuild helper.
# This avoids ABI mismatches if you previously compiled before updating headers.

cd "$(dirname "$0")/.."

echo "[+] make clean"
make clean
echo "[+] make"
make -j"$(nproc 2>/dev/null || echo 2)"

echo "[+] done: ./netskymonitor"
