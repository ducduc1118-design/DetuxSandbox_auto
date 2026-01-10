#!/usr/bin/env bash
set -euo pipefail

echo "[*] Smoke test: validate network + toolchain using a benign sample."
echo "1) Check gateway reachability (10.50.0.1)"
ping -c 2 10.50.0.1 || true

echo "2) Check DNS emulation (dig @10.50.0.1 example.com)"
command -v dig >/dev/null 2>&1 && dig @10.50.0.1 example.com +short || true

echo "3) (Optional) run analysis with a benign ELF you provide locally."
echo "   bash scripts/run_analysis.sh /path/to/benign_sample"
