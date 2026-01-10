#!/usr/bin/env bash
set -euo pipefail

echo "[*] VM2 INetSim setup (run on Debian gateway VM)"
echo "    - Install: apt-get update && apt-get install -y inetsim"
echo "    - Ensure gateway has ONLY sandbox-net NIC (no NAT interface)"
echo "    - Configure INetSim to bind on 10.50.0.1 and enable DNS/HTTP/HTTPS emulation"
echo "    - Logs: /var/log/inetsim/*"
