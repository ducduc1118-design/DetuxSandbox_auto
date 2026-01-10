#!/usr/bin/env bash
set -euo pipefail

if [ -f ".env" ]; then
  set -a
  source .env
  set +a
fi

# This lab model expects VM2 to be offline (no NAT to Internet).
# VM1 firewall rules can be used to restrict/monitor traffic inside sandbox-net.

: "${SANDBOX_SUBNET:=10.50.0.0/24}"
: "${BRIDGE_IF:=br0}"

echo "[*] Applying basic isolation rules (example). Customize for your environment."

# Example: accept sandbox traffic on bridge
iptables -A INPUT  -i "${BRIDGE_IF}" -s "${SANDBOX_SUBNET}" -j ACCEPT || true
iptables -A OUTPUT -o "${BRIDGE_IF}" -d "${SANDBOX_SUBNET}" -j ACCEPT || true

# Optional: log (rate-limited) outbound attempts from sandbox (if any)
# iptables -A FORWARD -s "${SANDBOX_SUBNET}" -m limit --limit 3/min -j LOG --log-prefix "SANDBOX_FWD: " || true

echo "[*] Done."
