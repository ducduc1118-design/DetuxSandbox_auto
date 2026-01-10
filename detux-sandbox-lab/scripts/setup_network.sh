#!/usr/bin/env bash
set -euo pipefail

# Load .env if present
if [ -f ".env" ]; then
  set -a
  source .env
  set +a
fi

: "${BRIDGE_IF:=br0}"
: "${UPLINK_IF:=ens37}"
: "${GATEWAY_IP:=10.50.0.1}"
: "${SANDBOX_SUBNET:=10.50.0.0/24}"

echo "[*] Creating bridge ${BRIDGE_IF} (if not exists) and attaching ${UPLINK_IF}"

# Example using iproute2
ip link show "${BRIDGE_IF}" >/dev/null 2>&1 || ip link add name "${BRIDGE_IF}" type bridge
ip link set "${BRIDGE_IF}" up
ip link set "${UPLINK_IF}" master "${BRIDGE_IF}"

# Optional: assign an IP to bridge if VM1 needs it (usually not required)
# ip addr add 10.50.0.2/24 dev "${BRIDGE_IF}" || true

echo "[*] Enabled bridge ${BRIDGE_IF}. Verify connectivity to gateway ${GATEWAY_IP}."
