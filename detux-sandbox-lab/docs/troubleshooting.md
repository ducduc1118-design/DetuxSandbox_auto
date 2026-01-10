# Troubleshooting

## Bridge not passing traffic
- Check `BRIDGE_IF` and `UPLINK_IF` in `.env`
- Ensure promiscuous mode is enabled in your hypervisor for the sandbox-net interface.

## Guests can't resolve DNS
- Verify VM2 is reachable at `10.50.0.1`
- Confirm INetSim is running and listening on port 53
- Ensure guest resolv.conf points to `10.50.0.1`

## PCAP capture empty
- Ensure `dumpcap` is installed and you have permissions (add user to `wireshark` group)
- Capture on `br0` (not on `tapX` unless you intend per-guest capture)
