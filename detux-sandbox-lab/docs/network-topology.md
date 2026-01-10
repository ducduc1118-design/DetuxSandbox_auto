# Network Topology

Subnet: `10.50.0.0/24`

- VM2 (Gateway): `10.50.0.1`
  - Services: DNS(53), HTTP(80), HTTPS(443) via INetSim
  - No second NIC for NAT (offline)

- Guests (examples):
  - x86: `10.50.0.101`
  - x64: `10.50.0.102`
  - ARM: `10.50.0.103`
  - MIPS: `10.50.0.104`
  - MIPSEL: `10.50.0.105`

Traffic path (VM1):
`guest → tapX → br0 → ens37 → sandbox-net → VM2`

Recommended: enable iptables/nftables logging and rate-limit if needed.
