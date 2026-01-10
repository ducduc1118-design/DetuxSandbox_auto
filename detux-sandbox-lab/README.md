# Detux Sandbox Lab (No-Docker) — Deployment Kit + Extensions

This repository contains **deployment scripts, lab configuration, and research extensions** built on top of the upstream **Detux Sandbox** project.
It is designed for **IoT Linux (ELF) malware analysis** across multiple CPU architectures using **QEMU/KVM guests** in an isolated network.

> Note: **Detux core is upstream OSS**. This repo focuses on **how to deploy/reproduce the lab** and **how to automate/standardize outputs for dataset building**.

## What’s inside
- **No-Docker lab setup** scripts (VM1 host + VM2 gateway)
- Network isolation model: `10.50.0.0/24`, guests → gateway (INetSim) **no real Internet**
- QEMU multi-arch guest profiles (x86/x64/ARM/MIPS/MIPSEL)
- Hooks for automation tools (batch run, feature extraction, dataset export)

## Lab Architecture (summary)
- **VM1 (Ubuntu 16)**: Detux host + orchestrator + QEMU guests  
  - Guests connect via `tap*` → `br0` → `ens37` → sandbox-net
- **VM2 (Debian)**: Gateway + **INetSim** (DNS/HTTP/HTTPS emulation)  
  - Single NIC on sandbox-net, **offline** (no NAT)

Traffic flow:
`Guest → tap → br0 (VM1) → ens37 → sandbox-net → VM2 (10.50.0.1:53/80/443)`

## Quickstart
1) Clone upstream Detux core (choose a fixed commit/tag):
```bash
git clone <UPSTREAM_DETUX_REPO_URL> /opt/detux
python2.7 -m virtualenv /opt/detux-env
source /opt/detux-env/bin/activate
pip install -r /opt/detux/requirements.txt
```

2) Prepare environment variables:
```bash
cp env.example .env
# edit .env to match your interfaces & paths
```

3) Setup VM1 network (bridge + forwarding rules):
```bash
sudo bash scripts/setup_network.sh
sudo bash scripts/setup_firewall.sh
```

4) Setup VM2 (INetSim) and keep it offline:
```bash
sudo bash scripts/vm2_setup_inetsim.sh
sudo systemctl restart inetsim
```

5) Run a smoke test (benign sample only):
```bash
bash scripts/smoke_test.sh
```

## Outputs (suggested)
Do **not** commit analysis artifacts. Use a local directory like:
- `cases/<case_id>/report.json`
- `cases/<case_id>/pcap/<case_id>.pcapng`
- `cases/<case_id>/logs/...`

## Safety & Legal
- This repo ships **no malware samples**.
- Always run in a segmented lab network. Do not expose gateway to the Internet.

## License
MIT
