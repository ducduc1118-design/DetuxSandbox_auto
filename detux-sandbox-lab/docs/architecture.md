# Architecture

This lab follows an isolated virtualization layout for IoT malware analysis:

- VM1 (Ubuntu 16): Detux host and QEMU guests (x86/x64/ARM/MIPS/MIPSEL)
- VM2 (Debian): Gateway with INetSim, single NIC, **no NAT**, fully offline

Key idea: **all guest outbound traffic is terminated inside INetSim** to emulate DNS/HTTP/HTTPS.
No real Internet access is provided to the analysis network.
