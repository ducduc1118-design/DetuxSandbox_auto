# Reproducibility

- Pin upstream Detux commit/tag.
- Pin guest images by checksum (do not commit images).
- Use QEMU snapshots for each run.
- Record: run_id, sha256, guest arch/profile, start/end time, tool versions.

This repository provides scripts that can be version controlled to reproduce the lab setup.
