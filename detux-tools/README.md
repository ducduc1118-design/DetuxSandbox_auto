# Detux Tools — Auto Analysis Runner + Dataset Exporter

Utility scripts to automate Detux Sandbox runs (multi-architecture IoT/Linux ELF) and export a behavior-based dataset from Detux JSON reports.

## What this repo provides
- **detux_auto_tool.py**: run Detux on one or many ELF samples, create per-sample cases, then auto-export dataset.
- **dataset_exporter.py**: convert a Detux JSON report into:
  - `records.jsonl` (canonical record per run)
  - `features.csv` (ML/statistics friendly)
  - `iocs.csv` (basic observables)
  - optional `stix_*.json` (STIX 2.1)
  - `manifest.json` (export metadata)
- **check_export.py**: sanity-check export consistency (recompute key counts from `records.jsonl` vs `features.csv`).

> This repo does **not** ship malware samples.

## Requirements
- Linux host where Detux Sandbox is installed and runnable (`detux.py`)
- Python 3 (stdlib only)
- Optional: `tshark` for PCAP statistics (export still works without it)

Install `tshark` (optional):
```bash
sudo apt-get update && sudo apt-get install -y tshark
```

## Quickstart
1) Clone this repo to the same machine that runs Detux.

2) Configure paths via environment variables:
```bash
export DETUX_DIR=/opt/detux
export DETUX_ENV_PATH=/opt/detux-env
export DETUX_SAMPLES_DIR=/data/detux/samples
export DETUX_CASES_ROOT=/data/detux/cases
```

3) Put ELF samples into `$DETUX_SAMPLES_DIR`.

4) Run the menu tool:
```bash
python3 detux_auto_tool.py
```

## Output layout
Each run creates a case:
```
$DETUX_CASES_ROOT/auto-YYYYMMDD-HHMMSS-<sha8>/
  sample/
  reports/
```

Dataset export is aggregated in:
```
$DETUX_CASES_ROOT/_dataset/
  records.jsonl
  features.csv
  iocs.csv
  stix_<sha>_<run>.json
  manifest.json
```

## Validate export
After exporting:
```bash
python3 check_export.py "$DETUX_CASES_ROOT/_dataset"
```
Exit code:
- `0` OK
- `2` mismatch/missing rows (prints examples)

## Documentation
- Usage guide: `docs/USER_GUIDE.md`

## License
MIT (see `LICENSE`).
