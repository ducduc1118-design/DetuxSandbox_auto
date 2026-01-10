# User Guide

This repo contains helper scripts that sit **next to** a Detux Sandbox installation. You point the scripts to your Detux directory and virtualenv, then run analyses and export a dataset.

## 1) Requirements
- Linux host where Detux Sandbox can run.
- Python 3.
- A working Detux install (must be able to run `python detux.py --help`).

Optional (for PCAP statistics):
- `tshark` (Wireshark CLI). If not available, export still works but sets `pcap_parsed=0`.

## 2) Configure paths
Set environment variables (recommended):

```bash
cp config.example.env .env
# edit .env then export the vars in your shell, for example:
export DETUX_DIR=/opt/detux
export DETUX_ENV_PATH=/opt/detux-env
export DETUX_SAMPLES_DIR=/data/detux/samples
export DETUX_CASES_ROOT=/data/detux/cases
```

Or edit defaults at the top of `detux_auto_tool.py`.

## 3) Run

```bash
python3 detux_auto_tool.py
```

Menu options:
- Run all samples in `DETUX_SAMPLES_DIR`
- Run a single sample / multiple samples
- Export dataset from all existing reports

## 4) Output layout
Each sample run creates a case folder:

```
$DETUX_CASES_ROOT/auto-YYYYMMDD-HHMMSS-<sha8>/
  sample/   (copied sample)
  reports/  (Detux JSON report)
```

The dataset is exported to:

```
$DETUX_CASES_ROOT/_dataset/
  records.jsonl
  features.csv
  iocs.csv
  stix_<sha>_<run>.json
  manifest.json
```

## 5) Validate export

```bash
python3 check_export.py "$DETUX_CASES_ROOT/_dataset"
```

The validator recomputes key counts from `records.jsonl` and checks they match `features.csv`.
