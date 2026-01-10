#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import time
import hashlib
import subprocess
from datetime import datetime

# ================== CONFIG ==================

# Configure via environment variables (recommended) or edit the defaults below.
#
#   DETUX_DIR           Path to Detux Sandbox (contains detux.py)
#   DETUX_ENV_PATH      Python venv used to run Detux (contains bin/activate)
#   DETUX_SAMPLES_DIR   Directory containing ELF samples to analyze
#   DETUX_CASES_ROOT    Output root for generated cases and dataset export
#
# Example:
#   export DETUX_DIR=/opt/detux
#   export DETUX_ENV_PATH=/opt/detux-env
#   export DETUX_SAMPLES_DIR=/data/detux/samples
#   export DETUX_CASES_ROOT=/data/detux/cases

DETUX_DIR = os.environ.get("DETUX_DIR", "/opt/detux")
DETUX_ENV_PATH = os.environ.get("DETUX_ENV_PATH", "/opt/detux-env")

SAMPLES_DIR = os.environ.get("DETUX_SAMPLES_DIR", "/data/detux/samples")
CASES_ROOT  = os.environ.get("DETUX_CASES_ROOT", "/data/detux/cases")

REPORT_SUBDIR = "reports"
SAMPLE_SUBDIR = "sample"

MASTER_LOG = os.path.join(CASES_ROOT, "auto_detux.log")

# AUTO DATASET OUTPUT
DATASET_DIR = os.path.join(CASES_ROOT, "_dataset")

# =====================================================

try:
    import dataset_exporter
except Exception:
    dataset_exporter = None


def clear_screen():
    os.system("clear" if os.name == "posix" else "cls")


def banner():
    print("=" * 70)
    print("          DETUX AUTO TOOL (PY35 COMPAT) + DATASET EXPORT")
    print("=" * 70)
    print(" [1] Chạy TẤT CẢ mẫu")
    print(" [2] Chọn 1 mẫu")
    print(" [3] Chọn nhiều mẫu (1,3,5)")
    print(" [4] Xem danh sách CASE đã tạo")
    print(" [5] Export dataset từ TẤT CẢ report JSON đã có")
    print(" [0] Thoát")
    print("-" * 70)


def pause():
    try:
        input("\nNhấn ENTER để tiếp tục...")
    except:
        pass


# ----------------- ELF detection -----------------

def is_elf(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except:
        return False


def detect_cpu(path):
    """
    Map e_machine:
      3  -> x86
      62 -> x86-64
      8  -> mips
      10 -> mipsel
      40 -> arm
    """
    try:
        with open(path, "rb") as f:
            hdr = f.read(0x34)

        if len(hdr) < 0x34 or hdr[0:4] != b"\x7fELF":
            return "x86-64"

        ei_data = hdr[5]
        endian = "big" if ei_data == 2 else "little"
        e_machine = int.from_bytes(hdr[18:20], endian)

        if e_machine == 3:
            return "x86"
        if e_machine == 62:
            return "x86-64"
        if e_machine == 8:
            return "mips"
        if e_machine == 10:
            return "mipsel"
        if e_machine == 40:
            return "arm"

        return "x86-64"
    except:
        return "x86-64"


# ----------------- Utility -----------------

def sha256_short(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(4096), b""):
            h.update(c)
    return h.hexdigest()[:8]


def ensure_dirs():
    if not os.path.isdir(SAMPLES_DIR):
        os.makedirs(SAMPLES_DIR)
    if not os.path.isdir(CASES_ROOT):
        os.makedirs(CASES_ROOT)
    if not os.path.isdir(DATASET_DIR):
        os.makedirs(DATASET_DIR)


def make_case_dir(sample_path):
    ensure_dirs()
    short = sha256_short(sample_path)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")

    case_id = "auto-" + ts + "-" + short
    case_dir = os.path.join(CASES_ROOT, case_id)

    os.makedirs(os.path.join(case_dir, SAMPLE_SUBDIR))
    os.makedirs(os.path.join(case_dir, REPORT_SUBDIR))

    return case_dir


def log_master(msg):
    ensure_dirs()
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = "[{}] {}\n".format(ts, msg)
    with open(MASTER_LOG, "a") as f:
        f.write(line)


def guess_family_from_path(sample_abs):
    # Nếu bạn sắp folder mẫu theo family: malware-samples/gafgyt/xxx.elf
    # thì family = folder cha của file.
    try:
        parent = os.path.basename(os.path.dirname(sample_abs))
        if parent and parent != os.path.basename(SAMPLES_DIR):
            return parent
    except:
        pass
    return ""


# ----------------- DATASET EXPORT -----------------

def export_dataset_after_run(case_id, report_path, sample_abs):
    # Không yêu cầu thao tác thêm
    if dataset_exporter is None:
        log_master("DATASET_EXPORT SKIP (missing dataset_exporter.py) case={}".format(case_id))
        return
    if not os.path.isfile(report_path):
        log_master("DATASET_EXPORT SKIP (report missing) case={} report={}".format(case_id, report_path))
        return

    family = guess_family_from_path(sample_abs)

    try:
        res = dataset_exporter.export_report(
            report_json_path=report_path,
            out_dir=DATASET_DIR,
            cases_root=CASES_ROOT,
            family=family
        )
        log_master("DATASET_EXPORT OK case={} sha256={} out={}".format(case_id, res.get("sha256"), DATASET_DIR))
    except Exception as e:
        log_master("DATASET_EXPORT ERROR case={} err={}".format(case_id, str(e)))


def export_dataset_from_all_existing_reports():
    if dataset_exporter is None:
        print(" [!] Thiếu dataset_exporter.py (đặt cùng thư mục).")
        return

    ensure_dirs()
    total = 0
    ok = 0

    for case_id in sorted(os.listdir(CASES_ROOT)):
        base = os.path.join(CASES_ROOT, case_id)
        if not os.path.isdir(base):
            continue
        rep_dir = os.path.join(base, REPORT_SUBDIR)
        if not os.path.isdir(rep_dir):
            continue
        for fn in sorted(os.listdir(rep_dir)):
            if not fn.lower().endswith(".json"):
                continue
            total += 1
            report_path = os.path.join(rep_dir, fn)
            try:
                dataset_exporter.export_report(report_path, DATASET_DIR, cases_root=CASES_ROOT, family="")
                ok += 1
            except:
                pass

    print(" [*] Exported: {}/{} reports -> {}".format(ok, total, DATASET_DIR))
    log_master("DATASET_EXPORT_ALL ok={} total={} out={}".format(ok, total, DATASET_DIR))


# ----------------- DETUX RUNNER -----------------

def run_detux(sample_path):
    sample_abs = os.path.abspath(sample_path)
    name = os.path.basename(sample_abs)

    cpu = detect_cpu(sample_abs)
    case_dir = make_case_dir(sample_abs)
    case_id = os.path.basename(case_dir)

    dst_sample = os.path.join(case_dir, SAMPLE_SUBDIR, name)

    # copy mẫu vào case
    with open(sample_abs, "rb") as src, open(dst_sample, "wb") as dst:
        dst.write(src.read())

    report_filename = "detux_{}_{}.json".format(os.path.splitext(name)[0], cpu)
    report_path = os.path.join(case_dir, REPORT_SUBDIR, report_filename)

    print(" [+] Case ID: {}".format(case_id))
    print(" [+] Sample: {}".format(name))
    print(" [+] CPU detect: {}".format(cpu))
    print(" [+] Report: {}".format(report_path))
    print(" [+] Dataset out: {}".format(DATASET_DIR))

    log_master("START case={} sample={} cpu={}".format(case_id, name, cpu))

    bash_cmd = """
        cd "{detux}" && \
        source "{venv}/bin/activate" && \
        python detux.py \
            --sample "{sample}" \
            --cpu {cpu} \
            --report "{report}"
    """.format(detux=DETUX_DIR, venv=DETUX_ENV_PATH, sample=dst_sample, cpu=cpu, report=report_path)

    start = time.time()
    rc = subprocess.call(["bash", "-lc", bash_cmd])
    duration = time.time() - start

    if rc == 0:
        print(" [✓] Hoàn tất ({}s)".format(int(duration)))
        log_master("END case={} OK time={}s".format(case_id, int(duration)))

        # ✅ AUTO EXPORT DATASET
        export_dataset_after_run(case_id, report_path, sample_abs)
    else:
        print(" [✗] Lỗi chạy detux.py (exit {})".format(rc))
        log_master("END case={} ERROR={} time={}s".format(case_id, rc, int(duration)))


# ----------------- SAMPLE LIST -----------------

def list_samples():
    ensure_dirs()
    items = []
    skip_ext = (".json", ".pcap", ".cap", ".log", ".txt")
    for f in sorted(os.listdir(SAMPLES_DIR)):
        full = os.path.join(SAMPLES_DIR, f)
        if not os.path.isfile(full):
            continue
        lower = f.lower()
        if lower.endswith(skip_ext):
            continue
        items.append(full)
    return items


def show_samples(samples):
    print("\nDanh sách mẫu:")
    print("-" * 70)
    if not samples:
        print(" (Trống) – hãy copy ELF/malware vào:", SAMPLES_DIR)
        return
    for i, p in enumerate(samples, 1):
        t = "ELF" if is_elf(p) else "NON-ELF"
        print(" [{:02d}] {:40s} ({})".format(i, os.path.basename(p), t))
    print("-" * 70)


# ----------------- MENUS -----------------

def menu_all():
    samples = list_samples()
    show_samples(samples)
    if not samples:
        pause()
        return

    confirm = input("Chạy TẤT CẢ mẫu? (y/N): ").lower()
    if confirm != "y":
        return

    for i, s in enumerate(samples, 1):
        print("=" * 70)
        print(" [{} / {}] Đang chạy: {}".format(i, len(samples), os.path.basename(s)))
        print("=" * 70)
        run_detux(s)
    pause()


def menu_one():
    samples = list_samples()
    show_samples(samples)
    if not samples:
        pause()
        return

    x = input("Nhập số mẫu: ")
    if not x.isdigit():
        print("Sai định dạng!")
        pause()
        return

    idx = int(x)
    if idx < 1 or idx > len(samples):
        print("Index không hợp lệ!")
        pause()
        return

    run_detux(samples[idx - 1])
    pause()


def menu_multi():
    samples = list_samples()
    show_samples(samples)
    if not samples:
        pause()
        return

    x = input("Nhập danh sách (vd: 1,3,5): ")
    arr = [p.strip() for p in x.split(",")]

    picks = []
    for p in arr:
        if p.isdigit():
            idx = int(p)
            if 1 <= idx <= len(samples):
                picks.append(idx)

    for i, idx in enumerate(picks, 1):
        print("=" * 70)
        print(" [{} / {}] {}".format(i, len(picks), os.path.basename(samples[idx - 1])))
        print("=" * 70)
        run_detux(samples[idx - 1])
    pause()


def menu_cases():
    ensure_dirs()
    cases = sorted(os.listdir(CASES_ROOT))
    print("\nDanh sách CASE:")
    print("-" * 70)
    if not cases:
        print("Chưa có case.")
    else:
        for c in cases:
            print(" - {}".format(c))
    print("-" * 70)
    print("Log tổng: {}".format(MASTER_LOG))
    print("Dataset: {}".format(DATASET_DIR))
    pause()


def menu_export_all_reports():
    export_dataset_from_all_existing_reports()
    pause()


# ----------------- MAIN MENU -----------------

def main():
    while True:
        clear_screen()
        banner()
        c = input("Chọn: ")

        if c == "1":
            menu_all()
        elif c == "2":
            menu_one()
        elif c == "3":
            menu_multi()
        elif c == "4":
            menu_cases()
        elif c == "5":
            menu_export_all_reports()
        elif c == "0":
            break
        else:
            time.sleep(1)


if __name__ == "__main__":
    main()
