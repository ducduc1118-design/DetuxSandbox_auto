#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import json
import csv

def _die(msg, code=3):
    print("[!] " + msg)
    sys.exit(code)


def load_records(jsonl_path):
    records = []
    with open(jsonl_path, 'r') as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                records.append(json.loads(ln))
            except Exception:
                # show the first bad line excerpt
                _die("Cannot parse JSONL line: " + ln[:200])
    return records


def load_features(csv_path):
    with open(csv_path, 'r') as f:
        r = csv.DictReader(f)
        rows = []
        for row in r:
            rows.append(row)
        return rows, (r.fieldnames or [])


def as_int(x):
    try:
        if x is None:
            return None
        s = str(x).strip()
        if s == "":
            return None
        if s.lower() in ("nan", "none"):
            return None
        return int(float(s))
    except Exception:
        return None


def recompute_counts(record):
    dyn = (record.get('observables') or {}).get('dynamic') or {}
    dst_ip = dyn.get('dst_ip') or []
    dst_port = dyn.get('dst_port') or []
    domain = dyn.get('domain') or []
    url = dyn.get('url') or []
    dnsreq = dyn.get('dns_request') or []

    return {
        'dst_ip_uniq': len(set([str(x) for x in dst_ip if str(x)])),
        'dst_port_uniq': len(set([int(x) for x in dst_port if x is not None])),
        'domain_uniq': len(set([str(d) for d in domain if str(d)])),
        'url_uniq': len(set([str(u) for u in url if str(u)])),
        'dns_request_count': len(dnsreq),
    }


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 check_export.py /path/to/_dataset")
        return 3

    out_dir = sys.argv[1]
    records_path = os.path.join(out_dir, 'records.jsonl')
    features_path = os.path.join(out_dir, 'features.csv')

    if not os.path.isfile(records_path):
        _die("Missing records.jsonl at: " + records_path)
    if not os.path.isfile(features_path):
        _die("Missing features.csv at: " + features_path)

    records = load_records(records_path)
    feats, headers = load_features(features_path)

    # index features by record_id (preferred) and fallback by (sha256, report_path)
    by_record_id = {}
    by_sha_report = {}
    for row in feats:
        rid = (row.get('record_id') or '').strip()
        sha = (row.get('sha256') or '').strip()
        rp = (row.get('report_path') or '').strip()
        if rid:
            by_record_id[rid] = row
        if sha and rp:
            by_sha_report[(sha, rp)] = row

    mismatches = []
    missing = []

    for rec in records:
        rid = (rec.get('record_id') or '').strip()
        sha = ((rec.get('sample') or {}).get('sha256') or '').strip()
        rp = ((rec.get('artifacts') or {}).get('report_path') or '').strip()

        row = by_record_id.get(rid) if rid else None
        if row is None and sha and rp:
            row = by_sha_report.get((sha, rp))

        if row is None:
            missing.append({'record_id': rid, 'sha256': sha, 'report_path': rp})
            continue

        recomputed = recompute_counts(rec)

        # compare against new fields if present, else against compatible aliases
        checks = [
            ('dst_ip_uniq', ['dst_ip_uniq', 'ip_count']),
            ('dst_port_uniq', ['dst_port_uniq', 'port_count']),
            ('domain_uniq', ['domain_uniq', 'domain_count']),
            ('url_uniq', ['url_uniq', 'url_count']),
            ('dns_request_count', ['dns_request_count']),
        ]

        for key, cols in checks:
            want = recomputed[key]
            got = None
            used = None
            for c in cols:
                if c in row:
                    got = as_int(row.get(c))
                    used = c
                    break
            if got is None:
                mismatches.append({
                    'record_id': rid,
                    'sha256': sha,
                    'field': key,
                    'csv_col': used or cols[0],
                    'csv_val': row.get(used or cols[0]),
                    'recomputed': want,
                    'reason': 'missing_or_not_int'
                })
                continue
            if int(got) != int(want):
                mismatches.append({
                    'record_id': rid,
                    'sha256': sha,
                    'field': key,
                    'csv_col': used,
                    'csv_val': got,
                    'recomputed': want,
                    'reason': 'value_mismatch'
                })

    print("[*] Records: %d" % len(records))
    print("[*] Features rows: %d" % len(feats))
    print("[*] Missing feature rows: %d" % len(missing))
    print("[*] Mismatches: %d" % len(mismatches))

    if missing:
        print("\n[!] Missing examples (first 10):")
        for m in missing[:10]:
            print(" - record_id=%s sha256=%s report_path=%s" % (m.get('record_id'), m.get('sha256'), m.get('report_path')))

    if mismatches:
        print("\n[!] Mismatch examples (first 20):")
        for mm in mismatches[:20]:
            print(" - record_id=%s sha256=%s field=%s csv(%s)=%s recomputed=%s (%s)" % (
                mm.get('record_id'), mm.get('sha256'), mm.get('field'), mm.get('csv_col'), mm.get('csv_val'), mm.get('recomputed'), mm.get('reason')
            ))

    if missing or mismatches:
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
