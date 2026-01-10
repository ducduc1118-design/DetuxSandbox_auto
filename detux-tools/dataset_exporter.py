#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import json
import csv
import uuid
import hashlib
import subprocess
import shutil
from datetime import datetime

SCHEMA_VERSION = "detux.dataset.v2"
TOOL_VERSION = "2.0.0"
STIX_SPEC_VERSION = "2.1"

_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]{3,2048}\b")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")
# If you re-export the same report multiple times, dedupe by (sha256, report_path).
DEDUPE_BY_SHA256_AND_REPORT = True
# Soft domain finder for free-form text blobs (logs/strings). NOT for strict validation.
_DOMAIN_FIND_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63})\b")

def utc_now_iso():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def parse_detux_time(s):
    """Parse Detux time stamps to datetime.

    Detux reports can vary (epoch float/int, ISO-ish strings). Keep it forgiving.
    """
    if s is None:
        return None
    # epoch
    if isinstance(s, (int, float)):
        try:
            return datetime.utcfromtimestamp(float(s))
        except:
            return None
    # string
    try:
        t = str(s).strip()
        if not t:
            return None
        # epoch in string
        if re.match(r"^\d+(\.\d+)?$", t):
            return datetime.utcfromtimestamp(float(t))
        # common ISO formats
        t = t.replace("Z", "+00:00")
        try:
            # python3.11: fromisoformat supports offsets
            return datetime.fromisoformat(t)
        except:
            pass
        # fallback patterns
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
            try:
                return datetime.strptime(t.split("+")[0], fmt)
            except:
                continue
    except:
        return None
    return None

def compute_runtime_seconds(start_time, end_time):
    st = parse_detux_time(start_time)
    en = parse_detux_time(end_time)
    if not st or not en:
        return None
    try:
        delta = (en - st).total_seconds()
        if delta < 0:
            return None
        # clamp to sensible upper bound (avoid garbage timestamps)
        if delta > 24 * 3600:
            return None
        return float(delta)
    except:
        return None

def ensure_dir(p):
    if not os.path.isdir(p):
        os.makedirs(p)

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)

def write_json(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)

def append_jsonl(path, obj):
    with open(path, "a") as f:
        f.write(json.dumps(obj, sort_keys=True) + "\n")

def read_csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, "r") as f:
        r = csv.DictReader(f)
        return [row for row in r]

def write_csv(path, rows, fieldnames):
    with open(path, "w") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)

def safe_relpath(p, base):
    try:
        return os.path.relpath(p, base)
    except:
        return p

def uniq(seq):
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out

def is_private_ipv4(ip):
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return False
        if parts[0] == 10: return True
        if parts[0] == 127: return True
        if parts[0] == 169 and parts[1] == 254: return True
        if parts[0] == 192 and parts[1] == 168: return True
        if parts[0] == 172 and 16 <= parts[1] <= 31: return True
        return False
    except:
        return False

def _walk(obj):
    stack = [obj]
    while stack:
        cur = stack.pop()
        yield cur
        if isinstance(cur, dict):
            for v in cur.values():
                stack.append(v)
        elif isinstance(cur, list):
            for v in cur:
                stack.append(v)

def _extract_domains_from_text(text):
    out = []
    if not text:
        return out
    try:
        for d in _DOMAIN_FIND_RE.findall(text):
            d = d.strip(".\r\n\t ,;:\"'()[]{}<>").lower()
            if d and _DOMAIN_RE.match(d) and not _IP_RE.search(d):
                out.append(d)
    except:
        return []
    return out

def _canon_ipv4(ip):
    ip = str(ip).strip()
    if _IP_RE.fullmatch(ip):
        return ip
    return ""

def _canon_port(p):
    try:
        p = int(str(p).strip())
        if 1 <= p <= 65535:
            return p
    except:
        return None
    return None

def _canon_proto(p):
    p = str(p).strip().lower()
    if not p:
        return ""
    # normalize common variants
    if p in ("tcp", "udp", "icmp", "arp", "dns", "http", "https"):
        return p
    # detux might put "TCP" etc
    if p.upper() in ("TCP", "UDP", "ICMP"):
        return p.lower()
    return p

def _safe_get(d, *keys):
    for k in keys:
        if isinstance(d, dict) and k in d:
            return d.get(k)
    return None

def normalize_dns_requests(detux):
    """Return normalized DNS requests: list of dict {type,name,answers[]}"""
    out = []
    raw = detux.get("dns_request") or detux.get("dns_requests") or []
    if not isinstance(raw, list):
        return out
    for r in raw:
        if not isinstance(r, dict):
            continue
        t = str(_safe_get(r, "type", "qtype", "query_type") or "").strip().upper()
        name = str(_safe_get(r, "name", "qname", "query", "hostname") or "").strip().lower()
        # answers can be in result/answer/answers
        ans = _safe_get(r, "answers", "answer")
        answers = []
        if isinstance(ans, list):
            for a in ans:
                a = str(a).strip()
                if a:
                    answers.append(a)
        else:
            res = str(_safe_get(r, "result", "response", "value") or "").strip()
            if res:
                # may contain multiple IPs
                ips = _IP_RE.findall(res)
                if ips:
                    answers.extend(ips)
                else:
                    answers.append(res)
        if name or t or answers:
            out.append({"type": t or "", "name": name or "", "answers": uniq([a for a in answers if a])})
    return out

def normalize_network_events(detux):
    """Normalize network events into list of dict {proto,src_ip,dst_ip,src_port,dst_port}."""
    events = []
    net = detux.get("network") or detux.get("connections") or detux.get("flows") or {}
    if isinstance(net, dict):
        # common structure: {"TCP": [...], "UDP": [...], "ICMP": [...]}
        for proto_name, entries in net.items():
            if not isinstance(entries, list):
                continue
            for e in entries:
                if not isinstance(e, dict):
                    continue
                proto = _canon_proto(proto_name)
                src_ip = _canon_ipv4(_safe_get(e, "src", "src_ip", "source", "sip") or "")
                dst_ip = _canon_ipv4(_safe_get(e, "dst", "dst_ip", "destination", "dip", "ip") or "")
                src_port = _canon_port(_safe_get(e, "sport", "src_port", "source_port"))
                dst_port = _canon_port(_safe_get(e, "dport", "dst_port", "dest_port", "port"))
                events.append({
                    "proto": proto,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                })
    elif isinstance(net, list):
        for e in net:
            if not isinstance(e, dict):
                continue
            proto = _canon_proto(_safe_get(e, "proto", "protocol") or "")
            src_ip = _canon_ipv4(_safe_get(e, "src", "src_ip", "sip") or "")
            dst_ip = _canon_ipv4(_safe_get(e, "dst", "dst_ip", "dip") or "")
            src_port = _canon_port(_safe_get(e, "sport", "src_port"))
            dst_port = _canon_port(_safe_get(e, "dport", "dst_port"))
            events.append({
                "proto": proto,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
            })
    return events

def parse_pcap_stats(pcap_path):
    """Parse minimal behavioral stats from PCAP using tshark if available.

    Returns dict with counts, or {} if not available.
    """
    if not pcap_path or not os.path.isfile(pcap_path):
        return {}
    tshark = shutil.which("tshark")
    if not tshark:
        return {"pcap_parsed": 0, "pcap_reason": "tshark_not_found"}

    def _count(filter_expr):
        try:
            # -n avoid name resolution, -Y display filter, -T fields minimal
            cmd = [tshark, "-n", "-r", pcap_path, "-Y", filter_expr]
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if p.returncode != 0:
                return None
            # tshark prints matched packets, one per line by default
            out = p.stdout.decode("utf-8", errors="ignore")
            if not out:
                return 0
            return len([ln for ln in out.splitlines() if ln.strip()])
        except:
            return None

    # Counts
    syn = _count("tcp.flags.syn==1 && tcp.flags.ack==0")
    synack = _count("tcp.flags.syn==1 && tcp.flags.ack==1")
    rst = _count("tcp.flags.reset==1")
    icmp_unreach = _count("icmp.type==3")

    stats = {"pcap_parsed": 1}
    if syn is not None: stats["pcap_syn_count"] = syn
    if synack is not None: stats["pcap_synack_count"] = synack
    if rst is not None: stats["pcap_rst_count"] = rst
    if icmp_unreach is not None: stats["pcap_icmp_unreach_count"] = icmp_unreach
    if syn is not None and synack is not None:
        try:
            stats["pcap_half_open_ratio"] = float(syn) / float(max(1, synack))
        except:
            pass
    return stats

def extract_observables_dynamic(detux):
    """Dynamic-only observables (behavior-based).

    v2.0 principles:
    - Only structured runtime fields (no full-tree scraping)
    - Separate src/dst where possible
    - Canonicalize + dedupe at source
    """
    # Top-level runtime hints (some Detux versions surface these directly)
    top_ips = [_canon_ipv4(x) for x in (detux.get("ip") or [])]
    top_ports = [_canon_port(x) for x in (detux.get("port") or [])]
    top_urls = [str(x).strip() for x in (detux.get("url") or []) if str(x).strip()]
    top_protos = [_canon_proto(x) for x in (detux.get("protocol") or [])]

    # DNS (normalized)
    dns_requests = normalize_dns_requests(detux)
    domains = []
    ips_from_dns = []
    for r in dns_requests:
        if r.get("name"):
            domains.extend(_extract_domains_from_text(r.get("name")))
        for a in (r.get("answers") or []):
            ip = _canon_ipv4(a)
            if ip:
                ips_from_dns.append(ip)
            else:
                domains.extend(_extract_domains_from_text(a))

    # Additional freeform dns list (kept but restricted)
    for d in (detux.get("dns") or []):
        d = str(d).strip()
        if d:
            domains.extend(_extract_domains_from_text(d))

    # Network events (normalized)
    events = normalize_network_events(detux)
    src_ips, dst_ips, src_ports, dst_ports, protos = [], [], [], [], []
    for e in events:
        if e.get("src_ip"):
            src_ips.append(e["src_ip"])
        if e.get("dst_ip"):
            dst_ips.append(e["dst_ip"])
        if e.get("src_port") is not None:
            src_ports.append(e["src_port"])
        if e.get("dst_port") is not None:
            dst_ports.append(e["dst_port"])
        if e.get("proto"):
            protos.append(e["proto"])

    # Fallback: if Detux only provided "ip" without direction, treat as dst_ips hint
    for ip in top_ips:
        if ip:
            dst_ips.append(ip)
    for p in top_ports:
        if p is not None:
            dst_ports.append(p)
    for pr in top_protos:
        if pr:
            protos.append(pr)

    # Canonicalize + dedupe
    src_ips = uniq([x for x in src_ips if x])
    dst_ips = uniq([x for x in dst_ips if x])
    src_ports = uniq([x for x in src_ports if x is not None])
    dst_ports = uniq([x for x in dst_ports if x is not None])
    protos = uniq([x for x in protos if x])
    domains = uniq([d for d in domains if d])
    urls = uniq([u for u in top_urls if u])

    # Legacy combined (for compatibility/debugging)
    legacy_ips = uniq([x for x in (src_ips + dst_ips + ips_from_dns) if x])
    legacy_ports = uniq([int(x) for x in (src_ports + dst_ports) if x is not None])

    return {
        "src_ip": src_ips,
        "dst_ip": dst_ips,
        "src_port": src_ports,
        "dst_port": dst_ports,
        "domain": domains,
        "url": urls,
        "protocol": protos,
        "dns_request": dns_requests,
        "legacy": {"ip": legacy_ips, "port": legacy_ports},
    }

def extract_observables_anytext(detux):
    """Optional: IOC scrape from any text in the report for analyst convenience.

    This is NOT used for dynamic ML features to avoid leakage.
    """
    ips, domains, urls = [], [], []
    for node in _walk(detux):
        if not isinstance(node, str):
            continue
        for ip in _IP_RE.findall(node):
            ips.append(ip)
        for u in _URL_RE.findall(node):
            urls.append(u)
        domains.extend(_extract_domains_from_text(node))
    ips = [x for x in uniq(ips) if _IP_RE.match(x)]
    urls = uniq([u for u in urls if u])
    domains = uniq([d for d in domains if d])
    return {"ips": ips, "urls": urls, "domains": domains}

def extract_static(detux):
    sa = detux.get("static_analysis") or {}
    strings = sa.get("strings") or ""
    readelf = sa.get("readelf") or ""

    def has(s):
        try:
            return 1 if s in strings else 0
        except:
            return 0

    # ELF type (EXEC/DYN/REL) affects entrypoint heuristics.
    elf_type = ""
    try:
        mtype = re.search(r"^\s*Type:\s*([A-Z]+)\b", readelf, flags=re.MULTILINE)
        if mtype:
            elf_type = mtype.group(1).strip().upper()
    except:
        elf_type = ""

    entry_raw = None
    entry_va = None
    entry_valid_va = 0
    try:
        m = re.search(r"Entry point address:\s*(0x[0-9a-fA-F]+)", readelf)
        if m:
            entry_raw = m.group(1)
            try:
                entry_va = int(entry_raw, 16)
                # Heuristic: for ET_EXEC, entry VA is usually above low offsets.
                # For ET_DYN (PIE), entry can be low and still valid (relocated by loader).
                if elf_type == "DYN":
                    entry_valid_va = 1
                else:
                    entry_valid_va = 1 if entry_va >= 0x10000 else 0
            except:
                entry_va = None
                entry_valid_va = 0
    except:
        entry_raw = None
        entry_va = None
        entry_valid_va = 0

    # anti-sandbox / anti-analysis hints (lightweight)
    anti_tokens = [
        "qemu", "vmware", "virtualbox", "vbox", "hypervisor",
        "inetsim", "sandbox", "docker", "lxc", "/sys/class/dmi",
        "/proc/cpuinfo", "bochs", "xen",
    ]
    anti_hint = 0
    try:
        s_low = str(strings).lower()
        for t in anti_tokens:
            if t in s_low:
                anti_hint = 1
                break
    except:
        anti_hint = 0

    signals = {
        "has_telnetd": has("telnetd"),
        "has_wget": has("wget"),
        "has_curl": has("curl"),
        "has_busybox": has("busybox"),
        "has_proc_net_route": has("/proc/net/route"),
        "has_etc_passwd": has("/etc/passwd"),
        "has_tmp": has("/tmp/"),
        "has_8_8_8_8": has("8.8.8.8"),
        "has_mozilla_ua": has("Mozilla/5.0"),
        "has_sh": has("/bin/sh"),
        "has_anti_sandbox_hint": anti_hint,
    }
    return {
        "elf_type": elf_type,
        "entry_point_raw": entry_raw,
        "entry_point_va": entry_va,
        "entry_point_valid_va": entry_valid_va,
        "signals": signals,
    }

def make_record(detux, report_json_path, cases_root=None, family=None, run_id=None):
    obs_dyn = extract_observables_dynamic(detux)
    obs_any = extract_observables_anytext(detux)
    st = extract_static(detux)

    sample = {
        "sha256": detux.get("sha256"),
        "sha1": detux.get("sha1"),
        "md5": detux.get("md5"),
        "size_bytes": detux.get("filesize"),
        "cpu": detux.get("cpu"),
        "filetype": detux.get("filetype"),
        "sample_filepath": detux.get("sample_filepath"),
    }

    artifacts = {
        "report_path": report_json_path,
        "pcap_path": detux.get("pcap_filepath"),
    }

    # Runtime duration (for rate-normalized features)
    runtime_seconds = compute_runtime_seconds(detux.get("start_time"), detux.get("end_time"))

    # PCAP behavioral stats (optional; requires tshark)
    pcap_stats = {}
    try:
        pcap_stats = parse_pcap_stats(artifacts.get("pcap_path"))
    except:
        pcap_stats = {}

    if cases_root:
        if sample.get("sample_filepath"):
            sample["sample_filepath"] = safe_relpath(sample["sample_filepath"], cases_root)
        if artifacts.get("pcap_path"):
            artifacts["pcap_path"] = safe_relpath(artifacts["pcap_path"], cases_root)
        artifacts["report_path"] = safe_relpath(artifacts["report_path"], cases_root)

    record = {
        "schema": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "ingested_at": utc_now_iso(),
        "run_id": run_id or str(uuid.uuid4()),
        "family": family or "",
        "analysis": {
            "start_time": detux.get("start_time"),
            "end_time": detux.get("end_time"),
            "runtime_seconds": runtime_seconds,
            "error": bool(detux.get("error", False)),
        },
        "sample": sample,
        "artifacts": artifacts,
        "observables": {
            "dynamic": {
                "src_ip": obs_dyn["src_ip"],
                "dst_ip": obs_dyn["dst_ip"],
                "src_port": obs_dyn["src_port"],
                "dst_port": obs_dyn["dst_port"],
                "domain": obs_dyn["domain"],
                "url": obs_dyn["url"],
                "protocol": obs_dyn["protocol"],
                "dns_request": obs_dyn.get("dns_request") or [],
                "pcap": pcap_stats,
                "legacy": obs_dyn.get("legacy") or {},
            },
            # Analyst convenience (NOT used for ML dynamic features)
            "anytext": {
                "ip": obs_any["ips"],
                "domain": obs_any["domains"],
                "url": obs_any["urls"],
            },
        },
        "static": st,
    }

    return record

def build_features(record):
    dyn = (record.get("observables") or {}).get("dynamic") or {}
    src_ips = dyn.get("src_ip") or []
    dst_ips = dyn.get("dst_ip") or []
    src_ports = dyn.get("src_port") or []
    dst_ports = dyn.get("dst_port") or []
    domains = dyn.get("domain") or []
    urls = dyn.get("url") or []
    protos = dyn.get("protocol") or []
    dnsreq = dyn.get("dns_request") or []
    pcap = dyn.get("pcap") or {}

    # Unique counts (already deduped, but keep robust)
    src_ip_uniq = len(set([x for x in src_ips if x]))
    dst_ip_uniq = len(set([x for x in dst_ips if x]))
    src_port_uniq = len(set([int(x) for x in src_ports if x is not None]))
    dst_port_uniq = len(set([int(x) for x in dst_ports if x is not None]))
    domain_uniq = len(set([d for d in domains if d]))
    url_uniq = len(set([u for u in urls if u]))
    proto_uniq = len(set([p for p in protos if p]))
    dns_count = len(dnsreq)

    # public IP contact heuristic: dst IP or DNS answers contain public IPv4
    has_public = 0
    for ip in dst_ips:
        if _IP_RE.fullmatch(str(ip)) and not is_private_ipv4(str(ip)):
            has_public = 1
            break
    if not has_public:
        for r in dnsreq:
            for a in (r.get("answers") or []):
                a = str(a).strip()
                if _IP_RE.fullmatch(a) and not is_private_ipv4(a):
                    has_public = 1
                    break
            if has_public:
                break

    has_ptr = 0
    has_a = 0
    for r in dnsreq:
        t = str(r.get("type", "")).upper()
        if t == "PTR":
            has_ptr = 1
        if t == "A":
            has_a = 1

    # Rate-normalized metrics
    runtime = (record.get("analysis") or {}).get("runtime_seconds")
    try:
        runtime_f = float(runtime) if runtime is not None else None
        if runtime_f is not None and runtime_f <= 0:
            runtime_f = None
    except:
        runtime_f = None

    def _rate(val):
        if runtime_f is None:
            return None
        try:
            return float(val) / float(runtime_f)
        except:
            return None

    # Silent / evasive indicator (observed behavior is empty)
    syn = pcap.get("pcap_syn_count")
    syn = syn if isinstance(syn, int) else (int(syn) if str(syn).isdigit() else None)
    is_silent = 1 if (dst_ip_uniq == 0 and dst_port_uniq == 0 and url_uniq == 0 and dns_count == 0 and (syn in (None, 0))) else 0

    st = record.get("static") or {}
    sig = st.get("signals") or {}

    out = {
        "tool_version": record.get("tool_version") or TOOL_VERSION,
        "schema": record.get("schema") or SCHEMA_VERSION,
        "run_id": record.get("run_id") or "",
        "record_id": record.get("record_id") or "",
        "report_path": (record.get("artifacts") or {}).get("report_path") or "",

        "sha256": (record.get("sample") or {}).get("sha256"),
        "family": record.get("family") or "",
        "cpu": (record.get("sample") or {}).get("cpu"),
        "size_bytes": (record.get("sample") or {}).get("size_bytes"),
        "error": 1 if (record.get("analysis") or {}).get("error") else 0,
        "runtime_seconds": runtime_f,

        # --- Core dynamic behavior (v2) ---
        "src_ip_uniq": src_ip_uniq,
        "dst_ip_uniq": dst_ip_uniq,
        "src_port_uniq": src_port_uniq,
        "dst_port_uniq": dst_port_uniq,
        "domain_uniq": domain_uniq,
        "url_uniq": url_uniq,
        "proto_uniq": proto_uniq,
        "dns_request_count": dns_count,

        # Backward-compatible aliases (what your UI already uses)
        "ip_count": dst_ip_uniq,
        "port_count": dst_port_uniq,
        "domain_count": domain_uniq,
        "url_count": url_uniq,
        "protocol_count": proto_uniq,

        "has_public_ip": has_public,
        "has_ptr_query": has_ptr,
        "has_a_query": has_a,
        "is_silent": is_silent,

        # Rates
        "dst_ip_rate": _rate(dst_ip_uniq),
        "dns_rate": _rate(dns_count),
        "url_rate": _rate(url_uniq),

        # --- PCAP behavioral stats (optional) ---
        "pcap_parsed": pcap.get("pcap_parsed"),
        "pcap_syn_count": pcap.get("pcap_syn_count"),
        "pcap_synack_count": pcap.get("pcap_synack_count"),
        "pcap_rst_count": pcap.get("pcap_rst_count"),
        "pcap_icmp_unreach_count": pcap.get("pcap_icmp_unreach_count"),
        "pcap_half_open_ratio": pcap.get("pcap_half_open_ratio"),
        "syn_rate": _rate(pcap.get("pcap_syn_count")) if pcap.get("pcap_syn_count") is not None else None,

        # --- Static ---
        "elf_type": st.get("elf_type"),
        "entry_point_raw": st.get("entry_point_raw"),
        "entry_point_va": st.get("entry_point_va"),
        "entry_point_valid_va": st.get("entry_point_valid_va"),

        "sig_telnetd": sig.get("has_telnetd", 0),
        "sig_wget": sig.get("has_wget", 0),
        "sig_curl": sig.get("has_curl", 0),
        "sig_busybox": sig.get("has_busybox", 0),
        "sig_proc_net_route": sig.get("has_proc_net_route", 0),
        "sig_etc_passwd": sig.get("has_etc_passwd", 0),
        "sig_tmp": sig.get("has_tmp", 0),
        "sig_8_8_8_8": sig.get("has_8_8_8_8", 0),
        "sig_mozilla_ua": sig.get("has_mozilla_ua", 0),
        "sig_sh": sig.get("has_sh", 0),
        "sig_anti_sandbox": sig.get("has_anti_sandbox_hint", 0),
    }

    return out

def stix_id(t):
    return "{}--{}".format(t, str(uuid.uuid4()))

def build_stix(record):
    objects = []
    bundle_id = stix_id("bundle")

    malware_id = stix_id("malware")
    file_id = stix_id("file")

    sha256 = record["sample"].get("sha256")
    md5 = record["sample"].get("md5")
    sha1 = record["sample"].get("sha1")

    family = record.get("family") or ""
    name = family if family else ("detux_sample_" + (sha256[:8] if sha256 else "unknown"))

    objects.append({
        "type": "malware",
        "spec_version": STIX_SPEC_VERSION,
        "id": malware_id,
        "created": utc_now_iso(),
        "modified": utc_now_iso(),
        "name": name,
        "is_family": True if family else False,
    })

    file_obj = {
        "type": "file",
        "spec_version": STIX_SPEC_VERSION,
        "id": file_id,
        "hashes": {},
        "size": record["sample"].get("size_bytes"),
        "name": record["sample"].get("sample_filepath"),
    }
    if sha256: file_obj["hashes"]["SHA-256"] = sha256
    if sha1: file_obj["hashes"]["SHA-1"] = sha1
    if md5: file_obj["hashes"]["MD5"] = md5
    objects.append(file_obj)

    objects.append({
        "type": "relationship",
        "spec_version": STIX_SPEC_VERSION,
        "id": stix_id("relationship"),
        "created": utc_now_iso(),
        "modified": utc_now_iso(),
        "relationship_type": "uses",
        "source_ref": malware_id,
        "target_ref": file_id,
    })

    dyn = (record.get("observables") or {}).get("dynamic") or {}

    # Prefer dst_ip (v2). Fallback to legacy combined list if available.
    ip_list = dyn.get("dst_ip") or []
    if not ip_list:
        ip_list = ((dyn.get("legacy") or {}).get("ip") or [])

    for ip in ip_list:
        oid = stix_id("ipv4-addr")
        objects.append({"type": "ipv4-addr", "spec_version": STIX_SPEC_VERSION, "id": oid, "value": ip})
        objects.append({
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": stix_id("relationship"),
            "created": utc_now_iso(),
            "modified": utc_now_iso(),
            "relationship_type": "communicates-with",
            "source_ref": malware_id,
            "target_ref": oid,
        })

    for d in (dyn.get("domain") or []):
        oid = stix_id("domain-name")
        objects.append({"type": "domain-name", "spec_version": STIX_SPEC_VERSION, "id": oid, "value": d})
        objects.append({
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": stix_id("relationship"),
            "created": utc_now_iso(),
            "modified": utc_now_iso(),
            "relationship_type": "communicates-with",
            "source_ref": malware_id,
            "target_ref": oid,
        })

    return {"type": "bundle", "id": bundle_id, "spec_version": STIX_SPEC_VERSION, "objects": objects}

def export_report(report_json_path, out_dir, cases_root=None, family=None):
    ensure_dir(out_dir)

    detux = load_json(report_json_path)
    run_id = str(uuid.uuid4())
    record = make_record(detux, report_json_path, cases_root=cases_root, family=family, run_id=run_id)

    sha256 = record["sample"].get("sha256") or hashlib.md5(report_json_path.encode("utf-8")).hexdigest()
    record_id = "detux:{}:{}".format(sha256[:12], run_id.replace("-", "")[:12])
    record["record_id"] = record_id

    # records.jsonl
    records_path = os.path.join(out_dir, "records.jsonl")
    append_jsonl(records_path, record)

    # features.csv (append + dedupe)
    feat = build_features(record)
    features_path = os.path.join(out_dir, "features.csv")
    existing = read_csv(features_path)
    if DEDUPE_BY_SHA256_AND_REPORT:
        new_existing = []
        for row in existing:
            if (row.get("sha256") == feat.get("sha256")) and (row.get("report_path") == feat.get("report_path")):
                continue
            new_existing.append(row)
        existing = new_existing
    existing.append(feat)

    # Ensure stable column order: keep existing headers when available, append new keys.
    fieldnames = []
    if existing:
        # prefer the header order from the first existing row on disk (DictReader preserves it)
        try:
            with open(features_path, "r") as f:
                r = csv.reader(f)
                hdr = next(r, [])
                fieldnames = [h for h in hdr if h]
        except:
            fieldnames = []
    if not fieldnames:
        fieldnames = list(feat.keys())
    else:
        for k in feat.keys():
            if k not in fieldnames:
                fieldnames.append(k)
    write_csv(features_path, existing, fieldnames=fieldnames)

    # iocs.csv (append + dedupe)
    iocs_path = os.path.join(out_dir, "iocs.csv")
    iocs_existing = read_csv(iocs_path)
    seen = set()
    for row in iocs_existing:
        seen.add((row.get("sha256"), row.get("type"), row.get("value")))

    dyn = (record.get("observables") or {}).get("dynamic") or {}
    ip_list = dyn.get("dst_ip") or []
    if not ip_list:
        ip_list = ((dyn.get("legacy") or {}).get("ip") or [])
    for ip in ip_list:
        key = (sha256, "ip", ip)
        if key not in seen:
            iocs_existing.append({"sha256": sha256, "type": "ip", "value": ip})
            seen.add(key)
    for d in (dyn.get("domain") or []):
        key = (sha256, "domain", d)
        if key not in seen:
            iocs_existing.append({"sha256": sha256, "type": "domain", "value": d})
            seen.add(key)
    for u in (dyn.get("url") or []):
        key = (sha256, "url", u)
        if key not in seen:
            iocs_existing.append({"sha256": sha256, "type": "url", "value": u})
            seen.add(key)
    write_csv(iocs_path, iocs_existing, fieldnames=["sha256","type","value"])

    # STIX per sample
    stix_path = os.path.join(out_dir, "stix_{}_{}.json".format(sha256[:12], run_id.replace("-", "")[:8]))
    write_json(stix_path, build_stix(record))

    # manifest
    manifest_path = os.path.join(out_dir, "manifest.json")
    manifest = {}
    if os.path.isfile(manifest_path):
        try:
            manifest = load_json(manifest_path)
        except:
            manifest = {}

    manifest["schema"] = SCHEMA_VERSION
    manifest["tool_version"] = TOOL_VERSION
    manifest["pcap_parser"] = "tshark" if shutil.which("tshark") else "none"
    manifest["updated_at"] = utc_now_iso()
    manifest["records_path"] = "records.jsonl"
    manifest["features_path"] = "features.csv"
    manifest["iocs_path"] = "iocs.csv"
    manifest["notes"] = "Detux report -> behavior-based dataset export (v2.0). Dynamic features separated into src/dst + optional PCAP stats."

    write_json(manifest_path, manifest)

    return {"ok": True, "sha256": sha256, "record_id": record_id, "out_dir": out_dir,
            "paths": {"records": records_path, "features": features_path, "iocs": iocs_path, "stix": stix_path, "manifest": manifest_path}}
