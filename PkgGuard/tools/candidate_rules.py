#!/usr/bin/env python3
"""Score candidate IOC-free rules on real archives before anyone adds them to tier 1.

Each candidate is a *shape* over the regex indicators (evidence.collect) plus package
size — no domain list, no IP list — so it keeps working when the attacker rotates
infrastructure. For every candidate we report:

  recall   how many of the OSV-listed packages we ALLOWed it would have caught
  fp       how many recently-ALLOWed archives (benign proxy) it would drag in

Both sides are static (no LLM), so this runs at any time.

Inputs:  /tmp/miss_paths.json  (misses, from the eval harness)
         a fresh sample of ALLOW archives still on disk (retention keeps them 5 days)
Output:  table + /tmp/candidate_rules.json
"""

import json
import os
import random
import re
import sys
import tarfile
import zipfile
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard")
sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
from pymongo import MongoClient
from detector import evidence as _evidence

SRC = {"sensitive-path", "sysinfo"}
SINK = {"network", "ioc-domain", "ip-url"}
EXEC = {"process-exec", "dynamic-exec", "download-exec"}
LOADER = {"decode", "download-exec", "dynamic-exec"}
STEALTH = {"hide-window", "obfuscation", "persistence"}


def n_code_files(path):
    n = 0
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path) as t:
                n = sum(1 for m in t.getmembers() if m.isfile() and m.name.endswith((".py", ".js", ".mjs", ".cjs", ".ts")))
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                n = sum(1 for i in z.infolist() if not i.is_dir() and i.filename.endswith((".py", ".js", ".mjs", ".cjs", ".ts")))
    except Exception:
        pass
    return n


def shape(path):
    ev = _evidence.collect(path, limit_per_kind=6, max_hits=60)
    byfile = defaultdict(set)
    for e in ev:
        if isinstance(e, dict) and e.get("file") and e.get("kind"):
            byfile[e["file"]].add(e["kind"])
    allk = set().union(*byfile.values()) if byfile else set()
    return {
        "kinds": allk,
        "src_sink_same": any(k & SRC and k & SINK for k in byfile.values()),
        "sink_exec_same": any(k & SINK and k & EXEC for k in byfile.values()),
        "src_sink_exec_same": any(k & SRC and k & SINK and k & EXEC for k in byfile.values()),
        "loader_stealth_same": any(len(k & LOADER) >= 2 and k & STEALTH for k in byfile.values()),
        "n_code": n_code_files(path),
    }


CANDIDATES = {
    # exfil shape: host/secret data and a network call in the same file, tiny package
    "C1_exfil_same_file_small":   lambda s: s["src_sink_same"] and s["n_code"] <= 8,
    # same, any size
    "C2_exfil_same_file_any":     lambda s: s["src_sink_same"],
    # full chain in one file: collect -> send -> run
    "C3_src_sink_exec_same_file": lambda s: s["src_sink_exec_same"],
    # dropper/loader shape: two of decode/download/dynamic-exec + a stealth marker, one file
    "C4_loader_stealth_small":    lambda s: s["loader_stealth_same"] and s["n_code"] <= 8,
    # remote-load shape without stealth
    "C5_sink_exec_same_small":    lambda s: s["sink_exec_same"] and s["n_code"] <= 8,
    # union of the small-package shapes (what a T1.5 gate would look like)
    "C6_any_shape_small":         lambda s: s["n_code"] <= 8 and (s["src_sink_same"] or s["sink_exec_same"] or s["loader_stealth_same"]),
}


def main():
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]

    misses = [r for r in json.load(open("/tmp/miss_paths.json")) if r.get("on_disk")]

    # benign proxy: recent ALLOW packages whose archive is still on disk
    benign = []
    cur = db.pyguard_threats.find(
        {"detection_results.pyguard": 0, "local_path": {"$exists": True, "$ne": ""}},
        {"local_path": 1, "package_manager": 1, "_id": 0}).sort([("_id", -1)]).limit(6000)
    for d in cur:
        p = (d.get("local_path") or "").replace("/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")
        if os.path.isfile(p):
            benign.append((p, d.get("package_manager")))
    random.seed(7)
    random.shuffle(benign)
    benign = benign[:1200]
    print(f"misses on disk: {len(misses)} | benign sample: {len(benign)}", flush=True)

    hits = {name: {"recall": 0, "fp": 0, "fp_eco": Counter()} for name in CANDIDATES}
    miss_hits = defaultdict(list)
    for r in misses:
        s = shape(r["path"])
        for name, fn in CANDIDATES.items():
            if fn(s):
                hits[name]["recall"] += 1
                miss_hits[name].append(f"{r['ecosystem']}:{r.get('real_name') or r['name']}")
    for i, (p, eco) in enumerate(benign, 1):
        s = shape(p)
        for name, fn in CANDIDATES.items():
            if fn(s):
                hits[name]["fp"] += 1
                hits[name]["fp_eco"][eco] += 1
        if i % 200 == 0:
            print(f"  benign scanned {i}/{len(benign)}", flush=True)

    nb = max(len(benign), 1)
    print(f"\n{'candidate':30s}{'recall':>9}{'fp':>7}{'fp rate':>10}   fp by eco")
    for name in CANDIDATES:
        h = hits[name]
        print(f"{name:30s}{h['recall']:>6}/{len(misses):<3}{h['fp']:>6}{h['fp'] * 100 / nb:>9.2f}%   {dict(h['fp_eco'])}")
    print("\npackages each candidate recovers:")
    for name, lst in miss_hits.items():
        print(f"  {name}: {sorted(set(lst))[:12]}")
    json.dump({"benign_n": len(benign), "misses_n": len(misses),
               "hits": {k: {"recall": v["recall"], "fp": v["fp"], "fp_eco": dict(v["fp_eco"])} for k, v in hits.items()},
               "miss_hits": {k: sorted(set(v)) for k, v in miss_hits.items()}},
              open("/tmp/candidate_rules.json", "w"), indent=1)


if __name__ == "__main__":
    main()
