#!/usr/bin/env python3
"""Does npm need the install-payload rule PyPI already has?

The 2026-09-21 adjudication of the 24 OSV-listed packages the analyst cleared found the
same shape again and again: `"postinstall": "node postinstall.cjs"` — an unremarkable
command — and the collection-and-send inside that file. Our npm rules only read the hook
COMMAND, so nothing fires. PyPI has had `S5_install_time_sysinfo_exfil` for exactly this
(inst_NET + inst_SYSINFO/ENV at install time); npm has no equivalent, although the
extractor already computes the same `inst_*` features from the hook's target file.

This scores candidate npm rules over three populations before any rule is written:
  cleared   the OSV-listed packages the analyst cleared   (should fire)
  missed    the OSV-listed packages no tier flagged       (should fire)
  benign    recent ALLOW archives                         (must not fire)

Usage: python3 tools/hook_payload_probe.py --eval-json /app/pkgguard/logs/eval_round3.json
"""

import argparse
import json
import os
import random
import re
import sys
from collections import Counter

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient
from detector import extract as _extract

HOST, LOCAL = "/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor"


def g(f, k):
    return f.get(k) or 0


CANDIDATES = {
    # symmetric with pypi S5: the install payload collects host/env data and sends it
    "H1_inst_exfil": lambda f: g(f, "inst_NET") > 0 and (g(f, "inst_SYSINFO") + g(f, "inst_ENV")) > 0,
    # same, excluding the known build-tool hooks
    "H2_inst_exfil_not_build": lambda f: g(f, "inst_NET") > 0 and (g(f, "inst_SYSINFO") + g(f, "inst_ENV")) > 0
                                          and not g(f, "hook_benign_tool"),
    # ... and small, the way every other block rule is gated
    "H3_inst_exfil_small": lambda f: g(f, "inst_NET") > 0 and (g(f, "inst_SYSINFO") + g(f, "inst_ENV")) > 0
                                      and not g(f, "hook_benign_tool") and g(f, "meta_n_files") <= 30,
    # the install payload runs something as well as talking to the network
    "H4_inst_net_exec": lambda f: g(f, "inst_NET") > 0 and g(f, "inst_PROC_EXEC") > 0
                                   and not g(f, "hook_benign_tool"),
    # the hook points at a file that is not in the package (fetched later)
    "H5_inst_file_missing": lambda f: g(f, "inst_file_missing") > 0,
    # any install-time suspicious capability at all, minus build tools
    "H6_inst_any_susp": lambda f: g(f, "inst_any_susp") > 0 and not g(f, "hook_benign_tool"),
}


def feats_for(path, eco):
    try:
        _, f = _extract.extract(path, eco)
        return f or {}
    except Exception:
        return {}


def run(label, items, hits, totals):
    for i, (p, eco, name) in enumerate(items, 1):
        f = feats_for(p, eco)
        if not f or f.get("meta_read_error"):
            continue
        totals[label] += 1
        for cname, fn in CANDIDATES.items():
            try:
                if fn(f):
                    hits[(label, cname)] += 1
                    if label != "benign":
                        hits.setdefault("_names", Counter())
            except Exception:
                pass
        if i % 100 == 0:
            print(f"  {label}: {i}/{len(items)}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eval-json", default="/app/pkgguard/logs/eval_round3.json")
    ap.add_argument("--benign-n", type=int, default=700)
    args = ap.parse_args()
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    ev = json.load(open(args.eval_json))

    # One $in query for every wanted name: a find_one per package walks the whole
    # threats collection each time and turns a 30-second probe into a 20-minute one.
    wanted = {o: [m for m in (ev.get("misses") or [])
                  if m.get("outcome") == o and m.get("ecosystem") == "npm"]
              for o in ("T3_CLEARED", "MISS_T1T2")}
    names = sorted({m["name"] for ms in wanted.values() for m in ms})
    paths = {}
    for t in db.pyguard_threats.find(
            {"package_manager": "npm", "package_name": {"$in": names}},
            {"local_path": 1, "package_name": 1, "version": 1, "_id": 0}):
        paths[(t.get("package_name"), t.get("version"))] = t.get("local_path")

    def archives(outcome):
        out = []
        for m in wanted[outcome]:
            raw = paths.get((m["name"], m.get("version"))) or next(
                (v for (n, _), v in paths.items() if n == m["name"]), None)
            p = (raw or "").replace(HOST, LOCAL)
            if p and os.path.isfile(p):
                out.append((p, "npm", m["name"]))
        return out

    cleared = archives("T3_CLEARED")
    missed = archives("MISS_T1T2")
    benign = []
    for d in db.pyguard_threats.find(
            {"detection_results.pyguard": 0, "package_manager": "npm",
             "local_path": {"$exists": True, "$ne": ""}},
            {"local_path": 1, "package_name": 1, "_id": 0}).sort([("_id", -1)]).limit(4000):
        p = (d["local_path"] or "").replace(HOST, LOCAL)
        if os.path.isfile(p):
            benign.append((p, "npm", d.get("package_name")))
    random.Random(21).shuffle(benign)
    benign = benign[: args.benign_n]
    print(f"npm archives on disk — cleared:{len(cleared)} missed:{len(missed)} benign:{len(benign)}", flush=True)

    hits, totals = Counter(), Counter()
    run("cleared", cleared, hits, totals)
    run("missed", missed, hits, totals)
    run("benign", benign, hits, totals)

    print(f"\n{'candidate':26s}{'cleared':>12}{'missed':>12}{'benign FP':>14}")
    for cname in CANDIDATES:
        c, m, b = hits[("cleared", cname)], hits[("missed", cname)], hits[("benign", cname)]
        print(f"{cname:26s}{c:>5}/{totals['cleared']:<6}{m:>5}/{totals['missed']:<6}"
              f"{b:>5}/{totals['benign']:<5} {b * 100 / max(totals['benign'], 1):>6.2f}%")


if __name__ == "__main__":
    main()
