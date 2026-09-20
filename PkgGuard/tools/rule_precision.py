#!/usr/bin/env python3
"""Per-rule precision — which signals earn their keep, and which ones just cost money.

For every rule/model signal recorded in static_detector.detected_by we count:

  osv_hits      it fired on a package OSV independently lists as malicious   (true positive)
  cleared       it fired and the tier-3 analyst then cleared the package     (suspected FP)
  confirmed     it fired and the final verdict stayed malicious
  traffic       how often it fires across recent traffic                     (cost driver)

A rule with many `cleared` and no `osv_hits` is what drags benign packages into the
expensive tier; a rule with high `osv_hits` and few `cleared` is a candidate for being
trusted outright (block without paying for the analyst).

Usage: python3 tools/rule_precision.py [--sample 20000]
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient


def norm_name(name, pm):
    if not name:
        return ""
    n = str(name).strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def osv_names(db):
    idx = {"pypi": set(), "npm": set()}
    for d in db.intelliradar_analysis.find(
            {"source": "osv", "step": "verify"},
            {"result.Package Name": 1, "result.Package Manager": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm in idx:
            n = norm_name(r.get("Package Name"), pm)
            if n:
                idx[pm].add(n)
    return idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=20000)
    ap.add_argument("--out", default="/tmp/rule_precision.json")
    args = ap.parse_args()

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    osv = osv_names(db)

    stats = defaultdict(Counter)
    verdicts = Counter()
    cleared_reasons = Counter()
    combo_cleared = Counter()
    combo_osv = Counter()
    scanned = 0

    cur = db.pyguard_details.find(
        {"tool_name": "pyguard"},
        {"package_name": 1, "package_manager": 1, "result": 1, "report": 1, "_id": 0},
    ).sort([("_id", -1)]).limit(args.sample)

    for d in cur:
        try:
            report = json.loads(d.get("report") or "{}")
        except Exception:
            continue
        static = report.get("static_detector")
        if not static:
            continue                        # pre-v2 record: no tier data
        scanned += 1
        pm = (d.get("package_manager") or "").lower()
        name = norm_name(d.get("package_name"), pm)
        is_osv = name in osv.get(pm, ())
        verdict = (static.get("verdict") or "").upper()
        verdicts[verdict] += 1
        rules = sorted({r for r in (static.get("detected_by") or []) if isinstance(r, str)})

        for r in rules:
            stats[r]["traffic"] += 1
            if is_osv:
                stats[r]["osv_hits"] += 1
            if verdict == "FILTERED":
                stats[r]["cleared"] += 1
            elif d.get("result") == 1:
                stats[r]["confirmed"] += 1

        if rules:
            key = " + ".join(rules)
            if verdict == "FILTERED":
                combo_cleared[key] += 1
            if is_osv:
                combo_osv[key] += 1
        if verdict == "FILTERED":
            cleared_reasons[str(static.get("filtered_reason"))[:70]] += 1

    print(f"scored {scanned} v2-era detections")
    print("verdict mix: " + "  ".join(f"{k}={v}" for k, v in verdicts.most_common()))

    print(f"\n{'signal':<34}{'traffic':>8}{'cleared':>9}{'confirmed':>11}{'osv':>6}  precision")
    for r, c in sorted(stats.items(), key=lambda kv: -kv[1]["traffic"]):
        decided = c["cleared"] + c["confirmed"]
        prec = f"{c['confirmed'] * 100 // decided}%" if decided else "n/a"
        print(f"{r:<34}{c['traffic']:>8}{c['cleared']:>9}{c['confirmed']:>11}"
              f"{c['osv_hits']:>6}  {prec}")

    print("\nrule combinations that the analyst clears most (pure cost):")
    for k, v in combo_cleared.most_common(10):
        print(f"  {v:5d}  {k}")

    print("\nrule combinations on OSV-listed packages (what真 positives look like):")
    for k, v in combo_osv.most_common(10):
        print(f"  {v:5d}  {k}")

    print("\nwhy the analyst cleared them:")
    for k, v in cleared_reasons.most_common(6):
        print(f"  {v:5d}  {k}")

    with open(args.out, "w") as fh:
        json.dump({"rules": {k: dict(v) for k, v in stats.items()},
                   "verdicts": dict(verdicts),
                   "combo_cleared": dict(combo_cleared),
                   "combo_osv": dict(combo_osv)}, fh, indent=2)
    print(f"\nfull data: {args.out}")


if __name__ == "__main__":
    main()
