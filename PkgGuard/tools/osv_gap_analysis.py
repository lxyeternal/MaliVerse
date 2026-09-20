#!/usr/bin/env python3
"""Measure the detector against OSV ground truth.

Question this answers: of the packages OSV lists as malicious that we also scanned,
which ones did our three tiers miss, and *why* — which tier saw them and what it said.

Output is a breakdown by tier verdict plus a per-package table for the misses, so the
next step (write a rule / retrain tier 2 / leave it to the analyst) is an informed one.

Run inside MaliVerse-PkgGuard:  python3 tools/osv_gap_analysis.py [--limit N]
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
    if pm == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def osv_index(db):
    """{manager: {name: set(versions or '*')}} from the OSV verify records."""
    index = {"pypi": defaultdict(set), "npm": defaultdict(set)}
    cur = db.intelliradar_analysis.find(
        {"source": "osv", "step": "verify"},
        {"result.Package Name": 1, "result.Package Manager": 1,
         "result.Package Version": 1, "_id": 0},
    )
    for d in cur:
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm not in index:
            continue
        name = norm_name(r.get("Package Name"), pm)
        if not name:
            continue
        raw = r.get("Package Version")
        versions = set()
        if isinstance(raw, list):
            versions = {str(v).strip() for v in raw if str(v).strip()}
        elif raw:
            versions = {s.strip() for s in str(raw).split(",") if s.strip()}
        index[pm][name] |= (versions or {"*"})
    return index


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0, help="cap the miss table")
    args = ap.parse_args()

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]

    index = osv_index(db)
    print(f"OSV malicious names: pypi={len(index['pypi'])} npm={len(index['npm'])}")

    tally = Counter()
    misses = []
    detail_cache = {}

    for pm in ("pypi", "npm"):
        names = list(index[pm])
        if not names:
            continue
        cur = db.pyguard_threats.find(
            {"package_manager": pm, "package_name": {"$in": names}},
            {"package_name": 1, "version": 1, "detection_results": 1,
             "local_path": 1, "created_at": 1, "_id": 0},
        )
        for doc in cur:
            name = norm_name(doc.get("package_name"), pm)
            version = str(doc.get("version") or "").strip()
            listed = index[pm].get(name)
            if not listed:
                continue
            if "*" not in listed and version and version not in listed:
                continue      # OSV flagged a different version of this package
            results = doc.get("detection_results") or {}
            pyg = results.get("pyguard")
            others = {k: v for k, v in results.items() if k != "pyguard"}
            any_other_malicious = any(v == 1 for v in others.values())

            if pyg == 1:
                tally["pyguard caught it"] += 1
            elif any_other_malicious:
                tally["pyguard missed, another tool caught it"] += 1
                misses.append((pm, name, version, pyg, others, doc.get("local_path")))
            elif pyg in (2, 3):
                tally["pyguard errored/timed out"] += 1
                misses.append((pm, name, version, pyg, others, doc.get("local_path")))
            elif pyg == 0:
                tally["pyguard said benign (FALSE NEGATIVE)"] += 1
                misses.append((pm, name, version, pyg, others, doc.get("local_path")))
            else:
                tally["no pyguard verdict"] += 1
                misses.append((pm, name, version, pyg, others, doc.get("local_path")))

    total = sum(tally.values())
    print(f"\nOSV-listed packages we also scanned: {total}")
    for k, v in tally.most_common():
        print(f"  {v:6d}  {k}  ({v * 100 // max(total, 1)}%)")

    caught = tally["pyguard caught it"]
    print(f"\npyguard recall on OSV ground truth: {caught}/{total} "
          f"= {caught * 100 // max(total, 1)}%")

    fn = [m for m in misses if m[3] == 0]
    print(f"\n--- false negatives (pyguard said benign): {len(fn)}")
    rows = fn[:args.limit] if args.limit else fn
    for pm, name, version, pyg, others, path in rows:
        on_disk = "yes" if path and os.path.isfile(path.replace(
            "/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")) else "no"
        print(f"  {pm:5s} {name}@{version}  other_tools={others}  archive_on_disk={on_disk}")

    with open("/tmp/osv_gap.json", "w") as fh:
        json.dump({
            "tally": dict(tally),
            "false_negatives": [
                {"ecosystem": pm, "name": n, "version": v, "others": o, "path": p}
                for pm, n, v, _f, o, p in fn
            ],
        }, fh, indent=2)
    print("\nfull result written to /tmp/osv_gap.json")


if __name__ == "__main__":
    main()
