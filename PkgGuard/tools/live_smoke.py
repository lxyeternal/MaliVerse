#!/usr/bin/env python3
"""Post-deploy smoke for the pyguard tiers, read from what production actually stored.

Compares the window since a given timestamp (the restart) with the window just before it:
verdict mix, which rules fired, how often the analyst was called or skipped, how often
the review-only gate held a package back, and any pyguard errors. Everything comes from
`pyguard_details` reports, so this is the same evidence the evaluation harness uses.

Usage (inside MaliVerse-PkgGuard):
    python3 tools/live_smoke.py --since 2026-09-20T12:00:00 [--hours-before 6]
"""

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timedelta

sys.path.insert(0, "/app/pkgguard")
from pymongo import MongoClient


def window(db, start, end):
    c = Counter()
    rules = Counter()
    errors = Counter()
    n = 0
    for d in db.pyguard_details.find({"tool_name": "pyguard",
                                      "detection_time": {"$gte": start, "$lt": end}},
                                     {"result": 1, "report": 1, "_id": 0}):
        n += 1
        try:
            rep = json.loads(d.get("report") or "{}")
        except Exception:
            c["unparseable_report"] += 1
            continue
        st = rep.get("static_detector") or {}
        c["verdict:" + str(st.get("verdict") or "NONE")] += 1
        c["flag:" + str(d.get("result"))] += 1
        for r in st.get("detected_by") or []:
            rules[str(r)] += 1
        rt = st.get("routing") or {}
        if rt.get("gate"):
            c["gate:" + rt["gate"]] += 1
        if rt.get("skipped_analyst"):
            c["analyst_skipped_high_confidence"] += 1
        if rt.get("analyst_called"):
            c["analyst_called"] += 1
        if st.get("llm_override_denied"):
            c["analyst_override_denied"] += 1
        if d.get("result") == 3:
            errors[str(st.get("llm_error") or rep.get("error") or "flag3")[:60]] += 1
        if "shape_n_code_files" in (st.get("shape") or {}):
            c["has_shape_features"] += 1
    return n, c, rules, errors


def show(title, n, c, rules, errors):
    print(f"\n=== {title}: {n} detections ===")
    for k in sorted(c):
        print(f"  {c[k]:6d}  {k}  ({c[k] * 100 / max(n, 1):.1f}%)")
    if rules:
        print("  rules: " + "  ".join(f"{k}={v}" for k, v in rules.most_common(8)))
    if errors:
        print("  errors: " + "  ".join(f"{k}={v}" for k, v in errors.most_common(5)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", required=True, help="ISO timestamp of the restart")
    ap.add_argument("--hours-before", type=float, default=6.0)
    args = ap.parse_args()
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    since = datetime.fromisoformat(args.since)
    before_start = (since - timedelta(hours=args.hours_before)).isoformat()
    now = datetime.utcnow().isoformat()
    show(f"before ({args.hours_before:g}h)", *window(db, before_start, since.isoformat()))
    show("after restart", *window(db, since.isoformat(), now))


if __name__ == "__main__":
    main()
