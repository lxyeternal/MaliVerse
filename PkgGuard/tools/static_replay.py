#!/usr/bin/env python3
"""Replay archives through the static tiers only (llm=False) and compare with the stored
verdict — the before/after test for any change to extraction, rules or routing.

Two populations:
  misses  the OSV-listed packages the old pipeline ALLOWed  (/tmp/miss_paths.json)
  benign  recent packages the old pipeline ALLOWed, still on disk (proxy for benign)

For each we report the new static verdict mix, which rules fired, and how many would now
reach the analyst — i.e. recall gained, false positives added, analyst cost moved.
No LLM call is made, so this runs regardless of the relay quota.
"""

import json
import os
import random
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard")
sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
from pymongo import MongoClient
from detector import api

random.seed(11)


def replay(label, items):
    verdicts = Counter()
    rules = Counter()
    gates = Counter()
    to_analyst = 0
    per_pkg = []
    for i, (path, eco, name) in enumerate(items, 1):
        try:
            r = api.analyze(path, ecosystem=eco, llm=False)
        except Exception as e:
            verdicts["EXC"] += 1
            per_pkg.append({"name": name, "eco": eco, "verdict": "EXC", "err": str(e)[:100]})
            continue
        v = r.get("verdict")
        verdicts[v] += 1
        for d in r.get("detected_by") or []:
            rules[d] += 1
        rt = r.get("routing") or {}
        if rt.get("gate"):
            gates[rt["gate"]] += 1
        # would the live pipeline call the analyst for this one?
        if v in ("BLOCK", "REVIEW") and not rt.get("high_confidence"):
            to_analyst += 1
        per_pkg.append({"name": name, "eco": eco, "verdict": v, "by": r.get("detected_by"),
                        "score": r.get("score"), "gate": rt.get("gate"),
                        "high_conf": rt.get("high_confidence")})
        if i % 200 == 0:
            print(f"  {label}: {i}/{len(items)}", flush=True)
    n = max(len(items), 1)
    print(f"\n=== {label} (n={len(items)}) ===")
    print("  verdicts: " + "  ".join(f"{k}={v}" for k, v in verdicts.most_common()))
    print(f"  would reach the analyst: {to_analyst} ({to_analyst * 100 / n:.1f}%)")
    if gates:
        print("  gated back to ALLOW: " + "  ".join(f"{k}={v}" for k, v in gates.items()))
    if rules:
        print("  fired: " + "  ".join(f"{k}={v}" for k, v in rules.most_common(10)))
    return per_pkg


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["misses", "benign", "reviewed"], default=None,
                    help="replay a single population (each is slow: full static extraction per archive)")
    ap.add_argument("--benign-n", type=int, default=1200)
    ap.add_argument("--reviewed-n", type=int, default=400)
    ap.add_argument("--out", default="/tmp/static_replay.json")
    args = ap.parse_args()
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]

    misses = [(r["path"], r["ecosystem"], r.get("real_name") or r["name"])
              for r in json.load(open("/tmp/miss_paths.json")) if r.get("on_disk")]

    benign = []
    for d in db.pyguard_threats.find(
            {"detection_results.pyguard": 0, "local_path": {"$exists": True, "$ne": ""}},
            {"local_path": 1, "package_manager": 1, "package_name": 1, "_id": 0}).sort([("_id", -1)]).limit(6000):
        p = d["local_path"].replace("/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")
        if os.path.isfile(p):
            benign.append((p, d.get("package_manager"), d.get("package_name")))
    random.shuffle(benign)
    benign = benign[:args.benign_n]

    # review-only packages the old pipeline sent to the analyst: what does the gate do?
    # Only packages whose archive is still on disk qualify, so start from the retained
    # archives (cheap) instead of scanning tens of thousands of reports.
    reviewed = []
    if args.only in (None, "reviewed"):
        for t in db.pyguard_threats.find(
                {"local_path": {"$exists": True, "$ne": ""}, "detection_results.pyguard": {"$in": [0, 1]}},
                {"package_name": 1, "package_manager": 1, "version": 1, "local_path": 1,
                 "detection_results": 1, "_id": 0}).sort([("_id", -1)]).limit(12000):
            p = t["local_path"].replace("/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")
            if not os.path.isfile(p):
                continue
            d = db.pyguard_details.find_one({"tool_name": "pyguard", "package_name": t["package_name"],
                                             "version": t.get("version")}, {"report": 1, "_id": 0})
            if not d:
                continue
            try:
                by = (json.loads(d.get("report") or "{}").get("static_detector") or {}).get("detected_by") or []
            except Exception:
                continue
            if by and all(str(b).startswith("review_rule:") for b in by):
                reviewed.append((p, t["package_manager"], t["package_name"],
                                 (t.get("detection_results") or {}).get("pyguard")))
            if len(reviewed) >= args.reviewed_n:
                break

    out = {}
    if args.only in (None, "misses"):
        out["misses"] = replay("OSV misses (old verdict ALLOW)", misses)
    if args.only in (None, "benign"):
        out["benign"] = replay("recent ALLOW archives (benign proxy)", benign)
    if args.only in (None, "reviewed"):
        rv = replay("review_rule-only packages the old pipeline escalated", [(p, e, n) for p, e, n, _ in reviewed])
        final = {n: f for _, _, n, f in reviewed}
        kept_mal = sum(1 for r in rv if final.get(r["name"]) == 1 and r["verdict"] in ("BLOCK", "REVIEW"))
        lost_mal = sum(1 for r in rv if final.get(r["name"]) == 1 and r["verdict"] == "ALLOW")
        print(f"  of these, ended malicious after analyst: kept={kept_mal} lost_by_gate={lost_mal}")
        out["reviewed"] = rv
    json.dump(out, open(args.out, "w"), indent=1)
    print(f"\nfull data: {args.out}")


if __name__ == "__main__":
    main()
