#!/usr/bin/env python3
"""Detector evaluation harness — the feedback loop for the three tiers.

Goal of the loop: higher recall, lower false positives, lower cost, lower latency.
To improve any of those you first have to know *which tier* lost the packet, so this
harness attributes every OSV-listed package we scanned to the tier that decided its
fate, and mirrors the same attribution for the benign corpus (where a "catch" is a
false positive).

Tiers, as implemented by pkg-detector + the legacy analyst:

  T1  deterministic BLOCK rules      -> stored in static_detector.detected_by
  T2  LightGBM score + REVIEW rules  -> stored in static_detector.score / verdict
  T3  LLM+RAG analyst (expensive)    -> stored as FILTERED / llm_* fields

Outcomes per package:

  T1_CATCH / T2_CATCH      a static tier flagged it (cheap, no LLM)
  T3_CATCH                 only the analyst confirmed it
  T3_CLEARED               a static tier flagged it and the analyst cleared it
                           (recall loss if the package is really malicious;
                            a save if it is really benign)
  MISS_T1T2                ALLOW: no rule fired and the score stayed low, so the
                           analyst was never even asked - the cheapest thing to fix
  NO_VERDICT / ERROR       nothing usable

Usage (inside MaliVerse-PkgGuard):
    python3 tools/detector_eval.py            # full report
    python3 tools/detector_eval.py --dump-misses 40
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient

ARCHIVE_HOST_PREFIX = "/app/pkgmonitor/packages"
ARCHIVE_LOCAL_PREFIX = "/app/pkgguard/packages/PkgMonitor"


def norm_name(name, pm):
    if not name:
        return ""
    n = str(name).strip().lower()
    if pm == "pypi":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def osv_index(db):
    """{manager: {name: set(versions) or {'*'}}} from OSV verify records."""
    index = {"pypi": defaultdict(set), "npm": defaultdict(set)}
    for d in db.intelliradar_analysis.find(
            {"source": "osv", "step": "verify"},
            {"result.Package Name": 1, "result.Package Manager": 1,
             "result.Package Version": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm not in index:
            continue
        name = norm_name(r.get("Package Name"), pm)
        if not name:
            continue
        raw = r.get("Package Version")
        if isinstance(raw, list):
            versions = {str(v).strip() for v in raw if str(v).strip()}
        elif raw:
            versions = {s.strip() for s in str(raw).split(",") if s.strip()}
        else:
            versions = set()
        index[pm][name] |= (versions or {"*"})
    return index


def load_report(detail):
    try:
        return json.loads(detail.get("report") or "{}")
    except Exception:
        return {}


def classify(flag, static, has_static_block):
    """Attribute the decision to a tier. `static` is the static_detector block.

    Records written before the PyGuard v2 rollout have no static_detector block at all;
    they say nothing about today's three tiers and are reported separately instead of
    being scored as misses.
    """
    if not has_static_block:
        return "PRE_V2_NO_DATA"

    verdict = (static.get("verdict") or "").upper()
    rules = [r for r in (static.get("detected_by") or []) if isinstance(r, str)]
    # detected_by mixes the tiers: "rule:*" are the deterministic T1 rules, while
    # "review_rule:*" and the bare "ml" marker are T2 (model + review rules).
    t1_rules = [r for r in rules if r.startswith("rule:")]
    t2_rules = [r for r in rules if r.startswith("review_rule:") or r == "ml"]

    if verdict == "FILTERED":
        return "T3_CLEARED"
    if flag == 1:
        if t1_rules:
            return "T1_CATCH"
        if t2_rules or verdict in ("BLOCK", "REVIEW"):
            return "T2_CATCH"
        return "T3_CATCH"
    if flag == 0:
        return "MISS_T1T2" if verdict == "ALLOW" else "MISS_OTHER"
    if flag in (2, 3):
        return "ERROR_OR_TIMEOUT"
    return "NO_VERDICT"


def collect(db, pm, names):
    """Latest pyguard detail per (name, version) for the given names."""
    out = {}
    cur = db.pyguard_details.find(
        {"tool_name": "pyguard", "package_manager": pm,
         "package_name": {"$in": names}},
        {"package_name": 1, "version": 1, "result": 1, "report": 1,
         "detection_time": 1, "_id": 0},
    )
    for d in cur:
        key = (norm_name(d.get("package_name"), pm), str(d.get("version") or "").strip())
        prev = out.get(key)
        if prev is None or str(d.get("detection_time") or "") > str(prev.get("detection_time") or ""):
            out[key] = d
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump-misses", type=int, default=25)
    ap.add_argument("--benign-sample", type=int, default=4000,
                    help="how many non-OSV packages to sample for the FP baseline")
    ap.add_argument("--out", default="/tmp/detector_eval.json")
    args = ap.parse_args()

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]

    index = osv_index(db)
    print(f"OSV malicious package names: pypi={len(index['pypi'])} npm={len(index['npm'])}")

    tally = Counter()
    by_eco = defaultdict(Counter)
    misses = []
    rule_hits = Counter()
    scores_missed = []

    for pm in ("pypi", "npm"):
        names = list(index[pm])
        if not names:
            continue
        details = collect(db, pm, names)
        for (name, version), d in details.items():
            listed = index[pm].get(name)
            if not listed:
                continue
            if "*" not in listed and version and version not in listed:
                continue
            report = load_report(d)
            static = report.get("static_detector") or {}
            kind = classify(d.get("result"), static, "static_detector" in report)
            tally[kind] += 1
            by_eco[pm][kind] += 1
            for r in (static.get("detected_by") or []):
                rule_hits[str(r)] += 1
            if kind.startswith("MISS") or kind == "T3_CLEARED":
                scores_missed.append(static.get("score"))
                misses.append({
                    "ecosystem": pm, "name": name, "version": version,
                    "outcome": kind, "flag": d.get("result"),
                    "verdict": static.get("verdict"), "score": static.get("score"),
                    "rules": static.get("detected_by") or [],
                    "filtered_reason": static.get("filtered_reason"),
                    "evidence_kinds": sorted({e.get("kind") for e in (static.get("evidence") or [])
                                              if isinstance(e, dict) and e.get("kind")}),
                })

    scanned = sum(tally.values())
    pre_v2 = tally.pop("PRE_V2_NO_DATA", 0)
    total = sum(tally.values())
    if not total:
        print(f"No v2-era OSV package scanned yet ({pre_v2} pre-v2 records skipped).")
        return

    caught = tally["T1_CATCH"] + tally["T2_CATCH"] + tally["T3_CATCH"]
    print(f"\n=== OSV ground truth: {scanned} scanned, {pre_v2} pre-v2 (no tier data, "
          f"excluded), {total} scored ===")
    for k, v in tally.most_common():
        print(f"  {v:6d}  {k:18s} {v * 100 / total:5.1f}%")
    print(f"\nrecall: {caught}/{total} = {caught * 100 / total:.1f}%")
    print(f"  of the catches: T1={tally['T1_CATCH']} T2={tally['T2_CATCH']} T3={tally['T3_CATCH']}")
    print(f"  recall lost at T3 (static flagged, analyst cleared): {tally['T3_CLEARED']}")
    print(f"  never reached the analyst (ALLOW at T1+T2):          {tally['MISS_T1T2']}")

    print("\nper ecosystem:")
    for pm, counter in by_eco.items():
        tot = sum(counter.values())
        cg = counter["T1_CATCH"] + counter["T2_CATCH"] + counter["T3_CATCH"]
        print(f"  {pm:5s} n={tot:5d} recall={cg * 100 // max(tot, 1)}%  " +
              " ".join(f"{k}={v}" for k, v in counter.most_common()))

    if rule_hits:
        print("\nrules that fire on OSV-listed packages (T1 signal quality):")
        for r, n in rule_hits.most_common(12):
            print(f"  {n:5d}  {r}")

    usable = [s for s in scores_missed if isinstance(s, (int, float))]
    if usable:
        usable.sort()
        mid = usable[len(usable) // 2]
        print(f"\ntier-2 score on missed packages: min={usable[0]:.3f} "
              f"median={mid:.3f} max={usable[-1]:.3f}  "
              f"(threshold work only helps if these sit near the cut)")

    # ---- false-positive side: how often the static tiers flag a package the analyst clears
    fp = Counter()
    sample = db.pyguard_details.find(
        {"tool_name": "pyguard"}, {"result": 1, "report": 1, "_id": 0}
    ).sort([("_id", -1)]).limit(args.benign_sample)
    for d in sample:
        static = load_report(d).get("static_detector") or {}
        verdict = (static.get("verdict") or "").upper()
        fp[verdict or "NONE"] += 1
        if verdict == "FILTERED":
            fp["_cleared_by_analyst"] += 1
        if d.get("result") == 1:
            fp["_final_malicious"] += 1
    n = sum(v for k, v in fp.items() if not k.startswith("_"))
    if n:
        print(f"\n=== recent traffic sample (n={n}) — cost & FP pressure ===")
        for k, v in sorted(fp.items()):
            if k.startswith("_"):
                continue
            print(f"  {v:6d}  {k:9s} {v * 100 / n:5.1f}%")
        reviewed = fp.get("BLOCK", 0) + fp.get("REVIEW", 0) + fp.get("FILTERED", 0)
        print(f"  packages that reached the analyst (T3 cost): {reviewed} "
              f"({reviewed * 100 // max(n, 1)}%)")
        print(f"  of those, cleared by the analyst: {fp.get('_cleared_by_analyst', 0)} "
              f"-> every one is a static-tier false positive the analyst had to pay for")
        print(f"  ended up malicious: {fp.get('_final_malicious', 0)}")

    with open(args.out, "w") as fh:
        json.dump({"tally": dict(tally), "rule_hits": dict(rule_hits),
                   "misses": misses, "fp_sample": dict(fp)}, fh, indent=2)
    print(f"\nfull data: {args.out}  (misses recorded: {len(misses)})")

    if args.dump_misses and misses:
        print(f"\n--- misses (first {args.dump_misses}) ---")
        for m in misses[:args.dump_misses]:
            print(f"  {m['outcome']:12s} {m['ecosystem']:5s} {m['name']}@{m['version']} "
                  f"score={m['score']} rules={m['rules'][:3]} ev={m['evidence_kinds'][:4]}")


if __name__ == "__main__":
    main()
