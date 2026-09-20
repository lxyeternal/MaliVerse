#!/usr/bin/env python3
"""Replay stored verdicts under alternative tier-3 routing policies.

Every v2-era detection carries the static tiers' full output (rules fired, model score,
evidence with file names) and what the analyst then decided. That is enough to answer,
without spending a single LLM call: if packages were routed to the analyst by a
different policy, how many analyst calls would we make, how many packages that ended
up malicious would we still catch, and how many OSV-listed ones would we lose?

Policies
  P0 current      BLOCK or REVIEW -> analyst
  P1 trust-S      a high-precision block rule (rule:S*) -> malicious outright, no analyst
  P2 pair-gate    review_rule-only hits go to the analyst only when a source and a sink
                  (or a sink and an exec) land in the SAME file; otherwise ALLOW
  P3 P1+P2
  P4 P3+size      plus: review_rule-only + >= SIZE_PRIOR files -> ALLOW

"malicious retained" counts packages whose stored final verdict was malicious; under P1
the S-rule packages the analyst had cleared are re-flagged, shown separately so the
trade is visible rather than hidden.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard")
from pymongo import MongoClient

SRC = {"sensitive-path", "sysinfo"}
SINK = {"network", "ioc-domain", "ip-url"}
EXEC = {"process-exec", "dynamic-exec", "download-exec"}
SIZE_PRIOR = 9


def norm_name(name, pm):
    n = str(name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def osv_names(db):
    idx = {"pypi": set(), "npm": set()}
    for d in db.intelliradar_analysis.find({"source": "osv", "step": "verify"},
                                           {"result.Package Name": 1, "result.Package Manager": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm in idx:
            n = norm_name(r.get("Package Name"), pm)
            if n:
                idx[pm].add(n)
    return idx


def same_file_pairs(static):
    byfile = defaultdict(set)
    for e in static.get("evidence") or []:
        if isinstance(e, dict) and e.get("file") and e.get("kind"):
            byfile[e["file"]].add(e["kind"])
    src_sink = any(k & SRC and k & SINK for k in byfile.values())
    sink_exec = any(k & SINK and k & EXEC for k in byfile.values())
    return src_sink or sink_exec


def decide(policy, rec):
    """Return ('MAL' | 'ALLOW' | 'T3')."""
    verdict, rules, pairs, nfiles = rec["verdict"], rec["rules"], rec["pairs"], rec["nfiles"]
    if verdict not in ("BLOCK", "REVIEW", "FILTERED"):
        return "ALLOW"
    s_rules = [r for r in rules if r.startswith("rule:")]
    review_only = rules and all(r.startswith("review_rule:") for r in rules)
    if policy == "P0":
        return "T3"
    if policy in ("P1", "P3", "P4") and s_rules:
        return "MAL"
    if policy in ("P2", "P3", "P4") and review_only:
        if policy == "P4" and nfiles >= SIZE_PRIOR:
            return "ALLOW"
        return "T3" if pairs else "ALLOW"
    return "T3"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=30000)
    args = ap.parse_args()
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    osv = osv_names(db)

    recs = []
    cur = db.pyguard_details.find({"tool_name": "pyguard"},
                                  {"package_name": 1, "package_manager": 1, "result": 1,
                                   "report": 1, "_id": 0}).sort([("_id", -1)]).limit(args.sample)
    for d in cur:
        try:
            rep = json.loads(d.get("report") or "{}")
        except Exception:
            continue
        st = rep.get("static_detector")
        if not st:
            continue
        pm = (d.get("package_manager") or "").lower()
        recs.append({
            "verdict": (st.get("verdict") or "").upper(),
            "rules": sorted({r for r in (st.get("detected_by") or []) if isinstance(r, str)}),
            "pairs": same_file_pairs(st),
            "nfiles": rep.get("total_files_found") or 0,
            "final_mal": d.get("result") == 1,
            "osv": norm_name(d.get("package_name"), pm) in osv.get(pm, ()),
        })

    print(f"replayed {len(recs)} v2-era detections")
    print(f"{'policy':8s}{'T3 calls':>10}{'mal kept':>10}{'mal lost':>10}"
          f"{'re-flagged':>12}{'osv kept':>10}{'osv lost':>10}{'benign->T3':>12}")
    for pol in ("P0", "P1", "P2", "P3", "P4"):
        c = Counter()
        for r in recs:
            dec = decide(pol, r)
            if dec == "T3":
                c["t3"] += 1
                if r["verdict"] == "FILTERED":
                    c["benign_t3"] += 1
            if r["final_mal"]:
                c["mal_kept" if dec in ("MAL", "T3") else "mal_lost"] += 1
            if dec == "MAL" and not r["final_mal"]:
                c["reflag"] += 1
            if r["osv"] and r["verdict"] in ("BLOCK", "REVIEW", "FILTERED"):
                c["osv_kept" if dec in ("MAL", "T3") else "osv_lost"] += 1
        print(f"{pol:8s}{c['t3']:>10}{c['mal_kept']:>10}{c['mal_lost']:>10}"
              f"{c['reflag']:>12}{c['osv_kept']:>10}{c['osv_lost']:>10}{c['benign_t3']:>12}")

    print("\nre-flagged = S-rule packages the analyst had cleared; under P1+ they become "
          "malicious without review (the 66-100% precision bet).")
    print("benign->T3 = packages the analyst would clear that the policy still pays to review.")


if __name__ == "__main__":
    main()
