#!/usr/bin/env python3
"""Independent adjudication of packages the tiers disagree about.

The evaluation harness can only compare us against OSV, and OSV lists a small fraction of
what we see. That leaves the expensive questions unanswerable from stored data alone:

  * a block rule fires and the tier-3 analyst clears the package — who is right?
  * a review rule fires hundreds of times and never yields an OSV hit — is it worthless,
    or is it finding malware nobody has reported yet?

This asks a *different* model, on a *different* provider, to read the code and decide, so
the answer is not the analyst grading its own homework. It runs on the offline evolution
profile (`LLM_CONTEXT=pkgguard_evolve` -> settings.llm.pkgguard_evolve), never on the
pipeline's own LLM configuration, and it never writes to a detection collection.

Usage (inside MaliVerse-PkgGuard):
    LLM_CONTEXT=pkgguard_evolve python3 tools/adjudicate.py --population s_rule_cleared -n 40
    LLM_CONTEXT=pkgguard_evolve python3 tools/adjudicate.py --population review_only_cleared -n 40
"""

import argparse
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
sys.path.insert(0, "/app/pkgguard")

from pymongo import MongoClient

ARCHIVE_HOST_PREFIX = "/app/pkgmonitor/packages"
ARCHIVE_LOCAL_PREFIX = "/app/pkgguard/packages/PkgMonitor"

SYSTEM = (
    "You are a software supply-chain malware analyst. You are shown the security-relevant "
    "code of a single package version and the static detector's findings. Decide whether the "
    "PACKAGE ITSELF actively does harm to whoever installs or imports it.\n"
    "Malicious means the package performs, on its own: exfiltration of host/user/credential "
    "data, execution of code fetched from a remote source, an install-time payload, a reverse "
    "shell, persistence, hidden process execution, or destruction of data.\n"
    "NOT malicious: security tooling that offers these as documented features, code that is "
    "merely insecure or misusable, configurable endpoints, telemetry that is disclosed and "
    "non-sensitive, obfuscated but harmless bundling, test fixtures.\n"
    "If the evidence shown is too thin to tell, say uncertain — do not guess benign.\n"
    'Respond ONLY with JSON: {"verdict":"malicious|benign|uncertain","confidence":0.0-1.0,'
    '"behaviour":"<short label>","why":"<two sentences grounded in the code shown>"}'
)


def norm_name(name, pm):
    n = str(name or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def local(path):
    return (path or "").replace(ARCHIVE_HOST_PREFIX, ARCHIVE_LOCAL_PREFIX)


def osv_index(db):
    idx = defaultdict(set)
    for d in db.intelliradar_analysis.find({"source": "osv", "step": "verify"},
                                           {"result.Package Name": 1, "result.Package Manager": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm in ("pypi", "npm"):
            idx[pm].add(norm_name(r.get("Package Name"), pm))
    return idx


def populations(db, which, n, seed=13, scan=9000, osv=None):
    """Pick the packages whose label is genuinely in dispute, newest first."""
    rows = []
    # Reports are large JSON blobs; scanning tens of thousands of them costs minutes of
    # pure parsing. Walk newest-first and stop as soon as the population is full.
    cur = db.pyguard_details.find(
        {"tool_name": "pyguard"},
        {"report": 1, "result": 1, "package_name": 1, "version": 1, "_id": 0},
    ).sort([("_id", -1)]).limit(scan)
    for d in cur:
        try:
            rep = json.loads(d.get("report") or "{}")
        except Exception:
            continue
        st = rep.get("static_detector") or {}
        by = [str(b) for b in (st.get("detected_by") or [])]
        if not by and which != "osv_missed":
            continue
        s_rules = [b for b in by if b.startswith("rule:")]
        r_rules = [b for b in by if b.startswith("review_rule:")]
        cleared = bool(st.get("filtered_reason")) or st.get("verdict") == "FILTERED"
        eco = rep.get("package_manager")
        listed = bool(osv) and norm_name(d.get("package_name"), eco) in (osv.get(eco) or set())
        keep = False
        if which == "osv_cleared":
            # the packages OSV calls malicious and our analyst waved through: if a stronger
            # model can see it in the same slices, tier 3 is fixable; if it cannot, the
            # evidence we hand the analyst is what needs fixing
            keep = listed and cleared
        elif which == "osv_missed":
            keep = listed and not by
        elif which == "s_rule_cleared":
            keep = bool(s_rules) and cleared
        elif which == "review_only_cleared":
            keep = bool(r_rules) and not s_rules and cleared
        elif which == "zero_yield_review":
            zero = {"review_rule:R4_reverse_shell_any", "review_rule:R5_raw_ip_c2",
                    "review_rule:R1_reverse_shell_any", "review_rule:R2_net_to_exec"}
            keep = bool(set(by) & zero) and not s_rules
        elif which == "shape_rule":
            keep = "rule:S9_loader_stealth_shape" in by
        if not keep:
            continue
        if len(rows) >= n * 12:
            break
        rows.append({
            "name": d.get("package_name"), "version": d.get("version"),
            "eco": rep.get("package_manager"), "flag": d.get("result"),
            "rules": by, "score": st.get("score"),
            "filtered_reason": str(st.get("filtered_reason") or "")[:200],
            "archive": None,
        })
    random.Random(seed).shuffle(rows)
    # keep one version per package name so a single campaign cannot dominate the sample
    seen, out = set(), []
    for r in rows:
        key = (r["eco"], norm_name(r["name"], r["eco"]))
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
        if len(out) >= n:
            break
    return out


def archive_for(db, row):
    t = db.pyguard_threats.find_one(
        {"package_name": row["name"], "package_manager": row["eco"], "version": row["version"]},
        {"local_path": 1, "_id": 0})
    if not t:
        t = db.pyguard_threats.find_one(
            {"package_name": row["name"], "package_manager": row["eco"]},
            {"local_path": 1, "_id": 0}, sort=[("_id", -1)])
    p = local((t or {}).get("local_path"))
    return p if p and os.path.isfile(p) else None


def code_for(archive, eco, budget=14000):
    """The same evidence-driven slices the analyst would see, without any LLM."""
    from detector import evidence as _ev
    ev = _ev.collect(archive, limit_per_kind=6, max_hits=60)
    byfile = defaultdict(list)
    for e in ev:
        if isinstance(e, dict) and e.get("file"):
            byfile[e["file"]].append(e)
    parts, used = [], 0
    for fname, hits in sorted(byfile.items(), key=lambda kv: -len(kv[1]))[:6]:
        lines = []
        for h in hits[:8]:
            ln = h.get("line")
            code = str(h.get("code") or "").strip()
            if code:
                lines.append(f"  L{ln}: {code}"[:400])
        block = f"--- {fname} ({len(hits)} indicator hits) ---\n" + "\n".join(lines)
        if used + len(block) > budget:
            break
        parts.append(block)
        used += len(block)
    kinds = sorted({h.get("kind") for hits in byfile.values() for h in hits if h.get("kind")})
    return "\n\n".join(parts), kinds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--population", required=True,
                    choices=["s_rule_cleared", "review_only_cleared", "zero_yield_review",
                             "shape_rule", "osv_cleared", "osv_missed", "from_eval"])
    ap.add_argument("-n", type=int, default=40)
    ap.add_argument("--scan", type=int, default=9000, help="how many recent reports to walk")
    ap.add_argument("--eval-json", default="/tmp/eval_round3.json",
                    help="for --population from_eval: the evaluation output to read")
    ap.add_argument("--outcome", default="T3_CLEARED",
                    help="for --population from_eval: which outcome to adjudicate")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    if os.getenv("LLM_CONTEXT") != "pkgguard_evolve":
        sys.exit("refusing to run: set LLM_CONTEXT=pkgguard_evolve so this uses the offline "
                 "evolution profile and not the pipeline's LLM configuration")

    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    from utils.llm_client import LLMAgent
    agent = LLMAgent()
    print(f"adjudicator: {agent.query_type} / {agent._get_current_model()}", flush=True)

    if args.population == "from_eval":
        # The evaluation harness matches OSV by name AND version; a name-only match pulls in
        # clean versions of packages that were compromised in some other release, which is
        # how a first pass at this came back "0% malicious" on packages that were never
        # the malicious version in the first place.
        ev = json.load(open(args.eval_json))
        rows = []
        for m in ev.get("misses") or []:
            if m.get("outcome") != args.outcome:
                continue
            rows.append({"name": m.get("name"), "version": m.get("version"),
                         "eco": m.get("ecosystem"), "flag": m.get("flag"),
                         "rules": [str(r) for r in (m.get("rules") or [])],
                         "score": m.get("score"),
                         "filtered_reason": str(m.get("filtered_reason") or "")[:200],
                         "archive": None})
        random.Random(13).shuffle(rows)
        rows = rows[: args.n]
    else:
        osv = osv_index(db) if args.population.startswith("osv") else None
        rows = populations(db, args.population, args.n, scan=args.scan, osv=osv)
    print(f"population {args.population}: {len(rows)} packages", flush=True)

    tally = Counter()
    results = []
    for i, r in enumerate(rows, 1):
        archive = archive_for(db, r)
        if not archive:
            tally["no_archive"] += 1
            continue
        try:
            code, kinds = code_for(archive, r["eco"])
        except Exception as e:
            tally["evidence_error"] += 1
            continue
        if not code.strip():
            tally["no_evidence"] += 1
            continue
        user = (f"package: {r['name']}@{r['version']} ({r['eco']})\n"
                f"static rules fired: {', '.join(r['rules'])}\n"
                f"indicator kinds: {', '.join(kinds)}\n"
                f"tier-3 analyst said: {r['filtered_reason'] or 'malicious'}\n\n"
                f"security-relevant code:\n{code}")
        try:
            raw = agent.perform_query(
                messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
                response_format={"type": "json_object"})
            out = LLMAgent.loads_lenient(raw) or {}
        except Exception as e:
            tally["llm_error"] += 1
            print(f"  [{i}/{len(rows)}] {r['name']}: LLM error {str(e)[:90]}", flush=True)
            continue
        v = str(out.get("verdict") or "uncertain").lower()
        tally[v] += 1
        results.append({**r, "archive": archive, "adjudication": out})
        print(f"  [{i}/{len(rows)}] {r['eco']}:{r['name']}@{r['version']} -> {v} "
              f"({out.get('behaviour')}) {str(out.get('why'))[:90]}", flush=True)

    n_judged = sum(tally[k] for k in ("malicious", "benign", "uncertain"))
    print(f"\n=== {args.population}: {n_judged} adjudicated ===")
    for k, v in tally.most_common():
        print(f"  {v:4d}  {k}")
    if n_judged:
        print(f"  malicious share: {tally['malicious'] * 100 / n_judged:.1f}%  "
              f"(these are packages the tier-3 analyst had cleared)")
    out_path = args.out or f"/tmp/adjudication_{args.population}.json"
    json.dump({"population": args.population, "tally": dict(tally), "results": results},
              open(out_path, "w"), indent=1)
    print(f"full data: {out_path}")


if __name__ == "__main__":
    main()
