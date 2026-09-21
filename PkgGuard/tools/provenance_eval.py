#!/usr/bin/env python3
"""Round 2 — can metadata/provenance catch what code rules cannot?

The 56 OSV-listed packages still ALLOWed after round 1 are name-and-provenance cases:
dependency confusion on private scopes, typosquats of popular names, placeholder
packages. Their code is clean, so a code rule is the wrong tool. This scores the cheap
signals available without any network call — package metadata the extractors already
produce, name similarity to the top-N packages (`detector.typosquat`), and our own
history for the name — on:

  target   the still-missed OSV packages (static verdict ALLOW today)
  benign   recent ALLOW archives on disk

and reports recall / FP per signal and for candidate conjunctions, so the next step
(rule, multiplier on a code shape, or a model feature) is chosen on numbers.

Run inside MaliVerse-PkgGuard:
    PYTHONPATH=/app/pkgguard:/app/pkgguard/tools/pkg_detector python3 tools/provenance_eval.py
"""

import json
import os
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

sys.path.insert(0, "/app/pkgguard")
sys.path.insert(0, "/app/pkgguard/tools/pkg_detector")
from pymongo import MongoClient
from detector import api, extract as _extract
from detector.typosquat import Typo

random.seed(5)
TYPO = {"pypi": Typo("pypi"), "npm": Typo("npm")}


def history(db, name, eco, created):
    """What we knew about this name when it arrived: versions seen, spread in time."""
    docs = list(db.pyguard_threats.find({"package_name": name, "package_manager": eco},
                                        {"version": 1, "created_at": 1, "_id": 0}))
    n_versions = len({d.get("version") for d in docs})
    times = sorted(str(d.get("created_at") or "") for d in docs if d.get("created_at"))
    span_days = 0.0
    if len(times) >= 2:
        try:
            span_days = (datetime.fromisoformat(times[-1][:19]) - datetime.fromisoformat(times[0][:19])).total_seconds() / 86400
        except Exception:
            pass
    return {"hist_n_versions": n_versions, "hist_span_days": round(span_days, 2),
            "hist_burst": int(n_versions >= 3 and span_days <= 2)}


def signals(feats, typo, hist, eco):
    g = lambda k: feats.get(k) or 0
    if eco == "npm":
        no_provenance = int(not g("meta_has_repo") and not g("meta_has_homepage"))
        no_author = int(not g("meta_has_author"))
        tiny = int(g("meta_n_files") <= 3)
        scoped = int(g("meta_scoped"))
    else:
        no_provenance = int(not g("meta_has_url") and not g("meta_pkginfo_has_homepage"))
        no_author = int(not g("meta_has_author_email"))
        tiny = int(g("meta_n_py") <= 2)
        scoped = 0
    s = {
        "typo_le1": typo["typo_dist_le1"],
        "typo_le2": typo["typo_dist_le2"],
        "typo_contains_top": typo["typo_contains_top"],
        "typo_norm_collision": typo["typo_norm_collision"],
        "no_provenance": no_provenance,
        "no_author": no_author,
        "no_readme": int(not g("meta_has_readme")),
        "no_license": int(not g("meta_has_license")),
        "tiny": tiny,
        "scoped": scoped,
        "version_weird": int(g("meta_version_weird")),
        "hist_burst": hist["hist_burst"],
        "hist_first_seen": int(hist["hist_n_versions"] <= 1),
    }
    # candidate conjunctions (IOC-free, metadata only)
    s["C_typo1_noprov"] = int(s["typo_le1"] and s["no_provenance"])
    s["C_typo2_noprov_tiny"] = int(s["typo_le2"] and s["no_provenance"] and s["tiny"])
    s["C_contains_top_noprov_noreadme"] = int(s["typo_contains_top"] and s["no_provenance"] and s["no_readme"])
    s["C_scoped_noprov_noauthor"] = int(s["scoped"] and s["no_provenance"] and s["no_author"])
    s["C_noprov_noauthor_noreadme_tiny"] = int(s["no_provenance"] and s["no_author"] and s["no_readme"] and s["tiny"])
    s["C_burst_noprov"] = int(s["hist_burst"] and s["no_provenance"])
    s["C_any_typo_and_noprov"] = int((s["typo_le2"] or s["typo_contains_top"] or s["typo_norm_collision"]) and s["no_provenance"])
    return s


def load_population(db, label, items):
    rows = []
    for i, (path, eco, name) in enumerate(items, 1):
        try:
            _, feats = _extract.extract(path, eco)
        except Exception:
            continue
        if not feats or feats.get("meta_read_error"):
            continue
        typo = TYPO[eco].feats(name)
        hist = history(db, name, eco, None)
        rows.append({"name": name, "eco": eco, "sig": signals(feats, typo, hist, eco)})
        if i % 200 == 0:
            print(f"  {label}: {i}/{len(items)}", flush=True)
    return rows


def main():
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]

    # target: misses still ALLOW under the round-1 static tiers
    target = []
    for r in json.load(open("/tmp/miss_paths.json")):
        if not r.get("on_disk"):
            continue
        try:
            v = api.analyze(r["path"], ecosystem=r["ecosystem"], llm=False)["verdict"]
        except Exception:
            v = "ERR"
        if v == "ALLOW":
            target.append((r["path"], r["ecosystem"], r.get("real_name") or r["name"]))
    print(f"still-missed targets: {len(target)}", flush=True)

    benign = []
    for d in db.pyguard_threats.find({"detection_results.pyguard": 0, "local_path": {"$exists": True, "$ne": ""}},
                                     {"local_path": 1, "package_manager": 1, "package_name": 1, "_id": 0}).sort([("_id", -1)]).limit(6000):
        p = d["local_path"].replace("/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")
        if os.path.isfile(p):
            benign.append((p, d["package_manager"], d["package_name"]))
    random.shuffle(benign)
    benign = benign[:1200]
    print(f"benign sample: {len(benign)}", flush=True)

    T = load_population(db, "target", target)
    B = load_population(db, "benign", benign)
    keys = list(T[0]["sig"].keys()) if T else list(B[0]["sig"].keys())
    print(f"\n{'signal':36s}{'recall':>10}{'fp':>7}{'fp rate':>9}")
    out = {}
    for k in keys:
        r = sum(x["sig"][k] for x in T)
        f = sum(x["sig"][k] for x in B)
        out[k] = {"recall": r, "fp": f}
        print(f"{k:36s}{r:>5}/{len(T):<4}{f:>6}{f * 100 / max(len(B), 1):>8.2f}%")
    print("\ntargets by ecosystem:", Counter(x["eco"] for x in T))
    print("targets caught by ANY conjunction:", sum(1 for x in T if any(x["sig"][k] for k in keys if k.startswith("C_"))))
    json.dump({"targets": T, "benign_n": len(B), "signals": out}, open("/tmp/provenance_eval.json", "w"), indent=1)
    print("full data: /tmp/provenance_eval.json")


if __name__ == "__main__":
    main()
