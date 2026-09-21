#!/usr/bin/env python3
"""How much ground truth do we actually hold on disk for a tier-2 retrain?

The shipped LightGBM models were trained on ~12k malicious PyPI and ~6.4k malicious npm
versions plus tens of thousands of benign ones; that corpus is not on this host. Anything
we retrain has to come from retained archives, so before touching the model we count what
is really there, split by whether OSV independently lists the package (ground truth) or
only our own detector flagged it (circular).
"""
import os, re, sys
from collections import Counter, defaultdict
sys.path.insert(0, "/app/pkgguard")
from pymongo import MongoClient

HOST, LOCAL = "/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor"


def norm(n, pm):
    n = str(n or "").strip().lower()
    return re.sub(r"[-_.]+", "-", n) if pm == "pypi" else n


def main():
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 40000
    db = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))[
        os.getenv("MONGO_DATABASE", "intelliradar")]
    osv = defaultdict(set)
    for d in db.intelliradar_analysis.find({"source": "osv", "step": "verify"},
                                           {"result.Package Name": 1, "result.Package Manager": 1, "_id": 0}):
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm in ("pypi", "npm"):
            osv[pm].add(norm(r.get("Package Name"), pm))
    c = Counter()
    for t in db.pyguard_threats.find({"local_path": {"$exists": True, "$ne": ""}},
                                     {"local_path": 1, "package_manager": 1, "package_name": 1,
                                      "detection_results": 1, "_id": 0}).sort([("_id", -1)]).limit(limit):
        eco = t.get("package_manager")
        if eco not in ("pypi", "npm"):
            continue
        if not os.path.isfile((t.get("local_path") or "").replace(HOST, LOCAL)):
            continue
        flag = (t.get("detection_results") or {}).get("pyguard")
        listed = norm(t.get("package_name"), eco) in osv.get(eco, ())
        c[f"{eco}|{'osv' if listed else 'unlisted'}|flag={flag}"] += 1
        c["on_disk"] += 1
    for k, v in sorted(c.items(), key=lambda x: -x[1])[:18]:
        print(f"{v:8d}  {k}")


main()
