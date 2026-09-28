#!/usr/bin/env python3
"""One-off (idempotent) migration of intelliradar_threat to the 13 canonical ecosystems.

The merger now only admits the 13 ecosystems of prompts/EntityRules/entity-1 and rows
that name a package (analysis/ecosystem.py). This script brings the existing table
in line:

  1. every package with verify records is rebuilt under its canonical key
     (pip::x / PyPI::x / pypi::x -> pypi::x). The doc that already carries the
     canonical spelling (else the oldest) is kept and updated in place with its id,
     created_at and last_updated preserved; the other spellings are deleted.
  2. docs without verify records (legacy 2025-09 import): renamed in place when the
     ecosystem and name are valid, deleted otherwise.
  3. docs whose ecosystem is outside the 13 (unknown, N/A, firefox, GitHub, Docker,
     Linux distros, ...) or whose name is a CVE/GHSA id / not a package are deleted.

Back the collection up first. Run inside the IntelliRadar container:

    python3 normalize_threat_ecosystems.py --dry     # counts + samples only
    python3 normalize_threat_ecosystems.py
"""
import sys, time
from collections import Counter, defaultdict
sys.path.insert(0, "/app/intelliradar")
from database.mongodb_manager import MongoDBStorageManager
from analysis.intelligence_merger import IntelligenceMerger
from analysis.ecosystem import canonical_ecosystem, is_package_name
from remerge_verify_records import keys_for, _merge_chunk, CHUNK


def main():
    dry = "--dry" in sys.argv
    db = MongoDBStorageManager()
    merger = IntelligenceMerger(db)
    col, threat = db.db.intelliradar_analysis, db.db.intelliradar_threat
    curated = merger.high_confidence_sources
    stats, samples = Counter(), defaultdict(list)
    deleted_curated = Counter()

    def mark_delete(kind, d):
        to_delete.append(d["_id"])
        stats[kind] += 1
        srcs = {s.get("data_source") for s in (d.get("credit") or {}).get("sources") or []}
        for s in srcs & curated:
            deleted_curated[(kind, s)] += 1
            if len(samples[f"{kind}+{s}"]) < 6:
                samples[f"{kind}+{s}"].append(f"{d.get('package_manager')}::{d.get('package_name')}")
        if len(samples[kind]) < 8:
            samples[kind].append(f"{d.get('package_manager')}::{d.get('package_name')}")

    # index the table by canonical key
    idx, invalid_pm = defaultdict(list), []
    for d in threat.find({}, {"package_name": 1, "package_manager": 1, "id": 1, "metadata": 1,
                              "credit.collected_at": 1, "credit.sources.data_source": 1}):
        c = canonical_ecosystem(d.get("package_manager"))
        if c and isinstance(d.get("package_name"), str):
            idx[(c, d["package_name"].strip())].append(d)
        else:
            invalid_pm.append(d)
    print(f"threat docs: {sum(map(len, idx.values())) + len(invalid_pm)}  canonical keys: {len(idx)}  "
          f"outside the 13 ecosystems: {len(invalid_pm)}", flush=True)

    def keeper_of(cands, pm):
        exact = [d for d in cands if d.get("package_manager") == pm]
        return min(exact or cands,
                   key=lambda d: str((d.get("metadata") or {}).get("created_at") or "~"))

    to_delete = []
    for d in invalid_pm:
        mark_delete("delete_ecosystem", d)

    # 1. rebuild every package that has verify records
    keys = sorted(keys_for(merger, col.find({"step": "verify"})))
    print(f"packages with verify records (canonical): {len(keys)}", flush=True)
    touched, t0 = set(), time.time()
    for i in range(0, len(keys), CHUNK):
        for m in _merge_chunk(merger, col, set(keys[i:i + CHUNK]), stats):
            k = (m["package_manager"], m["package_name"])
            touched.add(k)
            cands = idx.get(k, [])
            if not cands:
                stats["insert"] += 1
                if not dry:
                    merger.save_merged_results([m])
                continue
            keep = keeper_of(cands, k[0])
            if keep.get("package_manager") != k[0]:
                stats["rename"] += 1
            for d in cands:
                if d is not keep:
                    mark_delete("delete_duplicate_spelling", d)
            om = keep.get("metadata") or {}
            m["id"] = keep.get("id") or m["id"]
            m["metadata"]["created_at"] = om.get("created_at", "")
            m["metadata"]["last_updated"] = om.get("last_updated", "")
            m["credit"]["collected_at"] = (keep.get("credit") or {}).get("collected_at", "")
            m.pop("_id", None)
            stats["rebuild"] += 1
            if not dry:
                threat.update_one({"_id": keep["_id"]}, {"$set": m})
        print(f"  {min(i + CHUNK, len(keys))}/{len(keys)} rebuilt, {int(time.time() - t0)}s", flush=True)

    # 2./3. docs no verify record maps to
    for k, cands in idx.items():
        if k in touched:
            continue
        srcs = {s.get("data_source") for d in cands for s in (d.get("credit") or {}).get("sources") or []}
        if not is_package_name(k[1], k[0], curated=bool(srcs & curated)):
            for d in cands:
                mark_delete("delete_not_a_package", d)
            continue
        keep = keeper_of(cands, k[0])
        for d in cands:
            if d is not keep:
                mark_delete("delete_duplicate_spelling", d)
        if keep.get("package_manager") != k[0]:
            stats["rename_legacy"] += 1
            if not dry:
                threat.update_one({"_id": keep["_id"]}, {"$set": {"package_manager": k[0]}})
        else:
            stats["legacy_unchanged"] += 1

    if not dry:
        for i in range(0, len(to_delete), 5000):
            stats["deleted"] += threat.delete_many({"_id": {"$in": to_delete[i:i + 5000]}}).deleted_count
    print(f"stats: {dict(stats)}")
    print(f"to delete: {len(to_delete)}  (of which carrying a curated source: {dict(deleted_curated)})")
    for kind, ex in samples.items():
        print(f"  {kind}: {' | '.join(ex)}")
    if dry:
        print("(dry run, nothing written)")
    else:
        print(f"threat docs now: {threat.count_documents({})}")
        print("ecosystems:", {x['_id']: x['n'] for x in threat.aggregate(
            [{"$group": {"_id": "$package_manager", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}])})
        print("levels:", {x['_id']: x['n'] for x in threat.aggregate(
            [{"$group": {"_id": "$metadata.confidence_level", "n": {"$sum": 1}}}])})


if __name__ == "__main__":
    main()
