#!/usr/bin/env python3
"""Targeted re-aggregation of intelliradar_threat through the normal merger code path
(_merge_single_package + save_merged_results => existing ids / created_at preserved).

The scheduled merger is incremental: it only re-aggregates packages whose verify records
have `created_at` > max(threat.metadata.last_updated). Two situations leave records
behind and need this script:

  --missing-created-at   verify records saved without `created_at` (aikido used to; fixed
                         2026-09-10). Sets created_at := analyzed_at (fallback: timestamp)
                         and re-merges the affected packages.
  --since ISO            verify records created after ISO (UTC). Use after running an
                         out-of-band writer (backfill_pending_links.py, retry scripts)
                         concurrently with the scheduled merger: records written between
                         the merger's fetch and its save fall below the new watermark and
                         are otherwise never re-selected.

Both are idempotent; add --dry to only count.

    python3 remerge_verify_records.py --missing-created-at [--dry]
    python3 remerge_verify_records.py --since 2026-09-10T04:20:00 [--dry]
"""
import sys, time
from datetime import datetime
sys.path.insert(0, "/app/intelliradar")
from database.mongodb_manager import MongoDBStorageManager
from analysis.intelligence_merger import IntelligenceMerger
from analysis.version_spec import parse_specs

MAX_PASSES = 4


def keys_for(merger, docs):
    return set(merger._group_by_package(merger._split_and_normalize_data(docs)).keys())


def fetch_for_keys(col, keys):
    names = sorted({k.split("::", 1)[1] for k in keys})
    docs = []
    for i in range(0, len(names), 2000):
        docs.extend(col.find({"step": "verify", "result.Package Name": {"$in": names[i:i + 2000]}}))
    return docs


def merge_keys(merger, col, keys):
    grouped = merger._group_by_package(merger._split_and_normalize_data(fetch_for_keys(col, keys)))
    out = []
    for k in keys:
        pd = grouped.get(k)
        if not pd:
            continue
        m = merger._merge_single_package(k, pd)
        spec = parse_specs(m.get("package_versions", []))
        m["package_versions"] = spec["versions"]
        m["version_ranges"] = spec["ranges"]
        out.append(merger._deduplicate_data(m))
    return out


def main():
    dry = "--dry" in sys.argv
    db = MongoDBStorageManager()
    merger = IntelligenceMerger(db)
    col = db.db.intelliradar_analysis
    threat = db.db.intelliradar_threat

    since = None
    if "--since" in sys.argv:
        since = datetime.fromisoformat(sys.argv[sys.argv.index("--since") + 1].replace("Z", ""))
    missing_mode = "--missing-created-at" in sys.argv
    if not since and not missing_mode:
        print(__doc__)
        return
    docs = []
    if missing_mode:
        docs += list(col.find({"step": "verify", "created_at": {"$exists": False}}))
    if since:
        docs += list(col.find({"step": "verify", "created_at": {"$gt": since}}))
    keys = keys_for(merger, docs)
    before = sum(1 for k in keys if not threat.find_one(
        {"package_manager": k.split("::", 1)[0], "package_name": k.split("::", 1)[1]}, {"_id": 1}))
    print(f"records without created_at: {len(docs)}  affected packages: {len(keys)}  "
          f"of which absent from threat table: {before}", flush=True)
    if dry:
        return

    fixed = 0
    for d in docs:
        if "created_at" in d:
            continue
        ca = d.get("analyzed_at")
        if not isinstance(ca, datetime):
            try:
                ca = datetime.strptime(d["timestamp"][:15], "%Y%m%d_%H%M%S")
            except Exception:
                ca = datetime.utcnow()
        col.update_one({"_id": d["_id"]}, {"$set": {"created_at": ca}})
        fixed += 1
    print(f"created_at backfilled on {fixed} records", flush=True)

    total_saved = 0
    for p in range(1, MAX_PASSES + 1):
        if not keys:
            break
        t1 = datetime.utcnow()
        t0 = time.time()
        results = merge_keys(merger, col, keys)
        saved = merger.save_merged_results(results)
        total_saved += saved
        print(f"pass {p}: {len(keys)} packages -> saved {saved} in {int(time.time() - t0)}s", flush=True)
        late = list(col.find({"step": "verify", "created_at": {"$gt": t1}}))
        keys = keys_for(merger, late)
        if keys:
            print(f"  {len(late)} records arrived during the pass -> {len(keys)} packages to redo", flush=True)

    print(f"done: saved {total_saved}; threat docs now {threat.count_documents({})}", flush=True)


if __name__ == "__main__":
    main()
