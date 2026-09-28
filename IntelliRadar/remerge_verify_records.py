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

  --source NAME          rebuild every package that has verify records from NAME, KEEPING each
                         threat doc's id / created_at / last_updated. For corrections of
                         existing data (e.g. the 2026-09-28 OSV dedup that removed 866k
                         duplicate osv rows whose copies inflated credit entries and the
                         record-count part of the confidence score). Keeping last_updated
                         means the front page "latest threats" order and the merger
                         watermark are untouched. --dry simulates and prints the diff.

All are idempotent; add --dry to only count.

    python3 remerge_verify_records.py --missing-created-at [--dry]
    python3 remerge_verify_records.py --since 2026-09-10T04:20:00 [--dry]
    python3 remerge_verify_records.py --source osv [--dry]
    python3 remerge_verify_records.py --source all [--dry]   # every package (formula changes)
"""
import sys, time
from collections import Counter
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


CHUNK = 5000


def _merge_chunk(merger, col, chunk, stats):
    """merge_keys for a chunk; on failure isolate the offending packages one by one."""
    try:
        return merge_keys(merger, col, chunk)
    except Exception:
        out = []
        for k in chunk:
            try:
                out.extend(merge_keys(merger, col, {k}))
            except Exception as e:
                stats["errors"] += 1
                print(f"  ! {k}: {e}", flush=True)
        return out


def remerge_source(merger, col, threat, source, dry):
    query = {"step": "verify"} if source == "all" else {"step": "verify", "source": source}
    keys = sorted(keys_for(merger, col.find(query)))
    print(f"source={source}: {len(keys)} packages{' (dry run)' if dry else ''}", flush=True)
    stats, lvl_before, lvl_after = Counter(), Counter(), Counter()
    t0 = time.time()
    for i in range(0, len(keys), CHUNK):
        for m in _merge_chunk(merger, col, set(keys[i:i + CHUNK]), stats):
            old = threat.find_one({"package_name": m["package_name"],
                                   "package_manager": m["package_manager"]})
            if old is None:
                stats["absent"] += 1
                if not dry:
                    merger.save_merged_results([m])  # genuinely missing: normal insert path
                continue
            om = old.get("metadata") or {}
            lvl_before[om.get("confidence_level")] += 1
            lvl_after[m["metadata"]["confidence_level"]] += 1
            stats["credit_before"] += len((old.get("credit") or {}).get("sources") or [])
            stats["credit_after"] += len(m["credit"]["sources"])
            if sorted(map(str, old.get("package_versions") or [])) != sorted(map(str, m["package_versions"])):
                stats["versions_changed"] += 1
            # a correction, not new intel: keep identity and timestamps
            m["id"] = old.get("id") or m["id"]
            m["metadata"]["created_at"] = om.get("created_at", "")
            m["metadata"]["last_updated"] = om.get("last_updated", "")
            m["credit"]["collected_at"] = (old.get("credit") or {}).get("collected_at", "")
            m.pop("_id", None)
            if not dry:
                threat.update_one({"_id": old["_id"]}, {"$set": m})
            stats["updated" if not dry else "would_update"] += 1
        print(f"  {min(i + CHUNK, len(keys))}/{len(keys)} packages, {int(time.time() - t0)}s", flush=True)
    print(f"stats: {dict(stats)}", flush=True)
    print(f"confidence before: {dict(lvl_before)}", flush=True)
    print(f"confidence after:  {dict(lvl_after)}", flush=True)


def main():
    dry = "--dry" in sys.argv
    db = MongoDBStorageManager()
    merger = IntelligenceMerger(db)
    col = db.db.intelliradar_analysis
    threat = db.db.intelliradar_threat

    if "--source" in sys.argv:
        remerge_source(merger, col, threat, sys.argv[sys.argv.index("--source") + 1], dry)
        return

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
