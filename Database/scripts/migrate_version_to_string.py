#!/usr/bin/env python3
"""
One-off migration: unify `updated_at_version` to STRING in skillguard_threats +
skillguard_details.

Why: the field is stored with mixed BSON types (int / long / string). MongoDB does
not equate int 123 with string "123", so the (id, updated_at_version) dedup key
fails to match skills we already have -> false re-ingestion. ClawHub versions are
semver strings ("1.0.0") that can't be numeric, so STRING is the only common type.

Dry-run by default (writes nothing). Pass --apply to perform the migration.

Ordering (apply): drop unique index (threats) -> resolve int/string collisions
(keep one survivor per group, delete losers + their detail docs) -> $toString all
numerics in both collections -> recreate unique index (final correctness gate).

Idempotent: re-running --apply is a no-op (filters skip already-converted docs;
collisions are already collapsed).
"""

import os
import sys
from pymongo import MongoClient, ASCENDING

MONGO = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
DBNAME = os.getenv("MONGO_DATABASE", "intelliradar")
APPLY = "--apply" in sys.argv

NUMERIC = ["int", "long", "double"]
STATUS_RANK = {"completed": 3, "running": 2, "skipped": 1, "pending": 0}

client = MongoClient(MONGO)
db = client[DBNAME]
threats = db.skillguard_threats
details = db.skillguard_details


def hist(coll):
    return list(coll.aggregate([
        {"$group": {"_id": {"$type": "$updated_at_version"}, "n": {"$sum": 1}}},
        {"$sort": {"n": -1}},
    ]))


def num_count(coll):
    return coll.count_documents({"updated_at_version": {"$type": NUMERIC}})


def collision_groups():
    """Groups sharing (id, str(version)) that have BOTH a numeric and a string twin."""
    return threats.aggregate([
        {"$match": {"updated_at_version": {"$ne": None}}},
        {"$project": {
            "id": 1, "sg_id": 1, "detection_status": 1, "detection_results": 1,
            "detection_flag": 1, "download_status": 1, "detected_at": 1, "updated_at": 1,
            "v_str": {"$toString": "$updated_at_version"},
            "is_num": {"$in": [{"$type": "$updated_at_version"}, NUMERIC]},
        }},
        {"$group": {
            "_id": {"id": "$id", "v": "$v_str"},
            "docs": {"$push": "$$ROOT"},
            "hasNum": {"$max": {"$cond": ["$is_num", 1, 0]}},
            "hasStr": {"$max": {"$cond": ["$is_num", 0, 1]}},
        }},
        {"$match": {"hasNum": 1, "hasStr": 1}},
    ], allowDiskUse=True)


def rank(doc):
    """Higher = keep. Deterministic total order (ends in _id tiebreak)."""
    dr = doc.get("detection_results")
    dr_size = len(dr) if isinstance(dr, dict) else (1 if dr else 0)
    return (
        STATUS_RANK.get(doc.get("detection_status"), -1),
        dr_size,
        1 if doc.get("detection_flag") is not None else 0,
        1 if doc.get("download_status") == "completed" else 0,
        str(doc.get("detected_at") or ""),
        str(doc.get("updated_at") or ""),
        str(doc["_id"]),
    )


def unique_index_name():
    for ix in threats.list_indexes():
        keys = list(ix["key"].items())
        if keys == [("id", 1), ("updated_at_version", 1)] and ix.get("unique"):
            return ix["name"]
    return None


def report():
    print("=" * 60)
    print("DRY-RUN REPORT" if not APPLY else "PRE-APPLY REPORT")
    print("=" * 60)
    for name, coll in [("skillguard_threats", threats), ("skillguard_details", details)]:
        print(f"\n[{name}] type histogram:")
        for h in hist(coll):
            print(f"    {h['_id']}: {h['n']}")
        print(f"    numeric(int/long/double) to convert: {num_count(coll)}")
    ms = threats.count_documents({"updated_at_version": {"$gt": 9999999999}})
    print(f"\n[threats] ms-level numeric (>10 digits, expect 247): {ms}")
    # collisions
    groups = list(collision_groups())
    total_losers = sum(len(g["docs"]) - 1 for g in groups)
    print(f"[threats] int<->string COLLISION groups (expect 6933): {len(groups)}")
    print(f"[threats] docs to DELETE as losers: {total_losers}")
    print("\n  sample (up to 10 groups) keep/delete decisions:")
    for g in groups[:10]:
        docs = g["docs"]
        survivor = max(docs, key=rank)
        keep = f"_id={survivor['_id']} status={survivor.get('detection_status')}"
        losers = [str(d["_id"]) for d in docs if d["_id"] != survivor["_id"]]
        print(f"    id={g['_id']['id'][:40]} v={g['_id']['v']}  KEEP[{keep}]  DEL{losers}")
    idx = unique_index_name()
    print(f"\n[threats] unique index: {idx}")
    return groups


def apply(groups):
    print("\n" + "=" * 60)
    print("APPLYING MIGRATION")
    print("=" * 60)
    # 1. drop unique index (safety valve; recreation is the final gate)
    idx = unique_index_name()
    if idx:
        threats.drop_index(idx)
        print(f"  dropped unique index: {idx}")
    else:
        print("  no unique index found (already dropped?)")

    # 2. resolve collisions
    loser_ids, loser_sgids = [], []
    for g in groups:
        docs = g["docs"]
        survivor = max(docs, key=rank)
        for d in docs:
            if d["_id"] != survivor["_id"]:
                loser_ids.append(d["_id"])
                if d.get("sg_id"):
                    loser_sgids.append(d["sg_id"])
    print(f"  collisions: {len(groups)} groups -> deleting {len(loser_ids)} loser threats")
    if loser_ids:
        # log losers to a file for rollback audit
        with open("/tmp/migration_losers.txt", "w") as f:
            for lid, sg in zip(loser_ids, loser_sgids + [None] * (len(loser_ids) - len(loser_sgids))):
                f.write(f"{lid}\t{sg}\n")
        r1 = threats.delete_many({"_id": {"$in": loser_ids}})
        print(f"    deleted {r1.deleted_count} loser threat docs (log: /tmp/migration_losers.txt)")
        if loser_sgids:
            r2 = details.delete_many({"sg_id": {"$in": loser_sgids}})
            print(f"    deleted {r2.deleted_count} orphaned detail docs (by loser sg_id)")

    # 3. convert numerics -> string (idempotent via $type filter)
    for name, coll in [("threats", threats), ("details", details)]:
        r = coll.update_many(
            {"updated_at_version": {"$type": NUMERIC}},
            [{"$set": {"updated_at_version": {"$toString": "$updated_at_version"}}}],
        )
        print(f"  {name}: converted {r.modified_count} numeric -> string")

    # 4. recreate unique index (E11000 here => a collision survived)
    threats.create_index([("id", ASCENDING), ("updated_at_version", ASCENDING)], unique=True)
    print("  recreated unique index on threats (id, updated_at_version)")


def verify():
    print("\n" + "=" * 60)
    print("VERIFICATION")
    print("=" * 60)
    ok = True
    for name, coll in [("threats", threats), ("details", details)]:
        n = coll.count_documents({"updated_at_version": {"$type": NUMERIC}})
        print(f"  {name}: numeric remaining = {n} (expect 0)")
        ok = ok and (n == 0)
        types = [h["_id"] for h in hist(coll)]
        print(f"  {name}: types now = {types}")
    # duplicate (id, version) in threats
    dups = list(threats.aggregate([
        {"$group": {"_id": {"id": "$id", "v": "$updated_at_version"}, "n": {"$sum": 1}}},
        {"$match": {"n": {"$gt": 1}}},
        {"$count": "dups"},
    ], allowDiskUse=True))
    d = dups[0]["dups"] if dups else 0
    print(f"  threats: duplicate (id,version) groups = {d} (expect 0)")
    print(f"  threats: unique index present = {unique_index_name() is not None}")
    print(f"\n  RESULT: {'PASS' if ok and d == 0 else 'FAIL'}")


if __name__ == "__main__":
    groups = report()
    if APPLY:
        apply(groups)
        verify()
    else:
        print("\n(DRY-RUN only — re-run with --apply to perform the migration)")
