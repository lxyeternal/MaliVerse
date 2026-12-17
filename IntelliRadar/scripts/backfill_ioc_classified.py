"""Add `ioc_classified` to threat docs merged before it existed (NTU review 6.4).

Leaves `indicators_of_compromise` and every timestamp untouched, so the
merger watermark and the front page order do not move. Idempotent.
Run inside the IntelliRadar container: python scripts/backfill_ioc_classified.py
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from pymongo import MongoClient, UpdateOne
from analysis.ioc import classify_all

db = MongoClient(os.environ.get("MONGODB_URL", "mongodb://mongodb:27017"))[
    os.environ.get("MONGO_DATABASE", "intelliradar")]
ops, counts = [], {}
for d in db.intelliradar_threat.find({"indicators_of_compromise.0": {"$exists": True}},
                                     {"indicators_of_compromise": 1}):
    c = classify_all(d["indicators_of_compromise"])
    for e in c:
        counts[(e["type"], e["role"])] = counts.get((e["type"], e["role"]), 0) + 1
    ops.append(UpdateOne({"_id": d["_id"]}, {"$set": {"ioc_classified": c}}))
if ops:
    r = db.intelliradar_threat.bulk_write(ops, ordered=False)
    print("docs updated", r.modified_count, "of", len(ops))
for k, n in sorted(counts.items(), key=lambda x: -x[1]):
    print(f"  {k[0]:10} {k[1]:15} {n}")
