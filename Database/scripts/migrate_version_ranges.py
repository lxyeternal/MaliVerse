"""Backfill structured version_ranges on intelliradar_threat and clean stale noise.

Threat versions were stored as free-form strings, so range expressions never
matched (1.21.3 vs "<=1.21.8") and a 2025-09 merge bug left CVE ids sitting in
package_versions. This recomputes both fields through version_spec:

  package_versions -> cleaned display strings (CVE ids / prose dropped)
  version_ranges   -> structured {introduced, last_affected} for semantic matching

UPDATES existing documents only — never inserts.

  python3 migrate_version_ranges.py            # dry-run summary
  python3 migrate_version_ranges.py --apply    # write
  env: LIMIT=n
"""
import os
import sys

sys.path.insert(0, "/app/backend")          # container layout
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "Backend"))

from pymongo import MongoClient, UpdateOne

try:
    from api.version_spec import parse_specs
except ImportError:
    from version_spec import parse_specs

APPLY = "--apply" in sys.argv
LIMIT = int(os.getenv("LIMIT", "0"))
BATCH = 500

client = MongoClient(os.getenv("MONGODB_URL", "mongodb://mongodb:27017/"))
threats = client[os.getenv("MONGO_DATABASE", "intelliradar")]["intelliradar_threat"]

query = {"package_versions": {"$exists": True}}
cursor = threats.find(query, {"_id": 1, "package_name": 1, "package_versions": 1})
if LIMIT:
    cursor = cursor.limit(LIMIT)

stats = {"scanned": 0, "changed": 0, "dropped_tokens": 0, "emptied": 0, "ranged": 0}
samples = []
ops = []

for doc in cursor:
    stats["scanned"] += 1
    raw = doc.get("package_versions") or []
    spec = parse_specs(raw)

    new_versions = spec["versions"]
    new_ranges = spec["ranges"]
    if spec["dropped"]:
        stats["dropped_tokens"] += len(spec["dropped"])
    if new_ranges:
        stats["ranged"] += 1
    if not new_versions and raw:
        stats["emptied"] += 1

    changed = (list(raw) != new_versions)
    if changed or new_ranges:
        stats["changed"] += 1
        if len(samples) < 8 and (spec["dropped"] or changed):
            samples.append((doc.get("package_name"), list(raw)[:6], new_versions[:6],
                            spec["dropped"][:3]))
        ops.append(UpdateOne(
            {"_id": doc["_id"]},
            {"$set": {"package_versions": new_versions, "version_ranges": new_ranges}},
        ))

    if APPLY and len(ops) >= BATCH:
        threats.bulk_write(ops, ordered=False)
        ops = []
        if stats["scanned"] % 20000 == 0:
            print(f"  进度 {stats['scanned']} 条...", flush=True)

if APPLY and ops:
    threats.bulk_write(ops, ordered=False)

print(f"扫描: {stats['scanned']}")
print(f"需要更新: {stats['changed']}")
print(f"丢弃的非版本 token(CVE/散文): {stats['dropped_tokens']}")
print(f"生成了结构化区间的记录: {stats['ranged']}")
print(f"清洗后版本为空的记录: {stats['emptied']}")
print("\n样本:")
for name, before, after, dropped in samples:
    print(f"  {name}")
    print(f"    before: {before}")
    print(f"    after : {after}")
    if dropped:
        print(f"    dropped: {dropped}")
print("\n" + ("已写入数据库" if APPLY else "[DRY-RUN] 未修改任何数据,加 --apply 才写入"))
