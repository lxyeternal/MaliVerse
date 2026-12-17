"""Repair pyguard_threats rows whose `version` holds a file name (NTU review 6.1).

Rows written Oct-Nov 2025 by an old PyPI collector stored e.g.
``odoo_addon_account_oss_report-18.0.1.0.0-py3-none-any`` as the version.
The real version is recovered with ``packaging`` (wheel name first, then sdist)
and kept only when the parsed project name matches the row's package_name.
The original value is preserved in ``raw_version``; unparseable rows are left
unchanged and listed. Usage: python fix_filename_versions.py [--apply]
"""
import os, sys
from pymongo import MongoClient, UpdateOne
from packaging.utils import parse_wheel_filename, parse_sdist_filename, canonicalize_name

QUERY = {"package_manager": "pypi", "version_source": {"$ne": "parsed_filename"},
         "version": {"$regex": r"-(py[0-9.]*|cp[0-9]+)-[^-]+-[^-]+$|^[A-Za-z0-9_.]+-[0-9]"}}


def recover(name, raw):
    for parse, suffix in ((parse_wheel_filename, ".whl"), (parse_sdist_filename, ".tar.gz")):
        try:
            res = parse(raw + suffix)
        except Exception:
            continue
        if canonicalize_name(res[0]) == canonicalize_name(name):
            return str(res[1])
    try:  # "0.1.0-py3-none-any": version + wheel tags, no project name
        return str(parse_wheel_filename(f"{name.replace('-', '_')}-{raw}.whl")[1])
    except Exception:
        return None


def main(apply):
    db = MongoClient(os.environ.get("MONGODB_URL", "mongodb://mongodb:27017"))[
        os.environ.get("MONGO_DATABASE", "intelliradar")]
    ops, bad = [], []
    for row in db.pyguard_threats.find(QUERY, {"_id": 1, "id": 1, "package_name": 1, "version": 1}):
        v = recover(row["package_name"], row["version"])
        if v is None:
            bad.append((row["id"], row["package_name"], row["version"]))
            continue
        ops.append(UpdateOne({"_id": row["_id"]},
                             {"$set": {"version": v, "raw_version": row["version"],
                                       "version_source": "parsed_filename"}}))
        if len(ops) <= 5:
            print(f"  {row['package_name']}: {row['version']} -> {v}")
    print(f"recoverable {len(ops)}, unparseable {len(bad)}")
    for b in bad[:20]:
        print("  left as is:", *b)
    if not apply:
        return
    from pymongo.errors import DuplicateKeyError
    fixed = dup = details = 0
    for op in ops:
        new = op._doc["$set"]
        row = db.pyguard_threats.find_one(op._filter, {"id": 1, "package_name": 1})
        try:
            db.pyguard_threats.update_one(op._filter, op._doc)
            fixed += 1
        except DuplicateKeyError:
            # the same package+version was detected again later under the right
            # version: keep this row's value, point at the correct row
            other = db.pyguard_threats.find_one(
                {"package_name": row["package_name"], "version": new["version"],
                 "package_manager": "pypi"}, {"id": 1})
            db.pyguard_threats.update_one(op._filter, {"$set": {
                "raw_version": new["raw_version"], "parsed_version": new["version"],
                "version_source": "parsed_filename", "duplicate_of": other and other["id"]}})
            dup += 1
            continue
        details += db.pyguard_details.update_many(
            {"package_name": row["package_name"], "version": new["raw_version"]},
            {"$set": {"version": new["version"], "raw_version": new["raw_version"]}}).modified_count
    print(f"rows fixed {fixed}, duplicates marked {dup}, detail rows fixed {details}")

if __name__ == "__main__":
    main("--apply" in sys.argv)
