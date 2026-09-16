"""OSV-referenced retention cleanup for downloaded PyPI/npm packages.

Why this exists
---------------
PkgMonitor downloads every new/updated package and runs detection. Our own tool
(pyguard) decides malicious/benign, but it has false positives AND false
negatives. OSV is a stronger reference, but OSV advisories LAG package
publication by days — so cross-referencing OSV at download time is useless (OSV
hasn't caught up yet).

Strategy (grace period + OSV backstop)
--------------------------------------
1. At detection time we now KEEP every archive (see crawler/utils/cleanup.py —
   detection only reclaims the re-extractable unzip tree). Nothing is deleted for
   a grace window, giving OSV time to catch up.
2. This job runs daily. For packages older than the grace window it decides:
       keep  = (our pyguard verdict != benign)      # preserve the prior policy
               OR (OSV lists this package as malicious)   # recover our misses
       remove = pyguard==benign AND not in OSV, older than grace
   Only files are ever removed; detection DB records are never touched
   (a `retention_state` field is stamped for audit).

OSV version semantics (per spec)
--------------------------------
OSV entries may or may not pin a version. If OSV gives a concrete version we keep
only matching versions; if OSV marks all versions (`*` / empty / missing) a bare
name match is enough to keep every version we have.
"""

import os
import re
import shutil
from datetime import datetime, timedelta

from pymongo import MongoClient
from loguru import logger

# Version tokens that mean "all versions affected" → name-only match is enough.
_ALL_VERSIONS = {"*", "", ">=0", ">= 0", "all", "any"}


def _mongo():
    client = MongoClient(os.getenv("MONGODB_URL", "mongodb://localhost:27017/"))
    db_name = os.getenv("MONGO_DATABASE") or os.getenv("DATABASE_NAME") or "intelliradar"
    return client, client[db_name]


def _norm_name(name: str, manager: str) -> str:
    """Normalize a package name for cross-registry matching.

    PyPI is case-insensitive and treats runs of - _ . as equivalent (PEP 503).
    npm is lowercase and keeps the @scope/name form as-is.
    """
    if not name:
        return ""
    name = name.strip()
    if manager == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()  # npm


def _versions_from_osv(v) -> set:
    """Return the set of version strings OSV pins, or {'*'} for all-versions."""
    if v is None:
        return {"*"}
    if not isinstance(v, list):
        v = [v]
    out = set()
    all_versions = False
    for item in v:
        s = str(item).strip()
        if s.lower() in _ALL_VERSIONS:
            all_versions = True
        elif s:
            out.add(s)
    if all_versions or not out:
        return {"*"}
    return out


def build_osv_index(db):
    """Build {manager: {norm_name: set(versions) | {'*'}}} from OSV analysis docs."""
    index = {"pypi": {}, "npm": {}}
    cur = db.intelliradar_analysis.find(
        {"source": "osv", "step": "verify"},
        {"result.Package Name": 1, "result.Package Manager": 1,
         "result.Package Version": 1, "_id": 0},
    )
    n = 0
    for d in cur:
        r = d.get("result") or {}
        pm = (r.get("Package Manager") or "").lower()
        if pm not in index:
            continue
        name = _norm_name(r.get("Package Name"), pm)
        if not name:
            continue
        vers = _versions_from_osv(r.get("Package Version"))
        slot = index[pm].setdefault(name, set())
        if "*" in slot:
            pass  # already all-versions; nothing tightens it
        elif "*" in vers:
            index[pm][name] = {"*"}
        else:
            slot |= vers
        n += 1
    logger.info(f"[osv-retention] OSV index: {len(index['pypi'])} pypi + "
                f"{len(index['npm'])} npm names ({n} advisories)")
    return index


def _version_candidates(version: str) -> set:
    """Candidate version strings for matching against OSV's concrete versions.

    Our `version` field is inconsistent: usually a clean "1.2.3", but ~3k pypi
    records store the whole artifact stem ("pkg_name-18.0.1.0.0-py3-none-any").
    Comparing that raw string against OSV's "18.0.1.0.0" never matches, which
    would delete an OSV-listed malicious version. Also try each dash-separated
    token that starts with a digit (the actual version inside such stems).
    """
    v = str(version or "").strip()
    cands = {v}
    if "-" in v:
        for tok in v.split("-"):
            if tok[:1].isdigit():
                cands.add(tok)
    if v[:1] == "v" and v[1:2].isdigit():
        cands.add(v[1:])
    cands.discard("")
    return cands


def osv_matches(index, manager: str, name: str, version: str) -> bool:
    """True if OSV lists (manager, name) with an all-versions marker or this version."""
    slot = index.get(manager, {}).get(_norm_name(name, manager))
    if slot is None:
        return False
    if "*" in slot:
        return True
    return bool(_version_candidates(version) & slot)


def _remove_archive(local_path: str) -> bool:
    """Remove the version dir holding the archive; prune the now-empty package dir.

    local_path is the container path of the archive file
    (…/<eco>/<bucket>/<pkg>/<version>/<file>). We remove the <version> dir and,
    if the parent <pkg> dir is left empty, remove that too.
    """
    if not local_path:
        return False
    version_dir = os.path.dirname(local_path)
    if not os.path.isdir(version_dir):
        return False
    try:
        shutil.rmtree(version_dir)
    except Exception as e:
        logger.error(f"[osv-retention] failed to remove {version_dir}: {e}")
        return False
    pkg_dir = os.path.dirname(version_dir)
    try:
        os.rmdir(pkg_dir)  # only succeeds if empty
    except OSError:
        pass
    return True


def run_cleanup(grace_days: int = 10, dry_run: bool = True, keep_only_malicious: bool = True):
    """Apply the grace + OSV retention policy once.

    Args:
        grace_days: only packages older than this (by created_at) are considered.
        dry_run: when True, log what would happen but delete nothing.
        keep_only_malicious: keep only archives pyguard flagged malicious (or OSV lists);
            False restores the legacy "keep anything not explicitly benign" rule.

    Returns a stats dict.
    """
    client, db = _mongo()
    try:
        index = build_osv_index(db)
        cutoff = (datetime.utcnow() - timedelta(days=grace_days)).isoformat()
        logger.info(f"[osv-retention] grace={grace_days}d cutoff(created_at)<{cutoff} "
                    f"dry_run={dry_run} keep_only_malicious={keep_only_malicious}")

        q = {
            "created_at": {"$lt": cutoff},
            "local_path": {"$exists": True, "$nin": ["", None]},
            "package_manager": {"$in": ["pypi", "npm"]},
        }
        proj = {"package_name": 1, "version": 1, "package_manager": 1,
                "local_path": 1, "detection_results.pyguard": 1}

        stats = {"scanned": 0, "kept_pyguard": 0, "kept_osv": 0,
                 "removed": 0, "already_gone": 0}

        for p in db.pyguard_threats.find(q, proj):
            stats["scanned"] += 1
            pm = (p.get("package_manager") or "").lower()
            name = p.get("package_name") or ""
            version = p.get("version") or ""
            local_path = p.get("local_path") or ""
            pyguard_flag = (p.get("detection_results") or {}).get("pyguard")

            # Retention rule (2026-09-15): keep an archive ONLY when our own analyst flagged
            # it malicious (pyguard flag 1) or OSV lists it. Benign (0), timeout (2), error (3)
            # and records with no pyguard verdict at all are disposable — the package can be
            # re-downloaded from the registry. The previous rule kept every non-benign AND
            # every verdict-less record (~34k archives), which filled the disk.
            # --legacy-keep / keep_only_malicious=False restores the old rule.
            if keep_only_malicious:
                keep_pyguard = pyguard_flag == 1
            else:
                keep_pyguard = pyguard_flag is None or pyguard_flag != 0
            keep_osv = osv_matches(index, pm, name, version)

            if keep_pyguard or keep_osv:
                reason = "pyguard" if keep_pyguard else "osv"
                if keep_pyguard:
                    stats["kept_pyguard"] += 1
                else:
                    stats["kept_osv"] += 1
                if not dry_run:
                    db.pyguard_threats.update_one(
                        {"_id": p["_id"]},
                        {"$set": {"retention_state": "kept",
                                  "retention_reason": reason,
                                  "retention_checked_at": datetime.utcnow().isoformat()}},
                    )
                continue

            # remove: benign by our tool AND not referenced by OSV, past grace
            if not os.path.isdir(os.path.dirname(local_path)):
                stats["already_gone"] += 1
                if not dry_run:
                    db.pyguard_threats.update_one(
                        {"_id": p["_id"]},
                        {"$set": {"retention_state": "removed",
                                  "retention_reason": "benign_no_osv",
                                  "retention_checked_at": datetime.utcnow().isoformat()}},
                    )
                continue

            if dry_run:
                stats["removed"] += 1
                if stats["removed"] <= 10:
                    logger.info(f"[osv-retention][DRY] would remove {pm} {name} {version}")
            else:
                if _remove_archive(local_path):
                    stats["removed"] += 1
                    db.pyguard_threats.update_one(
                        {"_id": p["_id"]},
                        {"$set": {"retention_state": "removed",
                                  "retention_reason": "benign_no_osv",
                                  "retention_checked_at": datetime.utcnow().isoformat()}},
                    )

        logger.info(f"[osv-retention] done: {stats}")
        return stats
    finally:
        client.close()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="OSV-referenced retention cleanup")
    ap.add_argument("--grace-days", type=int, default=10)
    ap.add_argument("--apply", action="store_true", help="actually delete (default is dry-run)")
    ap.add_argument("--legacy-keep", action="store_true",
                    help="keep every non-benign/verdict-less archive (pre-2026-09-15 rule)")
    args = ap.parse_args()
    result = run_cleanup(grace_days=args.grace_days, dry_run=not args.apply,
                         keep_only_malicious=not args.legacy_keep)
    print(result)
