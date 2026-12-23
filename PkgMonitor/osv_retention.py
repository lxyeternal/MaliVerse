"""Daily retention cleanup for downloaded PyPI/npm packages.

PkgMonitor keeps the archive of every package it scans; this job removes the ones
that nothing calls malicious. Same rule as the manual Resources/osv-purge/run_purge.sh:

    remove = older than grace_days
             AND guarddog did not judge it malicious (benign, timeout or error)
             AND pyguard did not judge it malicious
             AND at least one of the two judged it benign (both failed = never scanned: kept)
             AND the LATEST OSV data does not list it

OSV means github.com/ossf/malicious-packages, fetched at the start of every run and
compared with the branch head on GitHub. If that fails, nothing is deleted. Withdrawn
advisories count as listed: keep more, never less.

Only files are removed; detection records stay and get retention_state="removed".

OSV version semantics: an advisory with only concrete versions matches those; one with
a version range, without versions or with "*" matches every version of the package.
"""

import json
import os
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timedelta

from pymongo import MongoClient
from loguru import logger

OSV_URL = os.getenv("OSV_REPO_URL", "https://github.com/ossf/malicious-packages.git")
OSV_DIR = os.getenv("OSV_REPO_DIR", "/app/pkgmonitor/packages/.osv-malicious-packages")
OSV_REF = "refs/remotes/origin/main"
# Only records this recent are read (index package_manager + detection_time): earlier
# runs dealt with older ones, and reading all 2.7M records takes hours on a busy disk.
LOOKBACK_DAYS = 30
# guarddog results whose archives may go: benign, timeout, error. 1 (malicious) is kept.
REMOVABLE_GUARDDOG = [0, 2, 3]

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


def _git(*args, timeout=1800) -> str:
    done = subprocess.run(["git", "-C", OSV_DIR, *args], capture_output=True, text=True, timeout=timeout)
    if done.returncode:
        raise RuntimeError(f"git {args[0]} failed: {done.stderr.strip()[-300:]}")
    return done.stdout


def fetch_latest_osv() -> str:
    """Fetch the newest OSV commit and return it. Raises unless it is GitHub's branch head."""
    if not os.path.isdir(os.path.join(OSV_DIR, ".git")):
        os.makedirs(OSV_DIR, exist_ok=True)
        _git("init", "-q")
    for attempt in range(3):                      # the branch can move between the two calls
        _git("fetch", "-q", "--depth", "1", OSV_URL, f"+refs/heads/main:{OSV_REF}")
        commit = _git("rev-parse", OSV_REF).strip()
        if _git("ls-remote", OSV_URL, "refs/heads/main", timeout=120).split()[:1] == [commit]:
            return commit
    raise RuntimeError("fetched OSV commit is not the head of main on GitHub")


def build_osv_index(commit: str):
    """{manager: {norm_name: set(versions) | {'*'}}} from the advisories at an OSV commit.

    Read from git's object store: checking out ~240k small files takes hours on a busy disk.
    """
    roots = [f"osv/{state}/{eco}" for state in ("malicious", "withdrawn") for eco in ("npm", "pypi")]
    blobs = []
    for line in _git("ls-tree", "-r", commit, "--", *roots).splitlines():
        meta, path = line.split("\t", 1)
        if path.endswith(".json"):
            blobs.append(meta.split()[2])
    index = {"pypi": {}, "npm": {}}
    with subprocess.Popen(["git", "-C", OSV_DIR, "cat-file", "--batch"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as cat:
        for sha in blobs:
            cat.stdin.write(sha.encode() + b"\n")
            cat.stdin.flush()
            header = cat.stdout.readline().split()
            if len(header) != 3:
                raise RuntimeError(f"cannot read OSV object {sha}: {header}")
            body = cat.stdout.read(int(header[2]))
            cat.stdout.read(1)                    # trailing newline
            for affected in json.loads(body).get("affected") or []:
                package = affected.get("package") or {}
                manager = (package.get("ecosystem") or "").lower()
                name = _norm_name(package.get("name"), manager)
                if manager not in index or not name:
                    continue
                # A version is affected when it is listed OR inside a range, and most ranges are
                # "introduced: 0" (all versions). Any range keeps the whole package.
                ranged = any(r.get("type") in ("SEMVER", "ECOSYSTEM") for r in affected.get("ranges") or [])
                versions = {"*"} if ranged else _versions_from_osv(affected.get("versions"))
                known = index[manager].setdefault(name, set())
                index[manager][name] = {"*"} if "*" in known | versions else known | versions
        cat.stdin.close()
    if not index["npm"] or not index["pypi"]:
        raise RuntimeError(f"no npm or PyPI advisories in OSV commit {commit}")
    logger.info(f"[osv-retention] OSV {commit[:12]}: {len(index['pypi'])} pypi + {len(index['npm'])} npm names "
                f"({len(blobs)} advisories)")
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


def run_cleanup(grace_days: int = 2, dry_run: bool = True):
    """Apply the retention rule (see the module docstring) once. Returns a stats dict."""
    client, db = _mongo()
    try:
        index = build_osv_index(fetch_latest_osv())
        now = datetime.utcnow()
        cutoff = (now - timedelta(days=grace_days)).isoformat()
        logger.info(f"[osv-retention] grace={grace_days}d cutoff(created_at)<{cutoff} dry_run={dry_run}")
        query = {
            "package_manager": {"$in": ["pypi", "npm"]},
            "detection_time": {"$gte": (now - timedelta(days=LOOKBACK_DAYS)).isoformat()},
            "created_at": {"$lt": cutoff},
            "local_path": {"$exists": True, "$nin": ["", None]},
            "retention_state": {"$ne": "removed"},
            "detection_results.guarddog": {"$in": REMOVABLE_GUARDDOG},
        }
        fields = {"package_name": 1, "version": 1, "package_manager": 1,
                  "local_path": 1, "unzip_path": 1, "detection_results.pyguard": 1,
                  "detection_results.guarddog": 1}
        # Loaded first: a server-side cursor expires during long deletes.
        records = list(db.pyguard_threats.find(query, fields).hint(
            [("package_manager", 1), ("detection_time", -1)]))

        stats, removed = Counter(scanned=len(records)), []
        for p in records:
            package = (p["package_manager"], p.get("package_name") or "", p.get("version") or "")
            verdicts = p["detection_results"]
            if verdicts.get("pyguard") == 1:
                stats["kept_pyguard"] += 1
                continue
            if verdicts["guarddog"] != 0 and verdicts.get("pyguard") != 0:
                stats["kept_unscanned"] += 1
                continue
            if osv_matches(index, *package):
                stats["kept_osv"] += 1
                continue
            archive, unzip = p["local_path"], p.get("unzip_path") or ""
            has_archive, has_unzip = os.path.isdir(os.path.dirname(archive)), bool(unzip) and os.path.isdir(unzip)
            if not has_archive and not has_unzip:
                stats["already_gone"] += 1
                continue
            if dry_run:
                stats["would_remove"] += 1
                continue
            if has_unzip:
                shutil.rmtree(unzip, ignore_errors=True)
            if has_archive and not _remove_archive(archive):
                stats["failed"] += 1
                continue
            stats["removed"] += 1
            removed.append(package)
            benign = verdicts["guarddog"] == 0
            db.pyguard_threats.update_one({"_id": p["_id"]}, {"$set": {
                "retention_state": "removed",
                "retention_reason": "guarddog_benign_no_osv" if benign else "guarddog_no_verdict_no_osv",
                "retention_checked_at": datetime.utcnow().isoformat()}})

        # OSV may have listed something while files were being deleted: say so.
        if removed:
            try:
                index = build_osv_index(fetch_latest_osv())
                late = [f"{m}:{n}@{v}" for m, n, v in removed if osv_matches(index, m, n, v)]
                stats["listed_after_removal"] = len(late)
                if late:
                    logger.warning(f"[osv-retention] listed by OSV only after removal: {late[:50]}")
            except Exception as e:
                logger.warning(f"[osv-retention] re-check against OSV failed: {e}")
        logger.info(f"[osv-retention] done: {dict(stats)}")
        return dict(stats)
    finally:
        client.close()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Retention cleanup against the latest OSV")
    ap.add_argument("--grace-days", type=int, default=2)
    ap.add_argument("--apply", action="store_true", help="actually delete (default is dry-run)")
    args = ap.parse_args()
    print(run_cleanup(grace_days=args.grace_days, dry_run=not args.apply))
