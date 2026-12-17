#!/usr/bin/env python3
"""Re-download skills whose download failed for a *recoverable* reason:

  - "Cannot parse GitHub URL"  repo-root URLs, rejected by the old parser (fixed 2026-09-11)
  - 401 Unauthorized           GitHub token outage window (May–Jun 2026)
  - 5xx / connection errors    transient

Only downloads (collection); detection_status is left 'pending' so the normal batch/fullscan
detection picks them up. Rows that fail again keep download_status=failed with the new error,
so a later run only retries what is still recoverable. 404/409/400 are NOT retried (repo gone,
empty, or invalid).

    python retry_failed_downloads.py [--dry-run] [--workers N] [--limit N]
"""
import argparse
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from loguru import logger
from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager
from crawler.utils.download import download_skill

logger.add(SkillMonitorConfig.LOGS_DIR / "retry_downloads.log", rotation="100 MB", retention="30 days", level="INFO")

# "[Errno 17] File exists" was our own extractor writing a symlink as a file (fixed
# 2026-09-17 in clawhub_collector); "File is not a zip file" is usually a truncated
# body. Both are recoverable on a re-download, unlike 404/409/400 (repo gone/empty).
# "interrupted" is a download that was cut off before it recorded a result.
RECOVERABLE = re.compile(
    r"^(Cannot parse GitHub URL|401 |HTTPSConnectionPool|5\d\d |\[Errno 17\] File exists|File is not a zip file"
    r"|interrupted)")


GITHUB_HOSTED = {"$regex": r"^https://(www\.)?github\.com/"}


def redownload(db, doc):
    sg_id, skill_id, updated_at = doc["sg_id"], doc["id"], doc["updated_at_version"]
    save_dir = str(SkillMonitorConfig.PACKAGES_DIR / skill_id / str(updated_at))
    host_path = f"Packages/SkillMonitor/{skill_id}/{updated_at}"
    try:
        db.update_threat(sg_id, {"download_status": "downloading"})
        file_count, total_size = download_skill(doc.get("github_url", ""), save_dir)
        db.update_threat(sg_id, {"download_status": "completed", "local_path": save_dir, "host_path": host_path,
                                 "file_count": file_count, "total_size": total_size,
                                 "downloaded_at": datetime.utcnow().isoformat(), "download_error": None,
                                 "detection_status": "pending"})
        return "ok"
    except Exception as e:
        db.update_threat(sg_id, {"download_status": "failed", "download_error": str(e)[:300],
                                 "download_retry_at": datetime.utcnow().isoformat()})
        return "failed"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    db = get_db_manager()
    proj = {"_id": 0, "sg_id": 1, "id": 1, "updated_at_version": 1, "github_url": 1, "download_error": 1}
    # Only rows fetched from GitHub: ClawHub and SkillHub downloads come from the
    # registries' own APIs, and download_skill() would overwrite their real error
    # with "Cannot parse GitHub URL".
    q = {"download_status": "failed", "download_error": {"$regex": RECOVERABLE.pattern},
         "download_retry_at": {"$exists": False}, "github_url": GITHUB_HOSTED}
    cur = db.threats.find(q, proj).sort("created_at", -1)
    if a.limit:
        cur = cur.limit(a.limit)
    docs = list(cur)
    # rows left in "downloading" by an interrupted run (ours or the monitor's), untouched for >10 min
    stale = (datetime.utcnow() - timedelta(minutes=10)).isoformat()
    for d in db.threats.find({"download_status": "downloading", "updated_at": {"$lt": stale},
                              "github_url": GITHUB_HOSTED}, proj):
        d["download_error"] = "interrupted"
        docs.append(d)
    kinds = {}
    for d in docs:
        k = d["download_error"][:12]; kinds[k] = kinds.get(k, 0) + 1
    logger.info(f"recoverable failed downloads: {len(docs)} {kinds} dry_run={a.dry_run}")
    if a.dry_run:
        return
    stats = {"ok": 0, "failed": 0}
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        futs = {pool.submit(redownload, db, d): d for d in docs}
        for i, f in enumerate(as_completed(futs), 1):
            stats[f.result()] += 1
            if i % 100 == 0 or i == len(docs):
                logger.info(f"[{i}/{len(docs)}] {stats}")
    logger.info(f"done: {stats}")


if __name__ == "__main__":
    main()
