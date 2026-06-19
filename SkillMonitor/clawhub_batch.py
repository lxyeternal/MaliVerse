#!/usr/bin/env python3
"""ClawHub full backfill — ensure every skill in the clawhub.ai registry is in the DB.

Data source is the clawhub.ai REST API (see crawler/clawhub_collector.py). This
script:

  1. Resumes any ClawHub records left half-finished by a previous run
     (re-downloads + re-detects them).
  2. Enumerates the whole registry and ingests anything not already in the DB.

Re-running is safe and idempotent: skills already collected — including the ~66k
imported from the old git repo — are matched by (slug, version) and skipped, so
only genuinely missing skills are downloaded and detected.
"""

import signal
import shutil
from pathlib import Path

from loguru import logger

signal.signal(signal.SIGCHLD, signal.SIG_IGN)

from configs.config import SkillMonitorConfig
from crawler.clawhub_collector import ClawHubCollector
from database import get_db_manager

SkillMonitorConfig.ensure_dirs()

logger.add(
    SkillMonitorConfig.LOGS_DIR / "clawhub_batch.log",
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)


def resume_unfinished(db, collector) -> int:
    """Re-download + re-detect ClawHub records left incomplete by a prior run.

    Targets records whose download or detection never completed. Completed
    records are left untouched (and will be skipped by the full scan below).
    """
    clawhub_filter = {"id": {"$regex": "^clawhub-"}}
    unfinished = list(db.threats.find(
        {
            **clawhub_filter,
            "$or": [
                {"download_status": {"$ne": "completed"}},
                {"detection_status": {"$ne": "completed"}},
            ],
        },
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1, "local_path": 1, "_id": 0},
    ))
    if not unfinished:
        logger.info("Resume: no unfinished ClawHub records")
        return 0

    logger.info(f"Resume: {len(unfinished)} unfinished ClawHub records")
    resumed = 0
    for doc in unfinished:
        sg_id = doc["sg_id"]
        skill_id = doc["id"]
        slug = doc.get("name")
        version = doc.get("updated_at_version", "")
        save_dir = doc.get("local_path") or str(
            collector.packages_dir / skill_id / f"v{version}"
        )
        skill = {"id": skill_id, "name": slug, "version": version, "updatedAt": 0}
        try:
            # Clean any partial detail rows before re-detecting
            db.details.delete_many({"sg_id": sg_id})

            db.update_threat(sg_id, {"download_status": "downloading"})
            save_path = Path(save_dir)
            if save_path.exists():
                shutil.rmtree(save_path)
            collector._download_and_extract(slug, save_path)
            db.update_threat(sg_id, {
                "download_status": "completed",
                "local_path": save_dir,
            })

            collector._run_detection(db, skill, sg_id, save_dir)
            resumed += 1
            logger.info(f"Resume ok: {skill_id}")
        except Exception as e:
            logger.error(f"Resume failed {skill_id}: {e}")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": str(e),
                "detection_status": "skipped",
            })

    logger.info(f"Resume complete: {resumed}/{len(unfinished)} recovered")
    return resumed


def main():
    db = get_db_manager()
    collector = ClawHubCollector()

    # ── Phase 1: recover interrupted records ──
    resume_unfinished(db, collector)

    # ── Phase 2: enumerate registry, ingest what's missing ──
    logger.info("ClawHub backfill: enumerating registry (this may take a while)...")
    missing = collector.full_scan()
    if not missing:
        logger.info("ClawHub backfill: nothing new to ingest. Done.")
        return

    logger.info(f"ClawHub backfill: {len(missing)} new skills to download + detect")
    collector.parse_data(missing)
    logger.info("=" * 60)
    logger.info(f"ClawHub backfill complete: {len(missing)} skills processed")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
