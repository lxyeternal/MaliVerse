#!/usr/bin/env python3
"""
Batch-collect skills from the fullscan's local JSON metadata files.

Collection only: insert + download in a thread pool. Downloaded rows are left
detection_status=pending (detect_profile=skillguard_skillsmp_full) and the
independent detection pipeline (detect_worker.py, inside start_monitoring.py)
picks them up — the fullscan never waits on detection.
"""

import json
import os
import sys
import signal
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from loguru import logger

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager
from crawler.utils.download import download_skill

SkillMonitorConfig.ensure_dirs()

# Logging
logger.add(
    SkillMonitorConfig.LOGS_DIR / "batch_process.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

# Graceful shutdown
SHUTDOWN = False

def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Received shutdown signal, will stop after current operations...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)

# Files to skip (already processed or superseded by Ultimate_SkillsMP_580k)
SKIP_FILES = {
    "all_skills_complete.json",
    "all_unique_skills_final.json",
    "blockchain_data.json",
    "business_data.json",
    "content-media_data.json",
    "data-ai_data.json",
    "databases_data.json",
    "development_data.json",
    "devops_data.json",
    "documentation_data.json",
    "lifestyle_data.json",
    "research_data.json",
    "skillsmp_380k.json",
    "testing-security_data.json",
    "tools_data.json",
}

DATA_DIR = Path(__file__).parent / "skillsmp_data"


def _resolve_scan_dir() -> Path:
    """Pick the data directory to load from.

    Priority:
      1. $FULLSCAN_DATA_DIR (absolute or relative path to a folder of JSONs)
      2. Newest dated subdir under skillsmp_data/ (e.g. 2026-04-07/)
      3. skillsmp_data/ itself (legacy flat layout)
    """
    override = os.getenv("FULLSCAN_DATA_DIR")
    if override:
        p = Path(override)
        if not p.is_absolute():
            p = DATA_DIR / p
        if p.is_dir():
            return p

    dated = sorted(
        (d for d in DATA_DIR.iterdir() if d.is_dir()),
        key=lambda d: d.name,
        reverse=True,
    )
    if dated:
        return dated[0]

    return DATA_DIR


def load_all_skills() -> list:
    """Load and deduplicate skills from all JSON files."""
    seen = set()
    skills = []

    scan_dir = _resolve_scan_dir()
    logger.info(f"Loading skills from: {scan_dir}")

    json_files = sorted(
        f for f in os.listdir(scan_dir)
        if f.endswith(".json") and f not in SKIP_FILES
    )

    for filename in json_files:
        filepath = scan_dir / filename
        with open(filepath, "r") as f:
            content = f.read()

        try:
            data = json.loads(content, strict=False)
        except json.JSONDecodeError:
            # Handle truncated JSON: find last complete record
            last_good = content.rfind('},')
            if last_good > 0:
                try:
                    data = json.loads(content[:last_good + 1] + ']', strict=False)
                    logger.warning(
                        f"{filename}: truncated JSON, recovered {len(data)} records"
                    )
                except json.JSONDecodeError:
                    logger.error(f"{filename}: cannot recover truncated JSON, skipping")
                    continue
            else:
                logger.error(f"{filename}: invalid JSON, skipping")
                continue

        file_count = 0
        for skill in data:
            skill_id = skill.get("id")
            updated_at = skill.get("updatedAt")
            if not skill_id or not updated_at:
                continue

            # Skip ClawHub repo skills — handled by ClawHub collector
            github_url = skill.get("githubUrl", "")
            if github_url.startswith("https://github.com/openclaw/skills/"):
                continue

            updated_at = int(updated_at)
            skill["updatedAt"] = updated_at
            # dedup key as str() to match the stored (string) updated_at_version
            key = (skill_id, str(updated_at))
            if key not in seen:
                seen.add(key)
                skills.append(skill)
                file_count += 1

        logger.info(f"Loaded {filename}: {len(data)} total, {file_count} unique new")

    logger.info(f"Total unique skills loaded: {len(skills)}")
    return skills


def filter_new_skills(skills: list) -> list:
    """Filter out skills that already exist in the database."""
    db = get_db_manager()
    new_skills = []

    for skill in skills:
        existing = db.find_existing(skill["id"], skill["updatedAt"])
        if not existing:
            new_skills.append(skill)

    logger.info(f"After DB dedup: {len(new_skills)} new skills to process (skipped {len(skills) - len(new_skills)})")
    return new_skills


def insert_and_download(db, skill: dict) -> tuple:
    """
    Insert threat record + download from GitHub.
    Runs in download thread pool.

    Returns:
        (sg_id, save_dir)
    """
    skill_id = skill["id"]
    updated_at = skill["updatedAt"]
    github_url = skill.get("githubUrl", "")

    sg_id, doc_id = db.insert_threat(skill)
    db.update_threat(sg_id, {"detect_profile": "skillguard_skillsmp_full"})

    save_dir = str(SkillMonitorConfig.PACKAGES_DIR / skill_id / str(updated_at))
    host_path = f"Packages/SkillMonitor/{skill_id}/{updated_at}"

    try:
        db.update_threat(sg_id, {"download_status": "downloading"})
        file_count, total_size = download_skill(github_url, save_dir)

        db.update_threat(sg_id, {
            "download_status": "completed",
            "local_path": save_dir,
            "host_path": host_path,
            "file_count": file_count,
            "total_size": total_size,
            "downloaded_at": datetime.utcnow().isoformat(),
        })
        logger.info(f"Downloaded {skill_id}: {file_count} files, {total_size} bytes")
        return sg_id, save_dir

    except Exception as e:
        logger.error(f"Download failed {skill_id}: {e}")
        db.update_threat(sg_id, {
            "download_status": "failed",
            "download_error": str(e),
            "detection_status": "skipped",
            "detection_flag": "download_failed",
        })
        raise


class PipelineStats:
    """Thread-safe download counters."""

    def __init__(self, total: int):
        self.total = total
        self.download_ok = 0
        self.download_fail = 0
        self._lock = threading.Lock()
        self.start_time = datetime.now()

    def inc(self, ok: bool):
        with self._lock:
            if ok:
                self.download_ok += 1
            else:
                self.download_fail += 1
            done = self.download_ok + self.download_fail
        if done % 200 == 0:
            self.log_progress()

    def log_progress(self):
        with self._lock:
            done = self.download_ok + self.download_fail
            elapsed = (datetime.now() - self.start_time).total_seconds()
            rate = done / elapsed if elapsed > 0 else 0
            eta = (self.total - done) / rate if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done * 100 / max(self.total, 1):.1f}%) | "
                f"DL ok:{self.download_ok} fail:{self.download_fail} | "
                f"Rate:{rate:.2f}/s | ETA:{eta / 60:.0f}min"
            )

    def summary(self):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        logger.info("=" * 70)
        logger.info("Batch Collection Complete")
        logger.info(f"Duration: {elapsed:.0f}s ({elapsed / 60:.1f}min)")
        logger.info(f"Total: {self.total}")
        logger.info(f"  Download: ok={self.download_ok}, fail={self.download_fail}")
        logger.info("  Detection: handed to the detection pipeline")
        logger.info("=" * 70)


def download_existing(db, doc: dict) -> tuple:
    """
    Re-download a skill that was previously interrupted (already in DB).
    Unlike insert_and_download, does NOT insert — record already exists.

    Returns:
        (sg_id, save_dir)
    """
    sg_id = doc["sg_id"]
    skill_id = doc["id"]
    github_url = doc.get("github_url", "")
    updated_at = doc["updated_at_version"]

    save_dir = str(SkillMonitorConfig.PACKAGES_DIR / skill_id / str(updated_at))
    host_path = f"Packages/SkillMonitor/{skill_id}/{updated_at}"

    try:
        db.update_threat(sg_id, {"download_status": "downloading"})
        file_count, total_size = download_skill(github_url, save_dir)

        db.update_threat(sg_id, {
            "download_status": "completed",
            "detection_status": "pending",
            "detect_profile": "skillguard_skillsmp_full",
            "local_path": save_dir,
            "host_path": host_path,
            "file_count": file_count,
            "total_size": total_size,
            "downloaded_at": datetime.utcnow().isoformat(),
        })
        logger.info(f"Resumed download {skill_id}: {file_count} files, {total_size} bytes")
        return sg_id, save_dir

    except Exception as e:
        logger.error(f"Resumed download failed {skill_id}: {e}")
        db.update_threat(sg_id, {
            "download_status": "failed",
            "download_error": str(e),
            "detection_status": "skipped",
            "detection_flag": "download_failed",
        })
        raise


def resume_unfinished_downloads(db) -> list:
    """Downloads interrupted by a previous run (downloading → pending) and any
    still-pending download. Detection state is the detection pipeline's job."""
    # SkillHub rows are downloaded (and retried) by its own sweep, not from GitHub.
    reset = db.threats.update_many(
        {"download_status": "downloading", "platform": {"$ne": "SkillHub"}},
        {"$set": {"download_status": "pending"}}
    )
    if reset.modified_count:
        logger.info(f"Reset {reset.modified_count} interrupted downloads to pending")

    docs = list(db.threats.find(
        {"download_status": "pending", "platform": {"$ne": "SkillHub"}},
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1,
         "github_url": 1, "_id": 0}
    ))
    if docs:
        logger.info(f"Resume: found {len(docs)} pending downloads to retry")
    return docs


def main():
    download_workers = SkillMonitorConfig.DOWNLOAD_WORKERS

    logger.info("=" * 70)
    logger.info("SkillMonitor Batch Collector")
    logger.info(f"Data directory: {DATA_DIR}")
    logger.info(f"Packages directory: {SkillMonitorConfig.PACKAGES_DIR}")
    logger.info(f"Download workers: {download_workers}")
    logger.info("=" * 70)

    db = get_db_manager()

    pending_download_docs = resume_unfinished_downloads(db)
    all_skills = load_all_skills()
    new_skills = filter_new_skills(all_skills)

    total = len(pending_download_docs) + len(new_skills)
    if total == 0:
        logger.info("No pending downloads and no new skills. All done.")
        return

    logger.info(f"Total to download: {total} "
                f"({len(pending_download_docs)} re-download + {len(new_skills)} new)")
    stats = PipelineStats(total)

    with ThreadPoolExecutor(max_workers=download_workers) as pool:
        futures = []
        for doc in pending_download_docs:
            if SHUTDOWN:
                break
            futures.append(pool.submit(download_existing, db, doc))
        for skill in new_skills:
            if SHUTDOWN:
                logger.warning("Shutdown requested, stopping new downloads")
                break
            futures.append(pool.submit(insert_and_download, db, skill))

        for future in as_completed(futures):
            try:
                future.result()
                stats.inc(True)
            except Exception:
                stats.inc(False)  # already logged

    stats.summary()


if __name__ == "__main__":
    main()
