#!/usr/bin/env python3
"""
Batch process skills from local JSON metadata files.

Pipeline architecture:
  Download threads (ThreadPool) → Queue → Detection consumer (single thread)

Downloads and detection run concurrently via queue.Queue.
As soon as a skill finishes downloading, it enters the detection queue.
"""

import json
import os
import sys
import signal
import queue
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
from detection_tools import DetectionTools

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

# Sentinel
_SENTINEL = object()

# Files to skip
SKIP_FILES = {
    "all_skills_complete.json",
    "all_unique_skills_final.json",
}

DATA_DIR = Path(__file__).parent / "skillsmp_data"


def load_all_skills() -> list:
    """Load and deduplicate skills from all JSON files."""
    seen = set()
    skills = []

    json_files = sorted(
        f for f in os.listdir(DATA_DIR)
        if f.endswith(".json") and f not in SKIP_FILES
    )

    for filename in json_files:
        filepath = DATA_DIR / filename
        with open(filepath, "r") as f:
            data = json.load(f)

        file_count = 0
        for skill in data:
            skill_id = skill.get("id")
            updated_at = skill.get("updatedAt")
            if not skill_id or not updated_at:
                continue

            updated_at = int(updated_at)
            skill["updatedAt"] = updated_at
            key = (skill_id, updated_at)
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
    """Thread-safe counters for pipeline progress tracking."""

    def __init__(self, total: int):
        self.total = total
        self.download_ok = 0
        self.download_fail = 0
        self.detect_ok = 0
        self.detect_fail = 0
        self.malicious = 0
        self._lock = threading.Lock()
        self.start_time = datetime.now()

    def inc_download_ok(self):
        with self._lock:
            self.download_ok += 1

    def inc_download_fail(self):
        with self._lock:
            self.download_fail += 1

    def inc_detect_ok(self, is_malicious: bool = False):
        with self._lock:
            self.detect_ok += 1
            if is_malicious:
                self.malicious += 1

    def inc_detect_fail(self):
        with self._lock:
            self.detect_fail += 1

    @property
    def processed(self):
        with self._lock:
            return self.detect_ok + self.detect_fail + self.download_fail

    def log_progress(self):
        with self._lock:
            done = self.detect_ok + self.detect_fail + self.download_fail
            elapsed = (datetime.now() - self.start_time).total_seconds()
            rate = done / elapsed if elapsed > 0 else 0
            eta = (self.total - done) / rate if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done * 100 / self.total:.1f}%) | "
                f"DL ok:{self.download_ok} fail:{self.download_fail} | "
                f"Detect ok:{self.detect_ok} fail:{self.detect_fail} | "
                f"Malicious:{self.malicious} | "
                f"Rate:{rate:.2f}/s | ETA:{eta / 60:.0f}min"
            )

    def summary(self):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        logger.info("=" * 70)
        logger.info("Batch Processing Complete")
        logger.info(f"Duration: {elapsed:.0f}s ({elapsed / 60:.1f}min)")
        logger.info(f"Total: {self.total}")
        logger.info(f"  Download: ok={self.download_ok}, fail={self.download_fail}")
        logger.info(f"  Detect:   ok={self.detect_ok}, fail={self.detect_fail}")
        logger.info(f"  Malicious detected: {self.malicious}")
        logger.info("=" * 70)


def main():
    download_workers = 2

    logger.info("=" * 70)
    logger.info("SkillMonitor Batch Processor - Pipeline Mode")
    logger.info(f"Data directory: {DATA_DIR}")
    logger.info(f"Packages directory: {SkillMonitorConfig.PACKAGES_DIR}")
    logger.info(f"Download workers: {download_workers}")
    logger.info("=" * 70)

    # Load & filter
    all_skills = load_all_skills()
    new_skills = filter_new_skills(all_skills)

    if not new_skills:
        logger.info("No new skills to process. All done.")
        return

    db = get_db_manager()
    detection_tools = DetectionTools()
    total = len(new_skills)
    stats = PipelineStats(total)

    # Queue bridges download → detection
    detect_queue = queue.Queue()

    # ── Detection consumer thread ──
    def detection_consumer():
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                break

            skill, sg_id, save_dir = item
            skill_id = skill.get("id", "")
            name = skill.get("name", skill_id)
            updated_at = skill.get("updatedAt", 0)

            try:
                db.update_threat(sg_id, {"detection_status": "running"})
                detect_result = detection_tools.detect(save_dir, skill_id)

                db.update_threat(sg_id, {
                    "detection_status": "completed",
                    "detection_flag": detect_result["detection_flag"],
                    "detection_results": detect_result["detection_results"],
                    "malicious_tool_count": detect_result["malicious_tool_count"],
                    "benign_tool_count": detect_result["benign_tool_count"],
                    "timeout_tool_count": detect_result["timeout_tool_count"],
                    "error_tool_count": detect_result["error_tool_count"],
                    "total_tool_count": detect_result["total_tool_count"],
                    "risk_score": detect_result["risk_score"],
                    "execution_times": detect_result["execution_times"],
                    "detected_at": datetime.utcnow().isoformat(),
                })

                for tool_name, tool_detail in detect_result["details"].items():
                    db.insert_detail(
                        sg_id=sg_id,
                        skill_id=skill_id,
                        updated_at_version=updated_at,
                        tool_name=tool_name,
                        result=tool_detail["flag"],
                        report=tool_detail["report"],
                        execution_time=tool_detail["execution_time"],
                    )

                is_mal = detect_result["detection_flag"] == "malicious"
                stats.inc_detect_ok(is_malicious=is_mal)
                logger.info(
                    f"Detected {name}: flag={detect_result['detection_flag']}, "
                    f"risk={detect_result['risk_score']}"
                )

            except Exception as e:
                stats.inc_detect_fail()
                logger.error(f"Detection failed {name} ({skill_id}): {e}")
                import traceback
                logger.error(traceback.format_exc())

            # Progress log every 50
            if stats.processed % 50 == 0:
                stats.log_progress()

    consumer = threading.Thread(target=detection_consumer, daemon=True)
    consumer.start()

    # ── Download producers (thread pool) ──
    with ThreadPoolExecutor(max_workers=download_workers) as pool:
        future_to_skill = {}
        for skill in new_skills:
            if SHUTDOWN:
                logger.warning("Shutdown requested, stopping new downloads")
                break
            future = pool.submit(insert_and_download, db, skill)
            future_to_skill[future] = skill

        for future in as_completed(future_to_skill):
            skill = future_to_skill[future]
            try:
                sg_id, save_dir = future.result()
                stats.inc_download_ok()
                detect_queue.put((skill, sg_id, save_dir))
            except Exception as e:
                stats.inc_download_fail()
                # Download error already logged in insert_and_download

    # All downloads done → signal consumer, wait for it to drain queue
    detect_queue.put(_SENTINEL)
    consumer.join()

    stats.summary()


if __name__ == "__main__":
    main()
