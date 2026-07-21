#!/usr/bin/env python3
"""
Batch process skills from local JSON metadata files.

Pipeline architecture:
  Download threads (ThreadPool) → Queue → Detection consumers (ThreadPool)

Downloads and detection run concurrently via queue.Queue.
As soon as a skill finishes downloading, it enters the detection queue.
Multiple detection consumers process skills in parallel.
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


def detect_one_skill(detection_tools, db, skill, sg_id, save_dir, stats,
                     detect_tools=None, tool_profile=None):
    """
    Run detection for a single skill. Called by detection consumer threads.
    """
    skill_id = skill.get("id", "")
    name = skill.get("name", skill_id)
    updated_at = skill.get("updatedAt", 0)

    try:
        db.update_threat(sg_id, {"detection_status": "running"})
        detect_result = detection_tools.detect(
            save_dir, skill_id, detect_tools=detect_tools, tool_profile=tool_profile)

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


def resume_unfinished_work(db, detect_queue):
    """
    Resume all unfinished work from previous run.

    Handles 3 cases:
      1. detection_status=running  → reset to pending, queue for detection
      2. download=completed + detection=pending → queue for detection
      3. download=pending/downloading → need re-download (returned for download phase)

    Returns:
        (pending_detect_count, pending_download_docs)
    """
    logger.info("Checking for unfinished work from previous run...")

    # ── Step 1: Reset interrupted detection (running → pending) ──
    # First, collect sg_ids of interrupted detections to clean up partial details
    interrupted_sg_ids = [
        doc["sg_id"] for doc in db.threats.find(
            {"detection_status": "running"}, {"sg_id": 1, "_id": 0}
        )
    ]
    if interrupted_sg_ids:
        # Delete partial detail records so re-detection won't create duplicates
        deleted = db.details.delete_many({"sg_id": {"$in": interrupted_sg_ids}})
        logger.info(f"Cleaned up {deleted.deleted_count} partial detail records from {len(interrupted_sg_ids)} interrupted detections")

    reset_running = db.threats.update_many(
        {"detection_status": "running"},
        {"$set": {"detection_status": "pending"}}
    )
    if reset_running.modified_count:
        logger.info(f"Reset {reset_running.modified_count} interrupted detections to pending")

    # ── Step 2: Reset interrupted downloads (downloading → pending) ──
    reset_downloading = db.threats.update_many(
        {"download_status": "downloading"},
        {"$set": {"download_status": "pending"}}
    )
    if reset_downloading.modified_count:
        logger.info(f"Reset {reset_downloading.modified_count} interrupted downloads to pending")

    # ── Step 3: Queue downloaded-but-not-detected for detection ──
    pending_detect_cursor = db.threats.find(
        {"download_status": "completed", "detection_status": "pending"},
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    )

    pending_detect_count = 0
    for doc in pending_detect_cursor:
        skill_stub = {
            "id": doc["id"],
            "name": doc.get("name", doc["id"]),
            "updatedAt": doc["updated_at_version"],
        }
        detect_queue.put((skill_stub, doc["sg_id"], doc["local_path"]))
        pending_detect_count += 1

    logger.info(f"Resume: queued {pending_detect_count} pending detections")

    # ── Step 4: Re-queue completed but with error/timeout tools ──
    error_detect_cursor = db.threats.find(
        {
            "detection_status": "completed",
            "$or": [
                {"error_tool_count": {"$gt": 0}},
                {"timeout_tool_count": {"$gt": 0}},
            ],
        },
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    )

    error_detect_count = 0
    for doc in error_detect_cursor:
        # Clean old details so re-detection won't create duplicates
        db.details.delete_many({"sg_id": doc["sg_id"]})
        db.threats.update_one(
            {"sg_id": doc["sg_id"]},
            {"$set": {"detection_status": "pending"}}
        )
        skill_stub = {
            "id": doc["id"],
            "name": doc.get("name", doc["id"]),
            "updatedAt": doc["updated_at_version"],
        }
        detect_queue.put((skill_stub, doc["sg_id"], doc["local_path"]))
        error_detect_count += 1

    if error_detect_count:
        logger.info(f"Resume: queued {error_detect_count} completed-with-error/timeout for re-detection")

    # ── Step 5: Collect skills needing re-download (download_status=pending) ──
    pending_dl_cursor = db.threats.find(
        {"download_status": "pending"},
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1,
         "github_url": 1, "_id": 0}
    )
    pending_download_docs = list(pending_dl_cursor)
    if pending_download_docs:
        logger.info(f"Resume: found {len(pending_download_docs)} pending downloads to retry")

    return pending_detect_count + error_detect_count, pending_download_docs


def main():
    download_workers = SkillMonitorConfig.DOWNLOAD_WORKERS
    detection_workers = SkillMonitorConfig.DETECTION_WORKERS

    logger.info("=" * 70)
    logger.info("SkillMonitor Batch Processor - Pipeline Mode")
    logger.info(f"Data directory: {DATA_DIR}")
    logger.info(f"Packages directory: {SkillMonitorConfig.PACKAGES_DIR}")
    logger.info(f"Download workers: {download_workers}")
    logger.info(f"Detection workers: {detection_workers}")
    logger.info("=" * 70)

    db = get_db_manager()
    detection_tools = DetectionTools()

    # Queue bridges download → detection
    detect_queue = queue.Queue()

    # ── Phase 1: Resume unfinished work from previous run ──
    resumed_detect_count, pending_download_docs = resume_unfinished_work(db, detect_queue)

    # ── Phase 2: Load new skills from JSON ──
    all_skills = load_all_skills()
    new_skills = filter_new_skills(all_skills)

    total = resumed_detect_count + len(pending_download_docs) + len(new_skills)
    if total == 0:
        logger.info("No pending work and no new skills. All done.")
        return

    logger.info(
        f"Total to process: {total} "
        f"({resumed_detect_count} detect-only + "
        f"{len(pending_download_docs)} re-download + "
        f"{len(new_skills)} new)"
    )
    stats = PipelineStats(total)

    # ── Detection consumer threads ──
    # SkillsMP full-scan tools are configured independently in the admin console
    # (settings.detection_tools.skillguard_skillsmp_full); the server resolves them.
    logger.info("Detection tools: profile skillguard_skillsmp_full (admin-configured)")

    def detection_consumer():
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                # Re-post sentinel so other consumers also stop
                detect_queue.put(_SENTINEL)
                break
            skill, sg_id, save_dir = item
            detect_one_skill(detection_tools, db, skill, sg_id, save_dir, stats,
                             tool_profile="skillguard_skillsmp_full")

    consumers = []
    for i in range(detection_workers):
        t = threading.Thread(target=detection_consumer, daemon=True, name=f"detector-{i}")
        t.start()
        consumers.append(t)

    # ── Download phase: re-downloads + new skills ──
    with ThreadPoolExecutor(max_workers=download_workers) as pool:
        future_to_info = {}

        # Submit re-downloads (already in DB, just need download)
        for doc in pending_download_docs:
            if SHUTDOWN:
                break
            future = pool.submit(download_existing, db, doc)
            skill_stub = {
                "id": doc["id"],
                "name": doc.get("name", doc["id"]),
                "updatedAt": doc["updated_at_version"],
            }
            future_to_info[future] = skill_stub

        # Submit new skills (need insert + download)
        for skill in new_skills:
            if SHUTDOWN:
                logger.warning("Shutdown requested, stopping new downloads")
                break
            future = pool.submit(insert_and_download, db, skill)
            future_to_info[future] = skill

        for future in as_completed(future_to_info):
            skill = future_to_info[future]
            try:
                sg_id, save_dir = future.result()
                stats.inc_download_ok()
                detect_queue.put((skill, sg_id, save_dir))
            except Exception as e:
                stats.inc_download_fail()
                # Download error already logged

    # All downloads done → signal consumers, wait for them to drain queue
    detect_queue.put(_SENTINEL)
    for t in consumers:
        t.join()

    stats.summary()


if __name__ == "__main__":
    main()
