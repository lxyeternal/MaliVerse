#!/usr/bin/env python3
"""
Batch process skills from local JSON metadata files.

Same logic as the online collector (download → detect → store),
but reads metadata from skillsmp_data/*.json instead of the API.
Deduplicates by (id, updatedAt) against the database.
No task logging - just threats + details tables.
"""

import json
import os
import sys
import time
import signal
from datetime import datetime
from pathlib import Path
from loguru import logger

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillGuardConfig
from database.mongo_client import get_db_manager
from crawler.utils.download import download_skill
from detection.detection_tools import DetectionTools

SkillGuardConfig.ensure_dirs()

# Logging
logger.add(
    SkillGuardConfig.LOGS_DIR / "batch_process.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

# Graceful shutdown
SHUTDOWN = False

def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Received shutdown signal, will stop after current skill...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)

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


def process_skill(db, detection_tools, skill: dict, index: int, total: int):
    """Process a single skill: insert → download → detect → update."""
    skill_id = skill["id"]
    updated_at = skill["updatedAt"]
    name = skill.get("name", "")
    github_url = skill.get("githubUrl", "")

    logger.info(f"[{index}/{total}] Processing: {name} ({skill_id})")

    # Step 1: Insert threat record
    sg_id, doc_id = db.insert_threat(skill)
    logger.info(f"  Inserted threat: {sg_id}")

    # Step 2: Download from GitHub
    save_dir = str(SkillGuardConfig.PACKAGES_DIR / skill_id / str(updated_at))
    host_path = f"Packages/SkillGuard/{skill_id}/{updated_at}"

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
        logger.info(f"  Downloaded: {file_count} files, {total_size} bytes")

    except Exception as e:
        logger.error(f"  Download failed: {e}")
        db.update_threat(sg_id, {
            "download_status": "failed",
            "download_error": str(e),
        })
        raise

    # Step 3: Run detection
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

        # Insert detail records for each tool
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

        logger.info(
            f"  Detection: flag={detect_result['detection_flag']}, "
            f"risk_score={detect_result['risk_score']}"
        )

    except Exception as e:
        logger.error(f"  Detection failed: {e}")
        db.update_threat(sg_id, {
            "detection_status": "failed",
            "detection_flag": "error",
        })
        raise


def main():
    start_time = datetime.now()
    logger.info("=" * 70)
    logger.info("SkillGuard Batch Processor - Local JSON Metadata")
    logger.info(f"Data directory: {DATA_DIR}")
    logger.info(f"Packages directory: {SkillGuardConfig.PACKAGES_DIR}")
    logger.info("=" * 70)

    # Load all skills from JSON files
    all_skills = load_all_skills()

    # Filter out already-processed skills
    new_skills = filter_new_skills(all_skills)

    if not new_skills:
        logger.info("No new skills to process. All done.")
        return

    # Initialize
    db = get_db_manager()
    detection_tools = DetectionTools()
    total = len(new_skills)

    success_count = 0
    fail_count = 0
    malicious_count = 0

    for i, skill in enumerate(new_skills, 1):
        if SHUTDOWN:
            logger.warning(f"Shutdown requested. Processed {i - 1}/{total} skills.")
            break

        try:
            process_skill(db, detection_tools, skill, i, total)
            success_count += 1

            # Check if malicious
            record = db.get_threat_by_skill(skill["id"], skill["updatedAt"])
            if record and record.get("detection_flag") == "malicious":
                malicious_count += 1

        except Exception as e:
            fail_count += 1
            logger.error(f"[{i}/{total}] Failed {skill.get('name', skill['id'])}: {e}")
            import traceback
            logger.error(traceback.format_exc())
            continue

        # Progress log every 100 skills
        if i % 100 == 0:
            elapsed = (datetime.now() - start_time).total_seconds()
            rate = i / elapsed if elapsed > 0 else 0
            eta = (total - i) / rate if rate > 0 else 0
            logger.info(
                f"Progress: {i}/{total} ({i * 100 / total:.1f}%) | "
                f"Success: {success_count} | Failed: {fail_count} | "
                f"Malicious: {malicious_count} | "
                f"Rate: {rate:.1f}/s | ETA: {eta / 60:.0f}min"
            )

    # Final summary
    elapsed = (datetime.now() - start_time).total_seconds()
    logger.info("=" * 70)
    logger.info("Batch Processing Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed / 60:.1f}min)")
    logger.info(f"Total: {total} | Success: {success_count} | Failed: {fail_count}")
    logger.info(f"Malicious detected: {malicious_count}")
    logger.info("=" * 70)


if __name__ == "__main__":
    main()
