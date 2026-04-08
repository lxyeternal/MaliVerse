#!/usr/bin/env python3
"""ClawHub full scan - ensure all skills from openclaw/skills repo are in the database."""

import os
import signal
import shutil
import time
from datetime import datetime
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


def _detect_skill(collector, db, sg_id, skill_id, updated_at, save_dir):
    """Run detection for a single skill and write results to DB."""
    db.update_threat(sg_id, {"detection_status": "running"})
    detect_result = collector.detection_tools.detect(save_dir, skill_id)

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

    return detect_result["detection_flag"], detect_result["risk_score"]


def _copy_and_mark_downloaded(db, sg_id, skill_id, local_src, save_dir, host_path):
    """Copy skill files from repo to packages dir and mark as downloaded."""
    save_path = Path(save_dir)
    if save_path.exists():
        shutil.rmtree(save_path)
    shutil.copytree(local_src, save_dir)

    file_count = 0
    total_size = 0
    for root, _, files in os.walk(save_dir):
        for fname in files:
            fpath = os.path.join(root, fname)
            file_count += 1
            total_size += os.path.getsize(fpath)

    db.update_threat(sg_id, {
        "download_status": "completed",
        "local_path": save_dir,
        "host_path": host_path,
        "file_count": file_count,
        "total_size": total_size,
        "downloaded_at": datetime.utcnow().isoformat(),
    })
    return file_count, total_size


def resume_unfinished(db, collector):
    """
    Resume unfinished clawhub work from previous run.

    Handles 3 cases:
      1. detection_status=running  → reset to pending, clean partial details, re-detect
      2. download=completed + detection=pending → re-detect
      3. download=pending/downloading → re-copy from repo + detect

    Returns (resumed_count, failed_count, malicious_count).
    """
    clawhub_filter = {"id": {"$regex": "^clawhub-"}}
    resumed = 0
    failed = 0
    malicious = 0

    # ── Step 1: Reset interrupted detections (running → pending) ──
    interrupted_sg_ids = [
        doc["sg_id"] for doc in db.threats.find(
            {**clawhub_filter, "detection_status": "running"},
            {"sg_id": 1, "_id": 0}
        )
    ]
    if interrupted_sg_ids:
        deleted = db.details.delete_many({"sg_id": {"$in": interrupted_sg_ids}})
        logger.info(
            f"Resume: cleaned {deleted.deleted_count} partial detail records "
            f"from {len(interrupted_sg_ids)} interrupted detections"
        )
        db.threats.update_many(
            {**clawhub_filter, "detection_status": "running"},
            {"$set": {"detection_status": "pending"}}
        )

    # ── Step 2: Reset interrupted downloads (downloading → pending) ──
    reset_dl = db.threats.update_many(
        {**clawhub_filter, "download_status": "downloading"},
        {"$set": {"download_status": "pending"}}
    )
    if reset_dl.modified_count:
        logger.info(f"Resume: reset {reset_dl.modified_count} interrupted downloads")

    # ── Step 3: Process downloaded-but-not-detected ──
    pending_detect = list(db.threats.find(
        {**clawhub_filter, "download_status": "completed", "detection_status": "pending"},
        {"sg_id": 1, "id": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    ))
    if pending_detect:
        logger.info(f"Resume: {len(pending_detect)} skills need detection only")

    for doc in pending_detect:
        sg_id = doc["sg_id"]
        skill_id = doc["id"]
        updated_at = doc["updated_at_version"]
        save_dir = doc["local_path"]
        try:
            flag, risk = _detect_skill(collector, db, sg_id, skill_id, updated_at, save_dir)
            resumed += 1
            if flag == "malicious":
                malicious += 1
            logger.info(f"Resume detect {skill_id}: flag={flag}, risk={risk}")
        except Exception as e:
            failed += 1
            logger.error(f"Resume detect failed {skill_id}: {e}")

    # ── Step 4: Process download-pending (need re-copy + detect) ──
    pending_dl = list(db.threats.find(
        {**clawhub_filter, "download_status": "pending"},
        {"sg_id": 1, "id": 1, "updated_at_version": 1, "github_url": 1, "_id": 0}
    ))
    if pending_dl:
        logger.info(f"Resume: {len(pending_dl)} skills need re-download + detection")

    skills_dir = collector.repo_dir / "skills"
    for doc in pending_dl:
        sg_id = doc["sg_id"]
        skill_id = doc["id"]
        updated_at = doc["updated_at_version"]
        # Derive owner/slug from skill_id: clawhub-{owner}-{slug}
        # But owner/slug may contain hyphens, so find source dir from repo
        save_dir = str(collector.packages_dir / skill_id / str(updated_at))
        host_path = f"Packages/SkillMonitor/{skill_id}/{updated_at}"

        # Find local source in repo by matching clawhub-{owner}-{slug}
        local_src = None
        for owner_dir in skills_dir.iterdir():
            if not owner_dir.is_dir():
                continue
            for slug_dir in owner_dir.iterdir():
                if not slug_dir.is_dir():
                    continue
                if f"clawhub-{owner_dir.name}-{slug_dir.name}" == skill_id:
                    local_src = slug_dir
                    break
            if local_src:
                break

        if not local_src:
            failed += 1
            logger.error(f"Resume download failed {skill_id}: source dir not found in repo")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": "source dir not found in repo",
                "detection_status": "skipped",
                "detection_flag": "download_failed",
            })
            continue

        try:
            db.update_threat(sg_id, {"download_status": "downloading"})
            _copy_and_mark_downloaded(db, sg_id, skill_id, local_src, save_dir, host_path)
            flag, risk = _detect_skill(collector, db, sg_id, skill_id, updated_at, save_dir)
            resumed += 1
            if flag == "malicious":
                malicious += 1
            logger.info(f"Resume re-download+detect {skill_id}: flag={flag}, risk={risk}")
        except Exception as e:
            failed += 1
            logger.error(f"Resume re-download failed {skill_id}: {e}")

    # ── Step 5: Re-detect completed but with error/timeout tools ──
    error_detect = list(db.threats.find(
        {
            **clawhub_filter,
            "detection_status": "completed",
            "$or": [
                {"error_tool_count": {"$gt": 0}},
                {"timeout_tool_count": {"$gt": 0}},
            ],
        },
        {"sg_id": 1, "id": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    ))
    if error_detect:
        logger.info(f"Resume: {len(error_detect)} skills completed with error/timeout tools, re-detecting")

    for doc in error_detect:
        sg_id = doc["sg_id"]
        skill_id = doc["id"]
        updated_at = doc["updated_at_version"]
        save_dir = doc["local_path"]
        try:
            # Clean old details before re-detection
            db.details.delete_many({"sg_id": sg_id})
            flag, risk = _detect_skill(collector, db, sg_id, skill_id, updated_at, save_dir)
            resumed += 1
            if flag == "malicious":
                malicious += 1
            logger.info(f"Resume re-detect {skill_id}: flag={flag}, risk={risk}")
        except Exception as e:
            failed += 1
            logger.error(f"Resume re-detect failed {skill_id}: {e}")

    if resumed or failed:
        logger.info(f"Resume complete: {resumed} succeeded, {failed} failed, {malicious} malicious")
    else:
        logger.info("Resume: no unfinished work found")

    return resumed, failed, malicious


def main():
    db = get_db_manager()
    collector = ClawHubCollector()

    # Ensure repo is cloned
    collector._ensure_repo()

    # ── Phase 1: Scan repo for all skills ──
    skills_dir = collector.repo_dir / "skills"
    all_pairs = []
    for owner_dir in sorted(skills_dir.iterdir()):
        if not owner_dir.is_dir():
            continue
        for slug_dir in sorted(owner_dir.iterdir()):
            if not slug_dir.is_dir():
                continue
            all_pairs.append((owner_dir.name, slug_dir.name))

    logger.info(f"Total skills in repo: {len(all_pairs)}")

    # Load existing records with their current updated_at_version
    existing = {}
    cursor = db.threats.find(
        {"id": {"$regex": "^clawhub-"}},
        {"id": 1, "sg_id": 1, "updated_at_version": 1, "_id": 0}
    )
    for doc in cursor:
        existing[doc["id"]] = doc
    logger.info(f"Existing clawhub- records in DB: {len(existing)}")

    # ── Phase 2a: Migrate existing records to version format ──
    migrated = 0
    for owner, slug in all_pairs:
        cid = f"clawhub-{owner}-{slug}"
        if cid not in existing:
            continue

        record = existing[cid]
        db_version = str(record.get("updated_at_version", ""))

        # Read version from repo _meta.json
        skill_data = collector._build_skill_data(owner, slug)
        repo_version = skill_data.get("version", "")

        if not repo_version:
            continue

        # Skip if already using version format (not a timestamp)
        if db_version == repo_version:
            continue

        # Check if db_version is a timestamp (all digits, > 10 chars)
        if db_version.isdigit() and len(db_version) > 10:
            db.update_threat(record["sg_id"], {
                "updated_at_version": repo_version,
                "version_history": skill_data.get("version_history", []),
            })
            migrated += 1

    logger.info(f"Migrated {migrated} records from timestamp to version format")

    # ── Phase 2b: Find missing skills ──
    missing = []
    for owner, slug in all_pairs:
        cid = f"clawhub-{owner}-{slug}"
        if cid not in existing:
            missing.append((owner, slug))

    logger.info(f"Missing skills to process: {len(missing)}")

    if not missing:
        logger.info("All ClawHub skills are already in DB. Done.")
        return

    # ── Phase 3: Process new missing skills (v{version} format) ──
    total = len(missing)
    success = 0
    failed = 0
    malicious = 0
    start_time = time.time()

    for i, (owner, slug) in enumerate(missing):
        skill_id = f"clawhub-{owner}-{slug}"
        try:
            skill_data = collector._build_skill_data(owner, slug)
            version = skill_data.get("version", str(skill_data["updatedAt"]))
            version_dir = f"v{version}"
            sg_id, doc_id = db.insert_threat(skill_data)

            # Store version string and history
            db.update_threat(sg_id, {
                "updated_at_version": version,
                "version_history": skill_data.get("version_history", []),
            })

            save_dir = str(collector.packages_dir / skill_id / version_dir)
            host_path = f"Packages/SkillMonitor/{skill_id}/{version_dir}"
            local_src = skill_data["_local_src"]

            db.update_threat(sg_id, {"download_status": "downloading"})
            _copy_and_mark_downloaded(db, sg_id, skill_id, local_src, save_dir, host_path)

            flag, risk = _detect_skill(collector, db, sg_id, skill_id, version, save_dir)
            success += 1
            if flag == "malicious":
                malicious += 1

            if (i + 1) % 50 == 0:
                elapsed = time.time() - start_time
                rate = (i + 1) / elapsed if elapsed > 0 else 0
                remaining = (total - i - 1) / rate / 60 if rate > 0 else 0
                logger.info(
                    f"Progress: {i+1}/{total} ({(i+1)/total*100:.1f}%) | "
                    f"ok:{success} fail:{failed} mal:{malicious} | "
                    f"Rate:{rate:.2f}/s | ETA:{remaining:.0f}min"
                )

            logger.info(f"[{i+1}/{total}] {skill_id}: flag={flag}, risk={risk}")

        except Exception as e:
            failed += 1
            logger.error(f"[{i+1}/{total}] {skill_id} FAILED: {e}")

    elapsed = time.time() - start_time
    logger.info("=" * 60)
    logger.info("ClawHub Batch Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Migrated versions: {migrated}")
    logger.info(f"New skills: {total} (ok:{success}, fail:{failed}, mal:{malicious})")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
