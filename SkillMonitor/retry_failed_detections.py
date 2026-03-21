#!/usr/bin/env python3
"""
Retry failed detections caused by SkillGuard Errno 24 (too many open files).

Handles three categories of records:
  1. detection_status=pending + download=completed  → never detected (interrupted batch)
  2. All tools returned error=3 with "Errno 24"     → detected but all failed
  3. download_status=downloading (stuck)             → reset to pending, skip detection

Skills are already downloaded — only re-detection is needed.
For category 2, existing detail records are cleaned up before re-detection.

Usage:
    python retry_failed_detections.py [--dry-run] [--workers N]
"""

import os
import sys
import signal
import queue
import threading
import argparse
from datetime import datetime
from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager
from detection_tools import DetectionTools

SkillMonitorConfig.ensure_dirs()

logger.add(
    SkillMonitorConfig.LOGS_DIR / "retry_failed.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

# Graceful shutdown
SHUTDOWN = False

def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown requested, finishing current tasks...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)

_SENTINEL = object()


class RetryStats:
    """Thread-safe progress counters."""

    def __init__(self, total: int):
        self.total = total
        self.ok = 0
        self.fail = 0
        self.malicious = 0
        self._lock = threading.Lock()
        self.start_time = datetime.now()

    def inc_ok(self, is_malicious: bool = False):
        with self._lock:
            self.ok += 1
            if is_malicious:
                self.malicious += 1

    def inc_fail(self):
        with self._lock:
            self.fail += 1

    @property
    def done(self):
        with self._lock:
            return self.ok + self.fail

    def log_progress(self):
        with self._lock:
            done = self.ok + self.fail
            elapsed = (datetime.now() - self.start_time).total_seconds()
            rate = done / elapsed if elapsed > 0 else 0
            eta = (self.total - done) / rate if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done*100/self.total:.1f}%) | "
                f"ok:{self.ok} fail:{self.fail} malicious:{self.malicious} | "
                f"rate:{rate:.2f}/s ETA:{eta/60:.0f}min"
            )

    def summary(self):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        logger.info("=" * 60)
        logger.info("Retry Complete")
        logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
        logger.info(f"Total: {self.total}")
        logger.info(f"  Success: {self.ok}")
        logger.info(f"  Failed:  {self.fail}")
        logger.info(f"  Malicious detected: {self.malicious}")
        logger.info("=" * 60)


def collect_retry_targets(db, dry_run=False):
    """
    Collect all records needing re-detection.

    Returns:
        list of dicts: [{sg_id, id, name, updated_at_version, local_path}, ...]
    """
    targets = []

    # ── Category 1: Never detected (pending + downloaded) ──
    cat1_cursor = db.threats.find(
        {"download_status": "completed", "detection_status": "pending"},
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    )
    cat1 = list(cat1_cursor)
    logger.info(f"Category 1 (pending detection, downloaded): {len(cat1)}")

    # ── Category 2: All tools errored with Errno 24 ──
    # These have detection_status=completed but all tool results are error (flag=3)
    # and reports contain "Errno 24"
    cat2_cursor = db.threats.find(
        {
            "detection_status": "completed",
            "detection_flag": "error",
            "error_tool_count": {"$gt": 0},
            "malicious_tool_count": 0,
            "benign_tool_count": 0,
        },
        {"sg_id": 1, "id": 1, "name": 1, "updated_at_version": 1, "local_path": 1,
         "detection_results": 1, "_id": 0}
    )

    cat2 = []
    for doc in cat2_cursor:
        # Verify all results are error (3)
        results = doc.get("detection_results", {})
        if results and all(v == 3 for v in results.values()):
            cat2.append(doc)
    logger.info(f"Category 2 (all tools errored, likely Errno 24): {len(cat2)}")

    # ── Category 3: Stuck downloading ──
    cat3_count = db.threats.update_many(
        {"download_status": "downloading"},
        {"$set": {"download_status": "failed", "detection_status": "skipped",
                  "detection_flag": "download_failed"}}
    ).modified_count
    if cat3_count:
        logger.info(f"Category 3 (stuck downloading): reset {cat3_count} to failed")

    if dry_run:
        logger.info("[DRY RUN] Would process:")
        logger.info(f"  Category 1: {len(cat1)} records")
        logger.info(f"  Category 2: {len(cat2)} records (need detail cleanup)")
        return []

    # ── Clean up Category 2: delete old error details, reset threat status ──
    if cat2:
        cat2_sg_ids = [d["sg_id"] for d in cat2]
        deleted = db.details.delete_many({"sg_id": {"$in": cat2_sg_ids}})
        logger.info(f"Cleaned up {deleted.deleted_count} error detail records from {len(cat2)} threats")

        db.threats.update_many(
            {"sg_id": {"$in": cat2_sg_ids}},
            {"$set": {
                "detection_status": "pending",
                "detection_flag": None,
                "detection_results": {},
                "malicious_tool_count": 0,
                "benign_tool_count": 0,
                "timeout_tool_count": 0,
                "error_tool_count": 0,
                "total_tool_count": 0,
                "risk_score": 0,
                "execution_times": {},
                "detected_at": None,
            }}
        )
        logger.info(f"Reset {len(cat2)} threat records to pending")

    # Combine all targets
    for doc in cat1 + cat2:
        targets.append({
            "sg_id": doc["sg_id"],
            "id": doc["id"],
            "name": doc.get("name", doc["id"]),
            "updated_at_version": doc["updated_at_version"],
            "local_path": doc.get("local_path", ""),
        })

    logger.info(f"Total retry targets: {len(targets)}")
    return targets


def detect_one(detection_tools, db, target, stats, detect_tools=None):
    """Run detection for one skill and write results to DB."""
    sg_id = target["sg_id"]
    skill_id = target["id"]
    name = target["name"]
    updated_at = target["updated_at_version"]
    save_dir = target["local_path"]

    try:
        db.update_threat(sg_id, {"detection_status": "running"})

        detect_result = detection_tools.detect(
            save_dir, skill_id, detect_tools=detect_tools
        )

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
        stats.inc_ok(is_malicious=is_mal)

        logger.info(
            f"[{stats.done}/{stats.total}] {name}: "
            f"flag={detect_result['detection_flag']}, "
            f"risk={detect_result['risk_score']}"
        )

    except Exception as e:
        stats.inc_fail()
        logger.error(f"Detection failed {name} ({skill_id}): {e}")
        import traceback
        logger.error(traceback.format_exc())

        db.update_threat(sg_id, {
            "detection_status": "failed",
            "detection_flag": "error",
        })

    if stats.done % 50 == 0:
        stats.log_progress()


def main():
    parser = argparse.ArgumentParser(description="Retry failed SkillGuard detections")
    parser.add_argument("--dry-run", action="store_true", help="Only show what would be done")
    parser.add_argument("--workers", type=int, default=SkillMonitorConfig.DETECTION_WORKERS,
                        help=f"Detection consumer threads (default: {SkillMonitorConfig.DETECTION_WORKERS})")
    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("SkillMonitor - Retry Failed Detections")
    logger.info(f"SkillGuard API: {SkillMonitorConfig.SKILLGUARD_API_URL}")
    logger.info(f"Detection workers: {args.workers}")
    logger.info(f"Dry run: {args.dry_run}")
    logger.info("=" * 60)

    db = get_db_manager()
    targets = collect_retry_targets(db, dry_run=args.dry_run)

    if not targets:
        logger.info("Nothing to retry.")
        return

    detection_tools = DetectionTools()
    stats = RetryStats(len(targets))
    detect_tools_config = SkillMonitorConfig.DETECT_TOOLS

    if detect_tools_config:
        logger.info(f"Detection tools: {detect_tools_config}")

    # Queue + consumer threads (same pattern as batch_process.py)
    detect_queue = queue.Queue()

    def consumer():
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                detect_queue.put(_SENTINEL)
                break
            detect_one(detection_tools, db, item, stats, detect_tools=detect_tools_config)

    consumers = []
    for i in range(args.workers):
        t = threading.Thread(target=consumer, daemon=True, name=f"retry-{i}")
        t.start()
        consumers.append(t)

    # Feed targets into queue
    for target in targets:
        if SHUTDOWN:
            logger.warning("Shutdown requested, stopping")
            break
        detect_queue.put(target)

    # Signal consumers to stop
    detect_queue.put(_SENTINEL)
    for t in consumers:
        t.join()

    stats.summary()


if __name__ == "__main__":
    main()
