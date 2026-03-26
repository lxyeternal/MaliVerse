#!/usr/bin/env python3
"""
Re-scan all clawhub skills with skillguard_scan tool (parallel).

Iterates over all clawhub records in DB that have detection_status=completed,
calls SkillGuard API with detect_tools=["skillguard_scan"], then:
  - Updates threats table: appends skillguard_scan to detection_results,
    execution_times, recalculates counts and risk_score
  - Inserts details table: one new record for skillguard_scan
"""

import os
import sys
import time
import signal
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager
from skillguard_client import SkillGuardClient

SkillMonitorConfig.ensure_dirs()

logger.add(
    SkillMonitorConfig.LOGS_DIR / "skillguard_rescan.log",
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

SHUTDOWN = False
WORKERS = int(os.getenv("RESCAN_WORKERS", "8"))


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, will stop after current skills...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


class RescanStats:
    """Thread-safe counters."""
    def __init__(self, total):
        self.total = total
        self.success = 0
        self.failed = 0
        self.malicious = 0
        self._lock = threading.Lock()
        self.start_time = time.time()

    def inc_success(self, is_malicious=False):
        with self._lock:
            self.success += 1
            if is_malicious:
                self.malicious += 1

    def inc_failed(self):
        with self._lock:
            self.failed += 1

    @property
    def done(self):
        with self._lock:
            return self.success + self.failed

    def log_progress(self):
        with self._lock:
            done = self.success + self.failed
            elapsed = time.time() - self.start_time
            rate = done / elapsed if elapsed > 0 else 0
            eta = (self.total - done) / rate / 60 if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done*100/self.total:.1f}%) | "
                f"ok:{self.success} fail:{self.failed} mal:{self.malicious} | "
                f"Rate:{rate:.2f}/s | ETA:{eta:.0f}min"
            )


def rescan_one(doc, stats):
    """Run skillguard_scan on one skill, update DB."""
    # Each thread gets its own client and db connection
    client = SkillGuardClient()
    db = get_db_manager()

    sg_id = doc["sg_id"]
    skill_id = doc["id"]
    updated_at = doc["updated_at_version"]
    skill_path = doc["local_path"]

    skillguard_path = skill_path.replace(
        "/app/skillmonitor/packages", "/app/skillguard/packages/SkillMonitor"
    )

    try:
        success, results = client.detect_skill(
            skillguard_path, skill_id, detect_tools=["skillguard_scan"]
        )

        if not results or "skillguard_scan" not in results:
            raise RuntimeError("No skillguard_scan result returned")

        tool_data = results["skillguard_scan"]
        flag = tool_data["flag"]
        report = tool_data["report"]
        execution_time = tool_data["execution_time"]

        # ── Update threats table ──
        current = db.threats.find_one(
            {"sg_id": sg_id},
            {"detection_results": 1, "execution_times": 1, "_id": 0}
        )

        detection_results = current.get("detection_results", {}) if current else {}
        execution_times = current.get("execution_times", {}) if current else {}

        detection_results["skillguard_scan"] = flag
        execution_times["skillguard_scan"] = execution_time

        malicious_count = sum(1 for v in detection_results.values() if v == 1)
        benign_count = sum(1 for v in detection_results.values() if v == 0)
        timeout_count = sum(1 for v in detection_results.values() if v == 2)
        error_count = sum(1 for v in detection_results.values() if v == 3)
        total_count = len(detection_results)

        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        risk_score = int((malicious_count / total_count) * 100) if total_count > 0 else 0

        db.update_threat(sg_id, {
            "detection_flag": detection_flag,
            "detection_results": detection_results,
            "execution_times": execution_times,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
            "risk_score": risk_score,
        })

        # ── Insert details table ──
        db.insert_detail(
            sg_id=sg_id,
            skill_id=skill_id,
            updated_at_version=updated_at,
            tool_name="skillguard_scan",
            result=flag,
            report=report,
            execution_time=execution_time,
        )

        is_mal = flag == 1
        stats.inc_success(is_malicious=is_mal)
        logger.info(f"[{stats.done}/{stats.total}] {skill_id}: flag={flag}")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {skill_id} FAILED: {e}")


def main():
    db = get_db_manager()
    client = SkillGuardClient()

    if not client.check_health():
        logger.error("SkillGuard API not available, exiting")
        return

    # Find all clawhub skills that are completed but don't have skillguard_scan yet
    pending = list(db.threats.find(
        {
            "id": {"$regex": "^clawhub-"},
            "detection_status": "completed",
            "detection_results.skillguard_scan": {"$exists": False},
        },
        {
            "sg_id": 1, "id": 1, "updated_at_version": 1,
            "local_path": 1, "_id": 0,
        }
    ))

    total = len(pending)
    logger.info("=" * 60)
    logger.info("SkillGuard Re-scan (Parallel)")
    logger.info(f"Total: {total} clawhub skills")
    logger.info(f"Workers: {WORKERS}")
    logger.info("=" * 60)

    if total == 0:
        logger.info("Nothing to do.")
        return

    stats = RescanStats(total)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = []
        for doc in pending:
            if SHUTDOWN:
                break
            futures.append(pool.submit(rescan_one, doc, stats))

        for future in as_completed(futures):
            if SHUTDOWN:
                pool.shutdown(wait=False, cancel_futures=True)
                break
            try:
                future.result()
            except Exception:
                pass

    elapsed = time.time() - stats.start_time
    logger.info("=" * 60)
    logger.info("SkillGuard Re-scan Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Total: {total}")
    logger.info(f"  Success: {stats.success}")
    logger.info(f"  Failed: {stats.failed}")
    logger.info(f"  Malicious: {stats.malicious}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
