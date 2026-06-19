#!/usr/bin/env python3
"""
Retry timeout detections for specific tools.

Finds detail records with result=2 (timeout) for the target tool,
re-runs detection via SkillGuard API, then updates both detail and
threat records in-place (no new inserts).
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
    SkillMonitorConfig.LOGS_DIR / "retry_timeout.log",
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

SHUTDOWN = False
TOOL_NAME = os.getenv("RETRY_TOOL", "llm_guard")
WORKERS = int(os.getenv("RETRY_WORKERS", "4"))


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


class RetryStats:
    def __init__(self, total):
        self.total = total
        self.success = 0
        self.failed = 0
        self.still_timeout = 0
        self._lock = threading.Lock()
        self.start_time = time.time()

    def inc(self, success=False, timeout=False):
        with self._lock:
            if success:
                self.success += 1
            elif timeout:
                self.still_timeout += 1
            else:
                self.failed += 1

    @property
    def done(self):
        with self._lock:
            return self.success + self.failed + self.still_timeout

    def log_progress(self):
        with self._lock:
            done = self.success + self.failed + self.still_timeout
            elapsed = time.time() - self.start_time
            rate = done / elapsed if elapsed > 0 else 0
            eta = (self.total - done) / rate / 60 if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done*100/self.total:.1f}%) | "
                f"ok:{self.success} timeout:{self.still_timeout} fail:{self.failed} | "
                f"Rate:{rate:.2f}/s | ETA:{eta:.0f}min"
            )


def retry_one(doc, stats):
    """Retry one timeout detection, update detail + threat in-place."""
    client = SkillGuardClient()
    db = get_db_manager()

    sg_id = doc["sg_id"]
    skill_id = doc["id"]
    detail_id = doc["_detail_id"]

    # Get threat record for path
    threat = db.threats.find_one({"sg_id": sg_id}, {"local_path": 1, "_id": 0})
    if not threat or not threat.get("local_path"):
        stats.inc()
        logger.error(f"{skill_id}: no local_path in threat record")
        return

    skill_path = threat["local_path"].replace(
        "/app/skillmonitor/packages", "/app/skillguard/packages"
    )

    try:
        success, results = client.detect_skill(
            skill_path, skill_id, detect_tools=[TOOL_NAME]
        )

        if not results or TOOL_NAME not in results:
            stats.inc()
            logger.error(f"{skill_id}: no {TOOL_NAME} result returned")
            return

        tool_data = results[TOOL_NAME]
        new_flag = tool_data["flag"]
        new_report = tool_data["report"]
        new_exec_time = tool_data["execution_time"]

        # Still timeout?
        if new_flag == 2:
            stats.inc(timeout=True)
            logger.info(f"[{stats.done}/{stats.total}] {skill_id}: still timeout")
            return

        # ── Update detail record ──
        db.details.update_one(
            {"_id": detail_id},
            {"$set": {
                "result": new_flag,
                "report": new_report,
                "execution_time": new_exec_time,
                "detection_time": datetime.utcnow().isoformat(),
            }}
        )

        # ── Update threat record ──
        current = db.threats.find_one(
            {"sg_id": sg_id},
            {"detection_results": 1, "execution_times": 1, "_id": 0}
        )

        detection_results = current.get("detection_results", {})
        execution_times = current.get("execution_times", {})

        detection_results[TOOL_NAME] = new_flag
        execution_times[TOOL_NAME] = new_exec_time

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

        stats.inc(success=True)
        flag_str = {0: "benign", 1: "malicious", 2: "timeout", 3: "error"}.get(new_flag, str(new_flag))
        logger.info(f"[{stats.done}/{stats.total}] {skill_id}: {flag_str}")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc()
        logger.error(f"[{stats.done}/{stats.total}] {skill_id} FAILED: {e}")


def main():
    db = get_db_manager()
    client = SkillGuardClient()

    if not client.check_health():
        logger.error("SkillGuard API not available")
        return

    # Find all timeout details for target tool
    cursor = db.details.find(
        {"tool_name": TOOL_NAME, "result": 2},
        {"sg_id": 1, "id": 1, "_id": 1}
    )

    pending = []
    for doc in cursor:
        pending.append({
            "sg_id": doc["sg_id"],
            "id": doc["id"],
            "_detail_id": doc["_id"],
        })

    total = len(pending)
    logger.info("=" * 60)
    logger.info(f"Retry Timeout Detections: {TOOL_NAME}")
    logger.info(f"Total: {total}")
    logger.info(f"Workers: {WORKERS}")
    logger.info("=" * 60)

    if total == 0:
        logger.info("Nothing to retry.")
        return

    stats = RetryStats(total)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = []
        for doc in pending:
            if SHUTDOWN:
                break
            futures.append(pool.submit(retry_one, doc, stats))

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
    logger.info("Retry Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Total: {total}")
    logger.info(f"  Success: {stats.success}")
    logger.info(f"  Still timeout: {stats.still_timeout}")
    logger.info(f"  Failed: {stats.failed}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
