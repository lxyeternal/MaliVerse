#!/usr/bin/env python3
"""
Re-scan all error skills that had empty detection_results (caused by path bug).

Finds all skillguard_threats with detection_flag="error" and empty detection_results,
re-runs detection via SkillGuard API, and updates both threats and details tables.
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
    SkillMonitorConfig.LOGS_DIR / "error_rescan.log",
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

SHUTDOWN = False
WORKERS = int(os.getenv("RESCAN_WORKERS", "4"))


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, stopping after current skills...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


class Stats:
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
            rate = self.success / elapsed if elapsed > 0 else 0
            remaining = self.total - done
            eta = remaining / rate / 60 if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done*100/self.total:.1f}%) | "
                f"ok:{self.success} fail:{self.failed} mal:{self.malicious} | "
                f"Rate:{rate:.2f}/s | ETA:{eta:.0f}min"
            )


def rescan_one(doc, stats, skillguard_url=None):
    """Re-run detection on one error skill, update DB."""
    if SHUTDOWN:
        return

    client = SkillGuardClient(api_url=skillguard_url)
    db = get_db_manager()

    sg_id = doc["sg_id"]
    skill_id = doc["id"]
    updated_at = doc["updated_at_version"]
    skill_path = doc["local_path"]

    try:
        success, results = client.detect_skill(
            skill_path, skill_id,
            detect_tools=["skill_security_scan", "llm_guard", "clawdex"]
        )

        if not results:
            raise RuntimeError("No results returned from SkillGuard API")

        # Build update fields
        detection_results = {}
        execution_times = {}
        malicious_count = 0
        benign_count = 0
        timeout_count = 0
        error_count = 0

        for tool_name, tool_data in results.items():
            flag = tool_data["flag"]
            report = tool_data["report"]
            execution_time = tool_data["execution_time"]

            detection_results[tool_name] = flag
            execution_times[tool_name] = execution_time

            if flag == 1:
                malicious_count += 1
            elif flag == 0:
                benign_count += 1
            elif flag == 2:
                timeout_count += 1
            else:
                error_count += 1

            # Insert detail record
            db.insert_detail(
                sg_id=sg_id,
                skill_id=skill_id,
                updated_at_version=updated_at,
                tool_name=tool_name,
                result=flag,
                report=report,
                execution_time=execution_time,
            )

        total_count = len(results)

        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        risk_score = int((malicious_count / total_count) * 100) if total_count > 0 else 0

        # Update threat record
        db.update_threat(sg_id, {
            "detection_flag": detection_flag,
            "detection_status": "completed",
            "detection_results": detection_results,
            "execution_times": execution_times,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
            "risk_score": risk_score,
            "detected_at": datetime.utcnow().isoformat(),
        })

        is_mal = detection_flag == "malicious"
        stats.inc_success(is_malicious=is_mal)
        logger.info(f"[{stats.done}/{stats.total}] {skill_id}: {detection_flag} ({detection_results})")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {skill_id} FAILED: {e}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Re-scan error skills with empty detection_results")
    parser.add_argument("--skillguard-url", type=str, default=None)
    parser.add_argument("--workers", type=int, default=WORKERS)
    parser.add_argument("--include-partial", action="store_true",
                        help="Also re-scan error records that have partial results")
    args = parser.parse_args()

    db = get_db_manager()
    client = SkillGuardClient(api_url=args.skillguard_url)

    if not client.check_health():
        logger.error(f"SkillGuard API not available at {client.api_url}, exiting")
        return

    # Find error records
    query = {"detection_flag": "error"}
    if not args.include_partial:
        # Only re-scan records with empty detection_results (the 404 bug ones)
        query["$or"] = [
            {"detection_results": {}},
            {"detection_results": {"$exists": False}},
        ]

    pending = list(db.threats.find(
        query,
        {"sg_id": 1, "id": 1, "updated_at_version": 1, "local_path": 1, "_id": 0}
    ))

    total = len(pending)
    logger.info("=" * 60)
    logger.info(f"Error Re-scan")
    logger.info(f"Total: {total} error skills to re-scan")
    logger.info(f"Workers: {args.workers}")
    logger.info(f"SkillGuard API: {client.api_url}")
    logger.info(f"Include partial: {args.include_partial}")
    logger.info("=" * 60)

    if total == 0:
        logger.info("Nothing to do.")
        return

    stats = Stats(total)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = []
        for doc in pending:
            if SHUTDOWN:
                break
            futures.append(pool.submit(rescan_one, doc, stats, args.skillguard_url))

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
    logger.info(f"Error Re-scan Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Total: {total}")
    logger.info(f"  Success: {stats.success}")
    logger.info(f"  Failed: {stats.failed}")
    logger.info(f"  Malicious: {stats.malicious}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
