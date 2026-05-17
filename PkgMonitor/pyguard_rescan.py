#!/usr/bin/env python3
"""
Re-scan packages where pyguard tool returned error (flag=3).

Calls PkgGuard API with detect_tools=["pyguard"], then updates
pyguard_threats and pyguard_details collections.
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

from database.mongo_client import PyGuardDBManager
from pyguard_client import PyGuardClient

LOG_DIR = "/app/pkgmonitor/logs"
os.makedirs(LOG_DIR, exist_ok=True)

logger.add(
    os.path.join(LOG_DIR, "pyguard_rescan.log"),
    rotation="500 MB",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

SHUTDOWN = False
WORKERS = int(os.getenv("RESCAN_WORKERS", "4"))


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, will stop after current packages...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


class RescanStats:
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
    """Re-run pyguard on one package, update DB."""
    client = PyGuardClient()
    db = PyGuardDBManager()

    pkg_id = doc["id"]
    pkg_name = doc["package_name"]
    version = doc["version"]
    unzip_path = doc["unzip_path"]
    local_path = doc["local_path"]
    pkg_manager = doc.get("package_manager", "pypi")

    try:
        success, results = client.detect_package(
            package_path=unzip_path,
            compressed_path=local_path,
            package_name=pkg_name,
            version=version,
            package_manager=pkg_manager,
            detect_tools=["pyguard"],
        )

        if not results or "pyguard" not in results:
            raise RuntimeError("No pyguard result returned")

        tool_data = results["pyguard"]
        flag = tool_data["flag"]
        report = tool_data["report"]
        execution_time = tool_data["execution_time"]

        # ── Update threats table ──
        current = db.threats.find_one(
            {"id": pkg_id},
            {"detection_results": 1, "execution_times": 1, "_id": 0},
        )

        detection_results = current.get("detection_results", {}) if current else {}
        execution_times = current.get("execution_times", {}) if current else {}

        detection_results["pyguard"] = flag
        execution_times["pyguard"] = execution_time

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

        db.threats.update_one({"id": pkg_id}, {"$set": {
            "detection_flag": detection_flag,
            "detection_results": detection_results,
            "execution_times": execution_times,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
            "risk_score": risk_score,
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }})

        # ── Upsert details table ──
        db.details.update_one(
            {"id": pkg_id, "tool_name": "pyguard"},
            {"$set": {
                "package_name": pkg_name,
                "version": version,
                "package_manager": pkg_manager,
                "tool_name": "pyguard",
                "result": flag,
                "report": report,
                "id": pkg_id,
                "detection_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }},
            upsert=True,
        )

        is_mal = flag == 1
        stats.inc_success(is_malicious=is_mal)
        logger.info(f"[{stats.done}/{stats.total}] {pkg_name}=={version}: flag={flag}")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {pkg_name}=={version} FAILED: {e}")


def main():
    client = PyGuardClient()

    if not client.check_health():
        logger.error("PkgGuard API not available, exiting")
        return

    db = PyGuardDBManager()

    pending = list(db.threats.find(
        {"detection_results.pyguard": 3},
        {
            "id": 1, "package_name": 1, "version": 1,
            "local_path": 1, "unzip_path": 1,
            "package_manager": 1, "_id": 0,
        },
    ).sort("created_at", -1))

    total = len(pending)
    logger.info("=" * 60)
    logger.info("PyGuard Re-scan (pyguard tool errors)")
    logger.info(f"Total: {total} packages")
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
    logger.info("PyGuard Re-scan Complete")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Total: {total}")
    logger.info(f"  Success: {stats.success}")
    logger.info(f"  Failed: {stats.failed}")
    logger.info(f"  Malicious: {stats.malicious}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
