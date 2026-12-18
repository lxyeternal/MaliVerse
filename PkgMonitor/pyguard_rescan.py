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

from database.mongo_client import PyGuardDBManager, cap_report
from pyguard_client import PyGuardClient
from crawler.utils.depress_file import depresspkg
import shutil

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
# RESCAN_TOOLS=pyguard re-runs pyguard only (the verdict tool); unset = full default set
RESCAN_TOOLS = [t for t in os.getenv("RESCAN_TOOLS", "").split(",") if t] or None
# RESCAN_SELECT=pyguard_error: rows whose verdict is pyguard's error (flag 3);
# default: any row whose package verdict is error/timeout
RESCAN_SELECT = os.getenv("RESCAN_SELECT", "")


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


def _redownload(link, local_path):
    """Download the package archive again to its original path (temp + rename)."""
    if not (link and link.startswith(("http://", "https://")) and local_path):
        raise RuntimeError(f"archive missing and no download link: {local_path}")
    import requests
    from crawler.utils.download import DOWNLOAD_TIMEOUT
    os.makedirs(os.path.dirname(local_path), exist_ok=True)
    tmp = local_path + ".part"
    with requests.get(link, timeout=DOWNLOAD_TIMEOUT, stream=True) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(chunk_size=1 << 16):
                if chunk:
                    f.write(chunk)
    os.replace(tmp, local_path)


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

    # The unzip tree is removed right after every detection (disk policy: archives are
    # retained, unzip trees never are). Re-extract from the retained archive when it is
    # gone, and remove it again once this rescan is done.
    re_extracted = False
    try:
        if not (os.path.isdir(unzip_path) and os.listdir(unzip_path)):
            if not (local_path and os.path.isfile(local_path)):
                # retention deleted the archive: fetch it again from the registry
                _redownload(doc.get("download_link"), local_path)
                logger.info(f"Re-downloaded {pkg_name}=={version}")
            suffix = f"/{pkg_name}/{version}"
            unzip_root = unzip_path[:-len(suffix)] if unzip_path.endswith(suffix) else os.path.dirname(os.path.dirname(unzip_path))
            out = depresspkg(local_path, pkg_name, version, unzip_root)
            if not (out and os.path.isdir(out) and os.listdir(out)):
                raise RuntimeError(f"re-extraction produced nothing: {out}")
            unzip_path = out
            re_extracted = True
            logger.info(f"Re-extracted {pkg_name}=={version} -> {unzip_path}")
    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {pkg_name}=={version} FAILED before detection: {e}")
        return

    try:
        # detect_tools=None => PkgGuard runs the full default set for the manager
        # (pypi: pyguard,bandit4mal,pypiwarehouse,ossgadget,guarddog; npm: pyguard,ossgadget,guarddog)
        success, results = client.detect_package(
            package_path=unzip_path,
            compressed_path=local_path,
            package_name=pkg_name,
            version=version,
            package_manager=pkg_manager,
            detect_tools=RESCAN_TOOLS,
        )

        if not results:
            raise RuntimeError("No results returned")

        # ── Merge ALL returned tool results into threats + details ──
        current = db.threats.find_one(
            {"id": pkg_id},
            {"detection_results": 1, "execution_times": 1, "_id": 0},
        )
        detection_results = current.get("detection_results", {}) if current else {}
        execution_times = current.get("execution_times", {}) if current else {}

        # ISO like every other writer: the remote sync compares updated_at as a
        # string, and "2026-12-17 11:00" sorts before "2026-12-17T03:00"
        now_str = datetime.now().isoformat()
        for tool_name, tool_data in results.items():
            detection_results[tool_name] = tool_data["flag"]
            execution_times[tool_name] = tool_data.get("execution_time", 0)
            tool_report = cap_report(tool_data.get("report", ""))
            db.details.update_one(
                {"id": pkg_id, "tool_name": tool_name},
                {"$set": {
                    "package_name": pkg_name,
                    "version": version,
                    "package_manager": pkg_manager,
                    "tool_name": tool_name,
                    "result": tool_data["flag"],
                    "report": tool_report,
                    "id": pkg_id,
                    "detection_time": now_str,
                    "created_at": now_str,
                    "updated_at": now_str,   # lets the remote sync pick up in-place edits
                }},
                upsert=True,
            )

        malicious_count = sum(1 for v in detection_results.values() if v == 1)
        benign_count = sum(1 for v in detection_results.values() if v == 0)
        timeout_count = sum(1 for v in detection_results.values() if v == 2)
        error_count = sum(1 for v in detection_results.values() if v == 3)
        total_count = len(detection_results)

        from detection_tools import DetectionTools
        detection_flag, flag_rule = DetectionTools.final_verdict(detection_results)

        risk_score = int((malicious_count / total_count) * 100) if total_count > 0 else 0

        db.threats.update_one({"id": pkg_id}, {"$set": {
            "detection_flag": detection_flag,
            "flag_rule": flag_rule,
            "detection_results": detection_results,
            "execution_times": execution_times,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
            "risk_score": risk_score,
            "updated_at": now_str,
        }})

        is_mal = detection_flag == "malicious"
        stats.inc_success(is_malicious=is_mal)
        logger.info(f"[{stats.done}/{stats.total}] {pkg_name}=={version}: flag={detection_flag} tools={list(results.keys())}")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {pkg_name}=={version} FAILED: {e}")
    finally:
        if re_extracted:
            shutil.rmtree(unzip_path, ignore_errors=True)


def main():
    client = PyGuardClient()

    if not client.check_health():
        logger.error("PkgGuard API not available, exiting")
        return

    db = PyGuardDBManager()

    if RESCAN_SELECT == "pyguard_error":
        query = {"detection_flag": "error", "detection_results.pyguard": 3}
    else:
        query = {"detection_flag": {"$in": ["error", "timeout"]}}
    since = os.getenv("RESCAN_SINCE")            # ISO date string, e.g. 2026-06-15 (created_at is stored as a string)
    if since:
        query["created_at"] = {"$gte": since}
    cursor = db.threats.find(
        query,
        {
            "id": 1, "package_name": 1, "version": 1,
            "local_path": 1, "unzip_path": 1, "download_link": 1,
            "package_manager": 1, "_id": 0,
        },
    ).sort("created_at", -1)
    limit = int(os.getenv("RESCAN_LIMIT", "0"))  # 0 = no limit; set small for a test batch
    if limit > 0:
        cursor = cursor.limit(limit)
    pending = list(cursor)

    logger.info(f"Filter: {query}, tools={RESCAN_TOOLS or 'default'}, since={since or '(all)'}, limit={limit or '(none)'}")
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
