#!/usr/bin/env python3
"""
Re-scan all clawhub skills with skillguard_scan tool (parallel).

Iterates over all clawhub records in DB that have detection_status=completed,
calls SkillGuard API with detect_tools=["skillguard_scan"], then:
  - Updates threats table: appends skillguard_scan to detection_results,
    execution_times, recalculates counts and risk_score
  - Inserts details table: one new record for skillguard_scan

Features:
  - Sharding: --shard N/M splits workload across multiple processes
  - Rate limit detection: pauses when Claude Code session limit is hit,
    auto-resumes after reset
  - Graceful shutdown: SIGINT/SIGTERM stops after current skills
"""

import argparse
import hashlib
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

# Rate limit detection
RATE_LIMIT_PATTERNS = [
    "rate limit", "too many requests", "overloaded", "usage limit",
    "capacity", "quota", "try again later", "429", "throttl",
    "hit your limit", "resets",
]
RATE_LIMIT_PROBE_INTERVAL = 1800  # 30 min between probes
MAX_CONSECUTIVE_ERRORS = 3  # Treat as rate limit after N consecutive errors


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, will stop after current skills...")
    SHUTDOWN = True

signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


class RateLimiter:
    """Detects Claude Code session limits and pauses/resumes workers."""

    def __init__(self, probe_interval: int = RATE_LIMIT_PROBE_INTERVAL, skillguard_url: str = None):
        self._gate = threading.Event()
        self._gate.set()  # Start open
        self._handle_lock = threading.Lock()
        self._consecutive_errors = 0
        self._error_lock = threading.Lock()
        self.probe_interval = probe_interval
        self.paused_count = 0
        self._skillguard_url = skillguard_url

    def wait(self):
        """Block until rate limit clears. Called by each worker before scanning."""
        self._gate.wait()

    def record_success(self):
        """Reset consecutive error counter on successful scan."""
        with self._error_lock:
            self._consecutive_errors = 0

    def check_and_pause(self, flag: int, report: str, execution_time: float = 0) -> bool:
        """
        Check if scan result indicates rate limiting.
        Returns True if rate limited (caller should skip saving to DB).
        """
        if flag not in (2, 3):
            self.record_success()
            return False

        is_limited = self._is_rate_limit_error(report)

        # Fast failure with exit code 1 is a strong signal of rate limiting
        # Normal scan errors take 30-600s; rate limit returns in <10s
        if not is_limited and flag == 3 and execution_time < 15:
            is_limited = "exit code 1" in (report or "").lower()

        with self._error_lock:
            self._consecutive_errors += 1
            consecutive = self._consecutive_errors

        if not is_limited and consecutive < MAX_CONSECUTIVE_ERRORS:
            return False

        if consecutive >= MAX_CONSECUTIVE_ERRORS and not is_limited:
            logger.warning(
                f"{consecutive} consecutive errors detected, treating as rate limit"
            )

        self._pause_and_wait()
        return True

    def _is_rate_limit_error(self, report: str) -> bool:
        if not report:
            return False
        text = report.lower()
        return any(p in text for p in RATE_LIMIT_PATTERNS)

    def _pause_and_wait(self):
        """Pause all workers and wait for rate limit reset. Only one thread handles this."""
        acquired = self._handle_lock.acquire(blocking=False)
        if not acquired:
            # Another thread is already handling it, just wait
            self._gate.wait()
            return

        try:
            self._gate.clear()
            self.paused_count += 1
            logger.warning(
                f"Rate limit detected (pause #{self.paused_count}). "
                f"All workers paused. Probing every {self.probe_interval // 60} min..."
            )

            while not SHUTDOWN:
                time.sleep(self.probe_interval)

                # Probe: send a real request to check if limit has reset
                logger.info("Probing: sending test request...")
                probe_ok = self._probe_skillguard()
                if probe_ok:
                    logger.info("Probe succeeded, resuming all workers")
                    with self._error_lock:
                        self._consecutive_errors = 0
                    break
                else:
                    logger.warning(
                        f"Probe failed, still rate limited. "
                        f"Waiting another {self.probe_interval // 60} min..."
                    )

            self._gate.set()
        finally:
            self._handle_lock.release()

    def _probe_skillguard(self) -> bool:
        """Send a real detection request to check if Claude quota has reset."""
        try:
            from skillguard_client import SkillGuardClient
            client = SkillGuardClient(api_url=self._skillguard_url)
            # Use a known skill for probing
            success, results = client.detect_skill(
                "/app/skillguard/packages/SkillMonitor/clawhub-mathHelper-math-calculator/v1.0.0",
                "probe-test",
                detect_tools=["skillguard_scan"]
            )
            if results and "skillguard_scan" in results:
                flag = results["skillguard_scan"].get("flag", 3)
                report = results["skillguard_scan"].get("report", "")
                if flag in (0, 1):
                    return True
                if self._is_rate_limit_error(report):
                    return False
                # flag=3 but not rate limit pattern — might be transient error, try anyway
                return True
            return False
        except Exception as e:
            logger.warning(f"Probe request failed: {e}")
            return False


class RescanStats:
    """Thread-safe counters."""
    def __init__(self, total):
        self.total = total
        self.success = 0
        self.failed = 0
        self.skipped = 0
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

    def inc_skipped(self):
        with self._lock:
            self.skipped += 1

    @property
    def done(self):
        with self._lock:
            return self.success + self.failed + self.skipped

    def log_progress(self):
        with self._lock:
            done = self.success + self.failed + self.skipped
            elapsed = time.time() - self.start_time
            rate = self.success / elapsed if elapsed > 0 else 0
            remaining = self.total - done
            eta = remaining / rate / 60 if rate > 0 else 0
            logger.info(
                f"Progress: {done}/{self.total} ({done*100/self.total:.1f}%) | "
                f"ok:{self.success} fail:{self.failed} skip:{self.skipped} mal:{self.malicious} | "
                f"Rate:{rate:.2f}/s | ETA:{eta:.0f}min"
            )


# Global rate limiter (set per main())
_rate_limiter: RateLimiter = None


def rescan_one(doc, stats, skillguard_url=None):
    """Run skillguard_scan on one skill, update DB."""
    _rate_limiter.wait()
    if SHUTDOWN:
        return

    client = SkillGuardClient(api_url=skillguard_url)
    db = get_db_manager()

    sg_id = doc["sg_id"]
    skill_id = doc["id"]
    updated_at = doc["updated_at_version"]
    skill_path = doc["local_path"]

    try:
        # ClawHub re-scan: run the full tool set (skill_security already ran in the
        # incremental profile; llm_guard + skillguard_scan are being back-filled).
        # No tool_profile => the server runs exactly these (admin toggles all on).
        success, results = client.detect_skill(
            skill_path, skill_id,
            detect_tools=["skill_security_scan", "llm_guard", "skillguard_scan"],
        )

        if not results:
            raise RuntimeError("No results returned")

        # Rate-limit guard keyed on skillguard_scan (the Claude-SDK tool that throttles)
        sg = results.get("skillguard_scan")
        if sg and _rate_limiter.check_and_pause(sg["flag"], sg.get("report", ""), sg.get("execution_time", 0)):
            stats.inc_skipped()
            logger.warning(f"[{stats.done}/{stats.total}] {skill_id}: skipped (rate limit)")
            return

        # ── Merge ALL returned tool results in-place (by sg_id), never recreate ──
        current = db.threats.find_one(
            {"sg_id": sg_id},
            {"detection_results": 1, "execution_times": 1, "_id": 0}
        )
        detection_results = current.get("detection_results", {}) if current else {}
        execution_times = current.get("execution_times", {}) if current else {}

        _now = datetime.utcnow().isoformat()
        for tool_name, td in results.items():
            detection_results[tool_name] = td["flag"]
            execution_times[tool_name] = td.get("execution_time", 0)
            # Upsert detail per (sg_id, tool) — replace, never duplicate
            db.details.update_one(
                {"sg_id": sg_id, "tool_name": tool_name},
                {"$set": {
                    "sg_id": sg_id,
                    "id": skill_id,
                    "updated_at_version": updated_at,
                    "tool_name": tool_name,
                    "result": td["flag"],
                    "report": td.get("report", ""),
                    "execution_time": td.get("execution_time", 0),
                    "detection_time": _now,
                }},
                upsert=True,
            )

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

        _rate_limiter.record_success()
        is_mal = detection_flag == "malicious"
        stats.inc_success(is_malicious=is_mal)
        logger.info(f"[{stats.done}/{stats.total}] {skill_id}: flag={detection_flag} tools={list(results.keys())}")

        if stats.done % 20 == 0:
            stats.log_progress()

    except Exception as e:
        stats.inc_failed()
        logger.error(f"[{stats.done}/{stats.total}] {skill_id} FAILED: {e}")


def _shard_filter(docs, shard_index, shard_total):
    """Filter docs by consistent hash so each shard gets a unique subset."""
    if shard_total <= 1:
        return docs
    return [
        d for d in docs
        if int(hashlib.md5(d["id"].encode()).hexdigest(), 16) % shard_total == shard_index
    ]


def main():
    global _rate_limiter

    parser = argparse.ArgumentParser(description="Re-scan clawhub skills with skillguard_scan")
    parser.add_argument(
        "--shard", type=str, default=None,
        help="Shard spec: N/M (e.g. 0/2 = first half, 1/2 = second half)"
    )
    parser.add_argument(
        "--skillguard-url", type=str, default=None,
        help="Override SkillGuard API URL (e.g. http://skillguard:8004)"
    )
    parser.add_argument(
        "--workers", type=int, default=None,
        help="Override number of parallel workers"
    )
    parser.add_argument(
        "--probe-interval", type=int, default=RATE_LIMIT_PROBE_INTERVAL,
        help=f"Seconds between rate limit probes (default: {RATE_LIMIT_PROBE_INTERVAL})"
    )
    args = parser.parse_args()

    skillguard_url = args.skillguard_url
    workers = args.workers or WORKERS
    _rate_limiter = RateLimiter(probe_interval=args.probe_interval, skillguard_url=skillguard_url)

    shard_index, shard_total = 0, 1
    if args.shard:
        parts = args.shard.split("/")
        shard_index, shard_total = int(parts[0]), int(parts[1])

    db = get_db_manager()
    client = SkillGuardClient(api_url=skillguard_url)

    if not client.check_health():
        logger.error(f"SkillGuard API not available at {client.api_url}, exiting")
        return

    # ClawHub skills to back-fill with the full tool set. RESCAN_SINCE bounds to the
    # last N days (created_at is a string, ISO sorts lexicographically); download
    # must have completed (files on disk). Newest first.
    query = {
        "platform": "ClawHub",
        "download_status": "completed",
        # Skip skills already back-filled with BOTH tools (resume-friendly on restart)
        "$or": [
            {"detection_results.llm_guard": {"$exists": False}},
            {"detection_results.skillguard_scan": {"$exists": False}},
        ],
    }
    since = os.getenv("RESCAN_SINCE")
    if since:
        query["created_at"] = {"$gte": since}
    pending = list(db.threats.find(
        query,
        {
            "sg_id": 1, "id": 1, "updated_at_version": 1,
            "local_path": 1, "_id": 0,
        }
    ).sort("discovered_at", -1))
    limit = int(os.getenv("RESCAN_LIMIT", "0"))
    if limit > 0:
        pending = pending[:limit]

    if shard_total > 1:
        pending = _shard_filter(pending, shard_index, shard_total)

    total = len(pending)
    shard_label = f" (shard {shard_index}/{shard_total})" if shard_total > 1 else ""
    logger.info("=" * 60)
    logger.info(f"SkillGuard Re-scan (Parallel){shard_label}")
    logger.info(f"Total: {total} clawhub skills")
    logger.info(f"Workers: {workers}")
    logger.info(f"SkillGuard API: {client.api_url}")
    logger.info(f"Rate limit probe interval: {args.probe_interval}s")
    logger.info("=" * 60)

    if total == 0:
        logger.info("Nothing to do.")
        return

    stats = RescanStats(total)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for doc in pending:
            if SHUTDOWN:
                break
            futures.append(pool.submit(rescan_one, doc, stats, skillguard_url))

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
    logger.info(f"SkillGuard Re-scan Complete{shard_label}")
    logger.info(f"Duration: {elapsed:.0f}s ({elapsed/60:.1f}min)")
    logger.info(f"Total: {total}")
    logger.info(f"  Success: {stats.success}")
    logger.info(f"  Failed: {stats.failed}")
    logger.info(f"  Skipped (rate limit): {stats.skipped}")
    logger.info(f"  Malicious: {stats.malicious}")
    logger.info(f"  Rate limit pauses: {_rate_limiter.paused_count}")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
