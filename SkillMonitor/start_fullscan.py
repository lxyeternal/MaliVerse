#!/usr/bin/env python3
"""
Weekly SkillsMP full scan scheduler.

Runs as an independent long-lived process alongside start_monitoring.py.
On each cycle:
  1. Check when the last full scan ran (by newest dir under skillsmp_data/)
  2. If last scan >= FULLSCAN_INTERVAL_DAYS old, run skillsmp_fullscan.py
  3. After fullscan, run batch_process.py pointing at today's dir
  4. Sleep until the next cycle

Environment:
  FULLSCAN_INTERVAL_DAYS  Days between scans (default: 7)
  FULLSCAN_CHECK_INTERVAL Seconds between wakeups to re-check (default: 3600)
"""

import os
import sys
import time
import signal
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from runtime_config import get_section

SkillMonitorConfig.ensure_dirs()

logger.add(
    SkillMonitorConfig.LOGS_DIR / "fullscan_loop.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
)

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "skillsmp_data"

INTERVAL_DAYS = int(os.getenv("FULLSCAN_INTERVAL_DAYS", "7"))
CHECK_INTERVAL = int(os.getenv("FULLSCAN_CHECK_INTERVAL", "3600"))

SHUTDOWN = False


def _signal_handler(sig, frame):
    global SHUTDOWN
    logger.warning("Shutdown signal received, will exit after current cycle...")
    SHUTDOWN = True


signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


def _latest_scan_date() -> datetime | None:
    """Return the datetime of the newest scan directory, or None."""
    if not DATA_DIR.exists():
        return None
    dated = []
    for d in DATA_DIR.iterdir():
        if not d.is_dir():
            continue
        try:
            dated.append(datetime.strptime(d.name, "%Y-%m-%d"))
        except ValueError:
            continue
    return max(dated) if dated else None


def _should_run(interval_days: int = INTERVAL_DAYS) -> bool:
    last = _latest_scan_date()
    if last is None:
        logger.info("No previous fullscan found, running now")
        return True
    age = datetime.utcnow() - last
    threshold = timedelta(days=interval_days)
    if age >= threshold:
        logger.info(
            f"Last fullscan: {last.date()} ({age.days}d old), threshold {interval_days}d, running"
        )
        return True
    logger.info(
        f"Last fullscan: {last.date()} ({age.days}d old), threshold {interval_days}d, skip"
    )
    return False


def _run(cmd: list, env_extra: dict = None) -> bool:
    logger.info(f"Exec: {' '.join(cmd)}")
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    try:
        result = subprocess.run(cmd, cwd=BASE_DIR, env=env, check=False)
        if result.returncode != 0:
            logger.error(f"Command exited with code {result.returncode}: {' '.join(cmd)}")
            return False
        return True
    except Exception as e:
        logger.error(f"Command failed: {e}")
        return False


def run_cycle():
    """Run one fullscan + batch_process cycle."""
    today = datetime.utcnow().strftime("%Y-%m-%d")
    logger.info("=" * 60)
    logger.info(f"Starting fullscan cycle for {today}")
    logger.info("=" * 60)

    # Phase 1: metadata collection
    if not _run([sys.executable, "skillsmp_fullscan.py"]):
        logger.error("skillsmp_fullscan.py failed, skipping batch_process")
        return

    # Phase 2: download + detection against today's dated dir
    if not _run(
        [sys.executable, "batch_process.py"],
        env_extra={"FULLSCAN_DATA_DIR": today},
    ):
        logger.error("batch_process.py failed")
        return

    logger.info(f"Fullscan cycle {today} complete")


def main():
    logger.info("=" * 60)
    logger.info("SkillsMP Fullscan Scheduler Started")
    logger.info(f"Interval: {INTERVAL_DAYS} days")
    logger.info(f"Check interval: {CHECK_INTERVAL} seconds")
    logger.info(f"Data directory: {DATA_DIR}")
    logger.info("=" * 60)

    while not SHUTDOWN:
        try:
            # Admin runtime control (settings.scheduler.skillmonitor_fullscan).
            sched = (get_section("scheduler", {}) or {}).get("skillmonitor_fullscan", {})
            if not sched.get("enabled", True):
                logger.info("[scheduler] skillmonitor fullscan disabled via config — skipping")
            elif _should_run(int(sched.get("interval_days", INTERVAL_DAYS))):
                run_cycle()
        except Exception as e:
            logger.error(f"Cycle error: {e}")
            import traceback
            logger.error(traceback.format_exc())

        if SHUTDOWN:
            break

        logger.info(f"Sleeping {CHECK_INTERVAL}s until next check...")
        for _ in range(CHECK_INTERVAL):
            if SHUTDOWN:
                break
            time.sleep(1)

    logger.info("Fullscan scheduler stopped")


if __name__ == "__main__":
    main()
