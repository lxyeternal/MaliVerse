#!/usr/bin/env python3

import time
import sys
import os
import socket

# Safety net: any socket operation without an explicit timeout (a library's internal fetch)
# would otherwise be able to block a monitor thread indefinitely.
socket.setdefaulttimeout(int(os.getenv("SOCKET_DEFAULT_TIMEOUT", "180")))
import threading
from pathlib import Path
from datetime import datetime
from loguru import logger

from crawler.pypi_release import ReleaseCollector
from crawler.pypi_update import UpdateCollector
from crawler.npm_update import NPMCollector
from configs.config import MonitorConfig
from database import PyGuardTaskLogger
from runtime_config import get_service_schedule, get_section
from pkg_queue import PackageQueue
from types import SimpleNamespace

MonitorConfig.ensure_monitor_dirs()
log_file = MonitorConfig.LOGS_DIR / "monitoring.log"
logger.add(
    log_file,
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
)


class MonitoringService:

    def __init__(self, check_interval: int = 600):
        """
        Initialize monitoring service with three independent monitors.

        Args:
            check_interval: Interval between cycles in seconds (default: 600 = 10 minutes)
        """
        self.check_interval = check_interval
        self.running = False

        # Persistent discovery queue (see pkg_queue.py). Discovery polls the feeds every
        # DISCOVER_INTERVAL_SEC regardless of how long processing takes, so nothing that
        # ever appeared in a feed is lost.
        self.queue = PackageQueue()
        self.discover_interval = int(os.getenv("DISCOVER_INTERVAL_SEC", "60"))
        from pkg_queue import MAX_AGE_HOURS
        self.queue_max_age_hours = MAX_AGE_HOURS
        # Max entries handed to parse_data per processing cycle (≈ the feed window sizes)
        self.batch_size = {"pypi-release": 40, "pypi-update": 100, "npm-update": 100}

        # Task loggers
        self.pypi_release_logger = PyGuardTaskLogger(task_type="pypi-release")
        self.pypi_update_logger = PyGuardTaskLogger(task_type="pypi-update")
        self.npm_update_logger = PyGuardTaskLogger(task_type="npm-update")

        # Monitors
        self.pypi_release_monitor = ReleaseCollector(
            "https://pypi.org/rss/packages.xml",
            task_logger=self.pypi_release_logger
        )
        self.pypi_update_monitor = UpdateCollector(
            "https://pypi.org/rss/updates.xml",
            task_logger=self.pypi_update_logger
        )
        self.npm_update_monitor = NPMCollector(
            "https://registry.npmjs.org/-/rss",
            task_logger=self.npm_update_logger
        )

    def _run_discovery_loop(self, name: str, monitor):
        """Poll the feed frequently and push every entry into the persistent queue."""
        logger.info(f"[{name}] Discovery thread started (every {self.discover_interval}s)")
        sched_key = {
            "pypi-release": "pkgmonitor_pypi_release",
            "pypi-update": "pkgmonitor_pypi_update",
            "npm-update": "pkgmonitor_npm",
        }.get(name, "pkgmonitor_" + name.replace("-", "_"))
        tick = 0
        while self.running:
            enabled, _ = get_service_schedule(sched_key, self.check_interval)
            if enabled:
                try:
                    data = monitor.fetch_data()
                    if data and getattr(data, "entries", None):
                        new = self.queue.enqueue_entries(name, data.entries)
                        c = self.queue.counts(name)
                        if new:
                            logger.info(f"[{name}] discovery: {new} new entries queued "
                                        f"(pending={c['pending']}, processing={c['processing']})")
                    else:
                        logger.warning(f"[{name}] discovery: feed returned no entries")
                except Exception as e:
                    logger.error(f"[{name}] discovery error: {e}")
                tick += 1
                if tick % 10 == 0:   # every ~10 min: expire old backlog
                    try:
                        ex = self.queue.expire_old(name)
                        if ex:
                            logger.warning(f"[{name}] backlog policy: {ex} entries older than "
                                           f"{self.queue_max_age_hours}h marked expired (not processed)")
                    except Exception as e:
                        logger.warning(f"[{name}] expire_old failed: {e}")
                if tick % 60 == 0:   # roughly hourly: housekeeping + coverage report
                    try:
                        st = self.queue.requeue_stale(name)
                        pg = self.queue.purge_done()
                        c = self.queue.counts(name)
                        logger.info(f"[{name}] hourly queue report: pending={c['pending']} processing={c['processing']} "
                                    f"expired_last_hour={self.queue.expired_last_hours(name, 1)} "
                                    f"requeued_stale={st} purged={pg}")
                    except Exception as e:
                        logger.warning(f"[{name}] queue housekeeping failed: {e}")
            remaining = self.discover_interval
            while remaining > 0 and self.running:
                time.sleep(min(5, remaining))
                remaining -= 5
        logger.info(f"[{name}] Discovery thread stopped")

    def _run_monitor_loop(self, name: str, monitor, package_dir: Path):
        """
        Run a single monitor in an independent loop.
        Each monitor runs on its own schedule, independent of others.
        """
        logger.info(f"[{name}] Monitor thread started")
        logger.info(f"[{name}] Package dir: {package_dir}")
        logger.info(f"[{name}] Check interval: {self.check_interval}s ({self.check_interval/60:.1f} min)")

        # Each of the 3 monitors gets its own scheduler key → independent enable/interval.
        sched_key = {
            "pypi-release": "pkgmonitor_pypi_release",
            "pypi-update": "pkgmonitor_pypi_update",
            "npm-update": "pkgmonitor_npm",
        }.get(name, "pkgmonitor_" + name.replace("-", "_"))

        while self.running:
            # Runtime scheduler control (admin config; no rebuild). Defaults = current behavior.
            enabled, interval = get_service_schedule(sched_key, self.check_interval)
            if not enabled:
                logger.info(f"[{name}] paused via config; re-checking in 60s")
                sleep_remaining = 60
                while sleep_remaining > 0 and self.running:
                    time.sleep(min(10, sleep_remaining))
                    sleep_remaining -= 10
                continue

            batch = []
            try:
                batch_id = f"{name}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
                batch = self.queue.claim_batch(name, self.batch_size.get(name, 50), batch_id)
                if batch:
                    c = self.queue.counts(name)
                    logger.info(f"[{name}] Starting detection cycle: {len(batch)} queued entries "
                                f"(still pending={c['pending']})")
                    # parse_data() expects a feed-like object with .entries — unchanged pipeline
                    monitor.parse_data(SimpleNamespace(entries=batch))
                    self.queue.finish(batch, "done")
                    logger.info(f"[{name}] Detection cycle completed")
                    batch = []
            except Exception as e:
                logger.error(f"[{name}] Error in monitoring cycle: {e}")
                import traceback
                logger.error(traceback.format_exc())
                if batch:
                    self.queue.requeue(batch)
                    logger.warning(f"[{name}] batch of {len(batch)} returned to the queue")

            # Backlog present -> keep going (short breather); empty queue -> configured interval
            if self.queue.counts(name)["pending"] > 0:
                interval = min(interval, 5)
            else:
                logger.info(f"[{name}] Queue empty; waiting {interval}s until next check...")

            # Sleep in small increments; re-read config so pause / interval
            # changes take effect within ~30s instead of a full cycle.
            sleep_remaining = interval
            while sleep_remaining > 0 and self.running:
                time.sleep(min(10, sleep_remaining))
                sleep_remaining -= 10
                if sleep_remaining % 30 == 0:
                    still_enabled, interval = get_service_schedule(sched_key, self.check_interval)
                    if not still_enabled:
                        break

        logger.info(f"[{name}] Monitor thread stopped")

    def _run_osv_cleanup_loop(self):
        """Daily grace + OSV retention cleanup (see osv_retention.py).

        Config lives in settings.scheduler.pkgmonitor_osv_cleanup:
          {enabled, interval_sec (default 86400=daily), grace_days (10), dry_run}
        dry_run defaults True so the first activation only logs what it *would*
        delete; flip it to false in /admin/config once the numbers look right.
        """
        from osv_retention import run_cleanup
        default_interval = 86400  # daily
        logger.info("[osv-cleanup] retention thread started")
        while self.running:
            enabled, interval = get_service_schedule(
                "pkgmonitor_osv_cleanup", default_interval, default_enabled=True)
            cfg = (get_section("scheduler", {}) or {}).get("pkgmonitor_osv_cleanup", {}) or {}
            grace_days = int(cfg.get("grace_days", 10))
            dry_run = bool(cfg.get("dry_run", True))
            keep_only_malicious = bool(cfg.get("keep_only_malicious", True))

            if enabled:
                try:
                    logger.info(f"[osv-cleanup] running (grace={grace_days}d, dry_run={dry_run}, "
                                f"keep_only_malicious={keep_only_malicious})")
                    stats = run_cleanup(grace_days=grace_days, dry_run=dry_run,
                                        keep_only_malicious=keep_only_malicious)
                    logger.info(f"[osv-cleanup] cycle done: {stats}")
                except Exception as e:
                    logger.error(f"[osv-cleanup] error: {e}")
                    import traceback
                    logger.error(traceback.format_exc())
            else:
                logger.info("[osv-cleanup] disabled via config")

            sleep_remaining = interval
            while sleep_remaining > 0 and self.running:
                time.sleep(min(30, sleep_remaining))
                sleep_remaining -= 30

    def start(self):
        """Start all three monitors in parallel threads."""
        self.running = True

        logger.info("=" * 80)
        logger.info("MaliVerse Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval/60:.1f} minutes)")
        logger.info(f"Mode: Full Monitor (PyPI Release + PyPI Update + NPM)")
        logger.info(f"  - PyPI Release: {MonitorConfig.PYPI_RELEASE_DIR}")
        logger.info(f"  - PyPI Update:  {MonitorConfig.PYPI_UPDATE_DIR}")
        logger.info(f"  - NPM Update:   {MonitorConfig.NPM_UPDATE_DIR}")
        logger.info("=" * 80)

        # Nothing can legitimately be mid-flight at startup: put any 'processing' entries
        # (left by a restart during a cycle) back to pending so they are not lost.
        try:
            reset = self.queue.requeue_all_processing()
            if reset:
                logger.info(f"Queue: {reset} entries left in 'processing' by a previous run were requeued")
        except Exception as e:
            logger.warning(f"Queue startup reset failed: {e}")

        threads = [
            threading.Thread(target=self._run_discovery_loop, args=("pypi-release", self.pypi_release_monitor), name="PyPI-Release-Discovery"),
            threading.Thread(target=self._run_discovery_loop, args=("pypi-update", self.pypi_update_monitor), name="PyPI-Update-Discovery"),
            threading.Thread(target=self._run_discovery_loop, args=("npm-update", self.npm_update_monitor), name="NPM-Update-Discovery"),
            threading.Thread(
                target=self._run_monitor_loop,
                args=("pypi-release", self.pypi_release_monitor, MonitorConfig.PYPI_RELEASE_DIR),
                name="PyPI-Release-Monitor"
            ),
            threading.Thread(
                target=self._run_monitor_loop,
                args=("pypi-update", self.pypi_update_monitor, MonitorConfig.PYPI_UPDATE_DIR),
                name="PyPI-Update-Monitor"
            ),
            threading.Thread(
                target=self._run_monitor_loop,
                args=("npm-update", self.npm_update_monitor, MonitorConfig.NPM_UPDATE_DIR),
                name="NPM-Update-Monitor"
            ),
            threading.Thread(
                target=self._run_osv_cleanup_loop,
                name="OSV-Retention-Cleanup"
            ),
        ]

        # Start all threads
        for t in threads:
            t.daemon = True
            t.start()
            logger.info(f"Started thread: {t.name}")
            # Stagger thread starts by 5 seconds to avoid simultaneous API calls
            time.sleep(5)

        # Main thread waits for shutdown signal
        try:
            while self.running:
                # Check if all threads are alive
                alive_threads = [t for t in threads if t.is_alive()]
                if len(alive_threads) < len(threads):
                    dead_threads = [t.name for t in threads if not t.is_alive()]
                    logger.warning(f"Some monitor threads have died: {dead_threads}")

                time.sleep(30)  # Check thread health every 30 seconds

        except KeyboardInterrupt:
            logger.info("Received shutdown signal, stopping all monitors...")
            self.running = False

            # Wait for threads to finish
            for t in threads:
                t.join(timeout=30)
                if t.is_alive():
                    logger.warning(f"Thread {t.name} did not stop gracefully")

        logger.info("MaliVerse Monitoring Service Stopped")


def main():
    check_interval = int(os.getenv('MONITOR_CHECK_INTERVAL', '600'))  # Default: 10 minutes

    logger.info(f"Starting MaliVerse Monitoring Service")
    logger.info(f"Environment: {'Docker' if MonitorConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval/60:.1f} minutes)")

    service = MonitoringService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()
