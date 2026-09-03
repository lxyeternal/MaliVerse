#!/usr/bin/env python3

import time
import sys
import os
import threading
from pathlib import Path
from loguru import logger

from crawler.pypi_release import ReleaseCollector
from crawler.pypi_update import UpdateCollector
from crawler.npm_update import NPMCollector
from configs.config import MonitorConfig
from database import PyGuardTaskLogger
from runtime_config import get_service_schedule, get_section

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

            try:
                logger.info(f"[{name}] Starting detection cycle...")

                data = monitor.fetch_data()
                if data:
                    monitor.parse_data(data)
                else:
                    logger.warning(f"[{name}] No data fetched from RSS feed")

                logger.info(f"[{name}] Detection cycle completed")

            except Exception as e:
                logger.error(f"[{name}] Error in monitoring cycle: {e}")
                import traceback
                logger.error(traceback.format_exc())

            logger.info(f"[{name}] Waiting {interval}s ({interval/60:.1f} min) until next cycle...")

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

            if enabled:
                try:
                    logger.info(f"[osv-cleanup] running (grace={grace_days}d, dry_run={dry_run})")
                    stats = run_cleanup(grace_days=grace_days, dry_run=dry_run)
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

        threads = [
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
