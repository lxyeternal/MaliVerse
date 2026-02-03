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

        # Three independent task loggers with different task_types
        self.pypi_release_logger = PyGuardTaskLogger(task_type="pypi-release")
        self.pypi_update_logger = PyGuardTaskLogger(task_type="pypi-update")
        self.npm_update_logger = PyGuardTaskLogger(task_type="npm-update")

        # Three independent monitors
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

        while self.running:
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

            logger.info(f"[{name}] Waiting {self.check_interval}s ({self.check_interval/60:.1f} min) until next cycle...")

            # Sleep in small increments to allow faster shutdown
            sleep_remaining = self.check_interval
            while sleep_remaining > 0 and self.running:
                time.sleep(min(10, sleep_remaining))
                sleep_remaining -= 10

        logger.info(f"[{name}] Monitor thread stopped")

    def start(self):
        """Start all three monitors in parallel threads."""
        self.running = True

        logger.info("=" * 80)
        logger.info("MaliVerse Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval/60:.1f} minutes)")
        logger.info(f"Mode: Full Parallel Monitoring (3 independent threads)")
        logger.info(f"  - PyPI Release: {MonitorConfig.PYPI_RELEASE_DIR}")
        logger.info(f"  - PyPI Update:  {MonitorConfig.PYPI_UPDATE_DIR}")
        logger.info(f"  - NPM Update:   {MonitorConfig.NPM_UPDATE_DIR}")
        logger.info("=" * 80)

        # Create three threads for parallel monitoring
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
