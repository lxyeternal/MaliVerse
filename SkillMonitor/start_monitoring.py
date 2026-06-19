#!/usr/bin/env python3

import time
import os
import signal
from pathlib import Path
from loguru import logger

# Auto-reap zombie child processes (Chrome/chromedriver)
signal.signal(signal.SIGCHLD, signal.SIG_IGN)

from configs.config import SkillMonitorConfig
from crawler.skill_collector import SkillCollector
from crawler.clawhub_collector import ClawHubCollector
from database import SkillGuardTaskLogger
from runtime_config import get_service_schedule, get_section

SkillMonitorConfig.ensure_dirs()

# Download log - records API scanning and GitHub downloading
logger.add(
    SkillMonitorConfig.LOGS_DIR / "download.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
    filter=lambda record: "detection" not in record["extra"],
)

# Detection log - records detection results from SkillGuard API
logger.add(
    SkillMonitorConfig.LOGS_DIR / "detection.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
    filter=lambda record: "detection" in record["extra"],
)


class SkillMonitorService:

    def __init__(self, check_interval: int = None):
        self.check_interval = check_interval or SkillMonitorConfig.SCAN_INTERVAL
        self.task_logger = SkillGuardTaskLogger()
        self.collector = SkillCollector(task_logger=self.task_logger)
        self.clawhub_collector = ClawHubCollector(task_logger=self.task_logger)
        self.running = False

    def start(self):
        self.running = True

        logger.info("=" * 80)
        logger.info("MaliVerse SkillMonitor Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval / 60:.0f} minutes)")
        logger.info(f"SkillsMP API: {SkillMonitorConfig.SKILLSMP_API_URL}")
        logger.info(f"ClawHub API: {SkillMonitorConfig.CLAWHUB_API_BASE}")
        logger.info(f"Packages dir: {SkillMonitorConfig.PACKAGES_DIR}")
        logger.info(f"SkillGuard API: {SkillMonitorConfig.SKILLGUARD_API_URL}")
        logger.info("=" * 80)

        try:
            while self.running:
                task_id = None

                # Runtime scheduler control (admin config; no rebuild needed).
                # Defaults reproduce current behavior when unset.
                enabled, interval = get_service_schedule("skillmonitor_incremental", self.check_interval)
                if not enabled:
                    logger.info("[scheduler] skillmonitor incremental paused via config; re-checking in 60s")
                    time.sleep(60)
                    continue

                # Per-source toggles (SkillsMP is high-volume/costly — can be disabled
                # independently while ClawHub keeps running). Default True = current behavior.
                src = (get_section("sources", {}) or {}).get("skillmonitor", {})
                clawhub_on = bool(src.get("clawhub", True))
                skillsmp_on = bool(src.get("skillsmp", True))

                try:
                    logger.info("Starting scan cycle...")

                    # Create task at cycle start
                    task_id = self.task_logger.create_task(
                        task_type="scan",
                        trigger_source="cron",
                    )

                    # ── Source 1: ClawHub (priority — run first) ──
                    if clawhub_on:
                        logger.info("[ClawHub] Fetching new skills...")
                        clawhub_skills = self.clawhub_collector.fetch_recent()
                        if clawhub_skills:
                            self.clawhub_collector.parse_data(clawhub_skills, task_id=task_id)
                            logger.info(f"[ClawHub] {len(clawhub_skills)} new skills processed")
                        else:
                            logger.info("[ClawHub] No new skills")
                    else:
                        logger.info("[ClawHub] source disabled via config — skipping")

                    # ── Source 2: SkillsMP ──
                    if skillsmp_on:
                        logger.info("[SkillsMP] Fetching new skills...")
                        skills = self.collector.fetch_recent()
                        if skills:
                            self.collector.parse_data(skills, task_id=task_id)
                            logger.info(f"[SkillsMP] {len(skills)} new skills processed")
                        else:
                            logger.info("[SkillsMP] No new skills")
                    else:
                        logger.info("[SkillsMP] source disabled via config — skipping")

                    # Complete task
                    self.task_logger.complete_task(task_id, status="completed")

                except Exception as e:
                    logger.error(f"Error in monitoring cycle: {e}")
                    import traceback
                    logger.error(traceback.format_exc())

                    if task_id:
                        self.task_logger.fail_task(task_id, str(e))

                logger.info(
                    f"Waiting {interval} seconds "
                    f"({interval / 60:.0f} minutes) until next cycle..."
                )
                # Sleep in short slices, re-reading config so pause / interval
                # changes take effect within ~30s instead of a full cycle.
                slept = 0
                while slept < interval and self.running:
                    time.sleep(min(30, interval - slept))
                    slept += 30
                    still_enabled, interval = get_service_schedule("skillmonitor_incremental", self.check_interval)
                    if not still_enabled:
                        break
        except KeyboardInterrupt:
            logger.info("Received shutdown signal, stopping monitoring...")
            self.running = False


def main():
    check_interval = int(os.getenv('SKILLGUARD_SCAN_INTERVAL', str(SkillMonitorConfig.SCAN_INTERVAL)))
    logger.info("Starting MaliVerse SkillMonitor Service")
    logger.info(f"Environment: {'Docker' if SkillMonitorConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval / 60:.0f} minutes)")
    service = SkillMonitorService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()
