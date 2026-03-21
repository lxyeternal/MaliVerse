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
        logger.info(f"ClawHub repo: github.com/openclaw/skills")
        logger.info(f"Packages dir: {SkillMonitorConfig.PACKAGES_DIR}")
        logger.info(f"SkillGuard API: {SkillMonitorConfig.SKILLGUARD_API_URL}")
        logger.info("=" * 80)

        try:
            while self.running:
                task_id = None
                try:
                    logger.info("Starting scan cycle...")

                    # Create task at cycle start
                    task_id = self.task_logger.create_task(
                        task_type="scan",
                        trigger_source="cron",
                    )

                    # ── Source 1: ClawHub (priority — run first) ──
                    logger.info("[ClawHub] Fetching new skills...")
                    clawhub_skills = self.clawhub_collector.fetch_recent()
                    if clawhub_skills:
                        self.clawhub_collector.parse_data(clawhub_skills, task_id=task_id)
                        logger.info(f"[ClawHub] {len(clawhub_skills)} new skills processed")
                    else:
                        logger.info("[ClawHub] No new skills")

                    # ── Source 2: SkillsMP (skips openclaw/skills URLs) ──
                    logger.info("[SkillsMP] Fetching new skills...")
                    skills = self.collector.fetch_recent()
                    if skills:
                        self.collector.parse_data(skills, task_id=task_id)
                        logger.info(f"[SkillsMP] {len(skills)} new skills processed")
                    else:
                        logger.info("[SkillsMP] No new skills")

                    # Complete task
                    self.task_logger.complete_task(task_id, status="completed")

                except Exception as e:
                    logger.error(f"Error in monitoring cycle: {e}")
                    import traceback
                    logger.error(traceback.format_exc())

                    if task_id:
                        self.task_logger.fail_task(task_id, str(e))

                logger.info(
                    f"Waiting {self.check_interval} seconds "
                    f"({self.check_interval / 60:.0f} minutes) until next cycle..."
                )
                time.sleep(self.check_interval)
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
