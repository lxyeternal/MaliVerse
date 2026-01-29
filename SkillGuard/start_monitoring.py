#!/usr/bin/env python3

import time
import os
from pathlib import Path
from loguru import logger

from configs.config import SkillGuardConfig
from crawler.skill_collector import SkillCollector
from database import SkillGuardTaskLogger

SkillGuardConfig.ensure_dirs()

# Download log - records API scanning and GitHub downloading
logger.add(
    SkillGuardConfig.LOGS_DIR / "download.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
    filter=lambda record: "detection" not in record["extra"],
)

# Detection log - records skill-security-scan and llm-guard results
logger.add(
    SkillGuardConfig.LOGS_DIR / "detection.log",
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}",
    filter=lambda record: "detection" in record["extra"],
)


class SkillGuardService:

    def __init__(self, check_interval: int = None):
        self.check_interval = check_interval or SkillGuardConfig.SCAN_INTERVAL
        self.task_logger = SkillGuardTaskLogger()
        self.collector = SkillCollector(task_logger=self.task_logger)
        self.running = False

    def start(self):
        self.running = True

        logger.info("=" * 80)
        logger.info("MaliVerse SkillGuard Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval / 60:.0f} minutes)")
        logger.info(f"API URL: {SkillGuardConfig.SKILLSMP_API_URL}")
        logger.info(f"Packages dir: {SkillGuardConfig.PACKAGES_DIR}")
        logger.info(f"Security scan: {'enabled' if SkillGuardConfig.ENABLE_SECURITY_SCAN else 'disabled'}")
        logger.info(f"LLM Guard: {'enabled' if SkillGuardConfig.ENABLE_LLM_GUARD else 'disabled'}")
        logger.info("=" * 80)

        try:
            while self.running:
                try:
                    logger.info("Starting scan cycle...")

                    skills = self.collector.fetch_recent()
                    if skills:
                        self.collector.parse_data(skills)
                        logger.info(f"Scan cycle completed: {len(skills)} new skills processed")
                    else:
                        logger.info("No new skills found, all up to date")

                except Exception as e:
                    logger.error(f"Error in monitoring cycle: {e}")
                    import traceback
                    logger.error(traceback.format_exc())

                logger.info(
                    f"Waiting {self.check_interval} seconds "
                    f"({self.check_interval / 60:.0f} minutes) until next cycle..."
                )
                time.sleep(self.check_interval)
        except KeyboardInterrupt:
            logger.info("Received shutdown signal, stopping monitoring...")
            self.running = False


def main():
    check_interval = int(os.getenv('SKILLGUARD_SCAN_INTERVAL', str(SkillGuardConfig.SCAN_INTERVAL)))
    logger.info("Starting MaliVerse SkillGuard Service")
    logger.info(f"Environment: {'Docker' if SkillGuardConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval / 60:.0f} minutes)")
    service = SkillGuardService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()
