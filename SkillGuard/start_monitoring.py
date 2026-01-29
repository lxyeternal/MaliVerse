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
        test_pages = int(os.getenv("TEST_PAGES", "0"))

        logger.info("=" * 80)
        logger.info("MaliVerse SkillGuard Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval / 3600:.1f} hours)")
        logger.info(f"API URL: {SkillGuardConfig.SKILLSMP_API_URL}")
        logger.info(f"Packages dir: {SkillGuardConfig.PACKAGES_DIR}")
        logger.info(f"Security scan: {'enabled' if SkillGuardConfig.ENABLE_SECURITY_SCAN else 'disabled'}")
        logger.info(f"LLM Guard: {'enabled' if SkillGuardConfig.ENABLE_LLM_GUARD else 'disabled'}")
        if test_pages > 0:
            logger.info(f"TEST MODE: {test_pages} pages, one task per page")
        logger.info("=" * 80)

        try:
            if test_pages > 0:
                # Test mode: one page = one task, stop after N pages
                self.collector.run_page_by_page(total_pages=test_pages)
                logger.info(f"Test completed: {test_pages} pages processed")
                logger.info("Service will stay alive. Use 'docker compose stop skillguard' to stop.")
                # Keep container alive so user can check logs/db
                while True:
                    time.sleep(3600)
            else:
                # Normal mode: continuous loop
                while self.running:
                    try:
                        logger.info("Starting scan cycle...")

                        skills = self.collector.fetch_data()
                        if skills:
                            self.collector.parse_data(skills)
                        else:
                            logger.info("No skills returned from API")

                        logger.info("Scan cycle completed")
                    except Exception as e:
                        logger.error(f"Error in monitoring cycle: {e}")
                        import traceback
                        logger.error(traceback.format_exc())

                    logger.info(
                        f"Waiting {self.check_interval} seconds "
                        f"({self.check_interval / 3600:.1f} hours) until next cycle..."
                    )
                    time.sleep(self.check_interval)
        except KeyboardInterrupt:
            logger.info("Received shutdown signal, stopping monitoring...")
            self.running = False


def main():
    check_interval = int(os.getenv('SKILLGUARD_SCAN_INTERVAL', str(SkillGuardConfig.SCAN_INTERVAL)))
    logger.info("Starting MaliVerse SkillGuard Service")
    logger.info(f"Environment: {'Docker' if SkillGuardConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval / 3600:.1f} hours)")
    service = SkillGuardService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()
