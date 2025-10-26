#!/usr/bin/env python3

import time
import sys
import os
from pathlib import Path
from loguru import logger

from crawler.rss_release import ReleaseCollector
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
    
    def __init__(self, check_interval: int = 7200):
        self.check_interval = check_interval
        self.task_logger = PyGuardTaskLogger()
        self.release_monitor = ReleaseCollector(
            "https://pypi.org/rss/packages.xml",
            task_logger=self.task_logger
        )
        self.running = False


    def start(self):
        self.running = True
        logger.info("=" * 80)
        logger.info("MaliVerse Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval/3600:.1f} hours)")
        logger.info(f"Release packages dir: {MonitorConfig.MONITOR_RELEASE_DIR}")
        logger.info("=" * 80)
        
        try:
            while self.running:
                try:
                    logger.info("Starting RSS check cycle...")
                    data = self.release_monitor.fetch_data()
                    if data:
                        self.release_monitor.parse_data(data)
                    logger.info("RSS check cycle completed")
                except Exception as e:
                    logger.error(f"Error in monitoring cycle: {e}")
                    import traceback
                    logger.error(traceback.format_exc())
                
                logger.info(f"Waiting {self.check_interval} seconds ({self.check_interval/3600:.1f} hours) until next cycle...")
                time.sleep(self.check_interval)
        except KeyboardInterrupt:
            logger.info("Received shutdown signal, stopping monitoring...")
            self.running = False


def main():
    check_interval = int(os.getenv('MONITOR_CHECK_INTERVAL', '7200'))
    logger.info(f"Starting MaliVerse Monitoring Service")
    logger.info(f"Environment: {'Docker' if MonitorConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval/3600:.1f} hours)")
    service = MonitoringService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()

