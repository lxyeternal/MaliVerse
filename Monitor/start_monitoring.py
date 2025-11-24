#!/usr/bin/env python3

import time
import sys
import os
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
    
    def __init__(self, check_interval: int = 7200):
        self.check_interval = check_interval
        self.task_logger = PyGuardTaskLogger()
        self.pypi_update_monitor = UpdateCollector(
            "https://pypi.org/rss/updates.xml",
            task_logger=self.task_logger
        )
        self.npm_update_monitor = NPMCollector(
            "https://registry.npmjs.org/-/rss",
            task_logger=self.task_logger
        )
        self.running = False


    def start(self):
        self.running = True
        logger.info("=" * 80)
        logger.info("MaliVerse Monitoring Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval/3600:.1f} hours)")
        logger.info(f"PyPI update packages dir: {MonitorConfig.PYPI_UPDATE_DIR}")
        logger.info(f"NPM update packages dir: {MonitorConfig.NPM_UPDATE_DIR}")
        logger.info("=" * 80)
        
        try:
            while self.running:
                try:
                    logger.info("Starting RSS check cycle...")
                    
                    # Run PyPI update detection
                    logger.info("Starting PyPI update detection...")
                    pypi_data = self.pypi_update_monitor.fetch_data()
                    if pypi_data:
                        self.pypi_update_monitor.parse_data(pypi_data)
                    logger.info("PyPI update detection completed")
                    
                    # Run NPM update detection
                    logger.info("Starting NPM update detection...")
                    npm_data = self.npm_update_monitor.fetch_data()
                    if npm_data:
                        self.npm_update_monitor.parse_data(npm_data)
                    logger.info("NPM update detection completed")
                    
                    logger.info("RSS check cycle completed")
                except Exception as e:
                    logger.error(f"Error in monitoring cycle: {e}")
                    import traceback
                    logger.error(traceback.format_exc())
                
                if self.check_interval > 0:
                    logger.info(f"Waiting {self.check_interval} seconds ({self.check_interval/3600:.1f} hours) until next cycle...")
                    time.sleep(self.check_interval)
                else:
                    logger.info("Immediate rerun requested (check_interval <= 0); starting next cycle without delay.")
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

