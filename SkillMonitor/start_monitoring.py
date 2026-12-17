#!/usr/bin/env python3

import json
import time
import os
import signal
import threading
from datetime import datetime

PROCESS_START = datetime.now()  # tasks started before this belong to a previous process
from pathlib import Path
from loguru import logger

# Auto-reap zombie child processes (Chrome/chromedriver)
signal.signal(signal.SIGCHLD, signal.SIG_IGN)

from configs.config import SkillMonitorConfig
from crawler.skill_collector import SkillCollector
from crawler.clawhub_collector import ClawHubCollector
from crawler.skillhub_collector import SkillHubCollector
from crawler.skillssh_collector import SkillsShCollector
import archive
from database import SkillGuardTaskLogger
from detect_worker import DetectionPipeline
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
        # Detection runs on its own threads, independent of the collection loop:
        # collectors only download and leave rows pending; workers claim them.
        self.detection = DetectionPipeline()
        # Catalogue sweeps (sources without an incremental feed) run on their own
        # threads so a day-long sweep never delays the ClawHub / SkillsMP cycle.
        self.skillhub_collector = SkillHubCollector()
        self.skillssh_collector = SkillsShCollector()
        self.running = False

    # ─────────────────── catalogue sweeps ───────────────────

    @staticmethod
    def _source_on(key: str) -> bool:
        src = (get_section("sources", {}) or {}).get("skillmonitor", {})
        return bool(src.get(key, True))

    def _idle(self, seconds: int):
        end = time.time() + seconds
        while self.running and time.time() < end:
            time.sleep(min(15, max(0.1, end - time.time())))

    @staticmethod
    def _age(iso: str) -> float:
        try:
            return (datetime.utcnow() - datetime.fromisoformat(iso)).total_seconds()
        except (TypeError, ValueError):
            return float("inf")

    def _sweep_ready(self, name: str, key: str) -> bool:
        """Source enabled and enough disk left? Logs the reason once per change."""
        reason = None
        if not self._source_on(key):
            reason = "source disabled via config"
        elif not archive.disk_ok():
            reason = f"only {archive.free_gb():.0f} GB free on the packages volume — sweep paused"
        last = getattr(self, f"_{key}_hold", None)
        if reason != last:
            setattr(self, f"_{key}_hold", reason)
            if reason:
                logger.warning(f"[{name}] {reason}")
            elif last:
                logger.info(f"[{name}] resuming")
        return reason is None

    def _skillhub_loop(self):
        c = self.skillhub_collector
        while self.running:
            try:
                if not self._sweep_ready("SkillHub", "skillhub"):
                    self._idle(60)
                    continue
                finished = c.read_state().get("finished_at")
                if finished and self._age(finished) < SkillMonitorConfig.SKILLHUB_SWEEP_INTERVAL:
                    self._idle(60)
                    continue
                c.sweep_pages(SkillMonitorConfig.SKILLHUB_PAGES_PER_STEP,
                              should_stop=lambda: not (self.running and self._source_on("skillhub")))
            except Exception as e:
                logger.error(f"[SkillHub] sweep step FAILED: {e}")
                self._idle(300)

    def _skillssh_loop(self):
        c = self.skillssh_collector
        state_file = SkillMonitorConfig.PACKAGES_DIR / ".skillssh_state.json"
        while self.running:
            try:
                if not self._sweep_ready("skills.sh", "skillssh"):
                    self._idle(60)
                    continue
                try:
                    state = json.loads(state_file.read_text())
                except (FileNotFoundError, json.JSONDecodeError):
                    state = {}
                if self._age(state.get("finished_at")) < SkillMonitorConfig.SKILLSSH_SWEEP_INTERVAL:
                    self._idle(60)
                    continue
                # Switching the source off in the admin console also stops a sweep in progress.
                stop = lambda: not (self.running and self._source_on("skillssh"))
                totals = c.sweep(should_stop=stop)
                if stop() or not archive.disk_ok():
                    continue                      # cut short: not a finished sweep
                state_file.write_text(json.dumps(
                    {"finished_at": datetime.utcnow().isoformat(), "totals": totals}))
            except Exception as e:
                logger.error(f"[skills.sh] sweep FAILED: {e}")
                self._idle(1800)

    def start(self):
        self.running = True

        logger.info("=" * 80)
        logger.info("MaliVerse SkillMonitor Service Started")
        logger.info(f"Check Interval: {self.check_interval} seconds ({self.check_interval / 60:.0f} minutes)")
        legacy = SkillMonitorConfig.SKILLSMP_FEED == "legacy"
        logger.info(f"SkillsMP API ({SkillMonitorConfig.SKILLSMP_FEED}): "
                    f"{SkillMonitorConfig.SKILLSMP_API_URL if legacy else SkillMonitorConfig.SKILLSMP_SEARCH_URL}")
        logger.info(f"ClawHub API: {SkillMonitorConfig.CLAWHUB_API_BASE}")
        logger.info(f"Packages dir: {SkillMonitorConfig.PACKAGES_DIR}")
        logger.info(f"SkillGuard API: {SkillMonitorConfig.SKILLGUARD_API_URL}")
        logger.info(f"Detection workers: {self.detection.workers}")
        logger.info("=" * 80)

        # Tasks left 'running' by a previous process (container/server restart) can never
        # finish: mark them failed. Only tasks started before THIS process, so the fullscan
        # process started alongside it keeps its own new task.
        try:
            from database.mongo_client import get_db_manager
            n = get_db_manager().tasks.update_many(
                {"status": "running", "metadata.start_time": {"$lt": PROCESS_START}},
                {"$set": {"status": "failed", "message": "Interrupted: process restarted before the task finished",
                          "metadata.end_time": datetime.now()}}).modified_count
            if n:
                logger.info(f"Tasks: {n} left 'running' by a previous run marked failed")
        except Exception as e:
            logger.warning(f"Task startup reset failed: {e}")

        self.detection.start()
        for target, name in ((self._skillhub_loop, "skillhub-sweep"), (self._skillssh_loop, "skillssh-sweep")):
            threading.Thread(target=target, name=name, daemon=True).start()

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
                        elif self.collector.last_error:
                            # Not "nothing new": the feed could not be read at all.
                            logger.error(f"[SkillsMP] collection FAILED: {self.collector.last_error}")
                            self.task_logger.add_error(
                                task_id, error_type="collection",
                                message=f"SkillsMP: {self.collector.last_error}")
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
            self.detection.stop()


def main():
    check_interval = int(os.getenv('SKILLGUARD_SCAN_INTERVAL', str(SkillMonitorConfig.SCAN_INTERVAL)))
    logger.info("Starting MaliVerse SkillMonitor Service")
    logger.info(f"Environment: {'Docker' if SkillMonitorConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Check interval: {check_interval} seconds ({check_interval / 60:.0f} minutes)")
    service = SkillMonitorService(check_interval=check_interval)
    service.start()


if __name__ == "__main__":
    main()
