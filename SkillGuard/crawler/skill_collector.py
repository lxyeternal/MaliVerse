"""SkillGuard core collector - scans API, downloads, detects, stores results"""

import json
import time
import os
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path
from loguru import logger

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options

from configs.config import SkillGuardConfig
from database import get_db_manager, SkillGuardTaskLogger
from crawler.utils.download import download_skill
from detection.detection_tools import DetectionTools


class SkillCollector:

    def __init__(self, task_logger: SkillGuardTaskLogger = None):
        self.api_url = SkillGuardConfig.SKILLSMP_API_URL
        self.page_limit = SkillGuardConfig.API_PAGE_LIMIT
        self.max_consecutive_skip = SkillGuardConfig.MAX_CONSECUTIVE_SKIP
        self.max_pages = SkillGuardConfig.MAX_PAGES
        self.packages_dir = SkillGuardConfig.PACKAGES_DIR

        self.task_logger = task_logger
        self.current_task_id = None
        self.detection_tools = DetectionTools()

    def _get_driver(self) -> webdriver.Chrome:
        """Create headless Chrome driver"""
        options = Options()
        options.add_argument("--headless")
        options.add_argument("--disable-gpu")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-blink-features=AutomationControlled")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )

        chromedriver_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "../drivers/linux/chromedriver"
        )
        service = Service(chromedriver_path)
        driver = webdriver.Chrome(service=service, options=options)
        driver.implicitly_wait(10)
        return driver

    def _fetch_page_json(self, driver: webdriver.Chrome, url: str) -> Optional[Dict]:
        """Navigate to API URL and parse JSON from page body"""
        try:
            driver.get(url)
            time.sleep(1)

            body_text = driver.find_element("tag name", "body").text
            if not body_text:
                pre = driver.find_element("tag name", "pre")
                body_text = pre.text

            return json.loads(body_text)
        except json.JSONDecodeError:
            logger.error(f"Failed to parse JSON from: {url}")
            return None
        except Exception as e:
            logger.error(f"Failed to fetch page: {url}, error: {e}")
            return None

    def fetch_data(self) -> List[Dict]:
        """
        Fetch latest skills from skillsmp.com API with pagination.
        Uses Selenium to render pages and extract JSON from body.
        Stops when MAX_CONSECUTIVE_SKIP consecutive skills are already in DB,
        or when MAX_PAGES is reached.

        Returns:
            List of skill dicts that are new or updated
        """
        db = get_db_manager()
        all_skills = []
        consecutive_skip = 0
        page = 1
        total_found = 0

        logger.info(f"Starting API scan: {self.api_url}")

        driver = None
        try:
            driver = self._get_driver()
            logger.info("Chrome driver started for API scanning")

            while page <= self.max_pages:
                url = (
                    f"{self.api_url}?page={page}&limit={self.page_limit}"
                    f"&sortBy=recent&source=home"
                )

                data = self._fetch_page_json(driver, url)
                if data is None:
                    # Retry once
                    logger.warning(f"Retrying page {page}...")
                    time.sleep(2)
                    data = self._fetch_page_json(driver, url)
                    if data is None:
                        logger.error(f"Failed to fetch page {page} after retry, stopping.")
                        break

                skills = data.get("skills", [])
                pagination = data.get("pagination", {})

                if not skills:
                    logger.info(f"No more skills on page {page}, stopping.")
                    break

                if page == 1:
                    total_found = pagination.get("total", len(skills))
                    logger.info(f"API reports {total_found} total skills")

                new_count = 0
                skip_count = 0
                for skill in skills:
                    skill_id = skill.get("id")
                    updated_at = skill.get("updatedAt")

                    if not skill_id or not updated_at:
                        continue

                    # Check if this version already exists
                    existing = db.find_existing(skill_id, updated_at)
                    if existing:
                        consecutive_skip += 1
                        if consecutive_skip >= self.max_consecutive_skip:
                            logger.info(
                                f"Reached {self.max_consecutive_skip} consecutive skips "
                                f"on page {page}, stopping pagination."
                            )
                            all_skills.append({"_action": "skipped", **skill})
                            return all_skills
                        all_skills.append({"_action": "skipped", **skill})
                        skip_count += 1
                    else:
                        consecutive_skip = 0
                        all_skills.append({"_action": "new", **skill})
                        new_count += 1

                logger.info(f"Page {page}: {len(skills)} skills ({new_count} new, {skip_count} skipped)")

                has_next = pagination.get("hasNext", False)
                if not has_next:
                    logger.info(f"Reached last page: {page}")
                    break

                page += 1
                # Rate limit: wait between pages
                logger.info(f"Waiting {SkillGuardConfig.API_PAGE_INTERVAL}s before next page...")
                time.sleep(SkillGuardConfig.API_PAGE_INTERVAL)

        except Exception as e:
            logger.error(f"Error during API scan: {e}")
            import traceback
            logger.error(traceback.format_exc())
        finally:
            if driver:
                driver.quit()
                logger.info("Chrome driver stopped")

        logger.info(f"API scan complete: {len(all_skills)} skills found across {page} pages")
        return all_skills

    def run_page_by_page(self, total_pages: int = 10):
        """
        Test mode: fetch one page at a time, create one task per page,
        process all skills on that page, then move to next page.
        Stops after total_pages pages.
        """
        db = get_db_manager()

        driver = None
        try:
            driver = self._get_driver()
            logger.info(f"Chrome driver started for page-by-page mode ({total_pages} pages)")

            for page in range(1, total_pages + 1):
                logger.info(f"{'=' * 60}")
                logger.info(f"Page {page}/{total_pages} - Starting")
                logger.info(f"{'=' * 60}")

                url = (
                    f"{self.api_url}?page={page}&limit={self.page_limit}"
                    f"&sortBy=recent&source=home"
                )

                data = self._fetch_page_json(driver, url)
                if data is None:
                    logger.warning(f"Retrying page {page}...")
                    time.sleep(2)
                    data = self._fetch_page_json(driver, url)
                    if data is None:
                        logger.error(f"Failed to fetch page {page}, skipping.")
                        continue

                skills = data.get("skills", [])
                pagination = data.get("pagination", {})

                if not skills:
                    logger.info(f"No skills on page {page}, stopping.")
                    break

                if page == 1:
                    logger.info(f"API reports {pagination.get('total', '?')} total skills")

                # Filter new vs existing
                page_skills = []
                for skill in skills:
                    skill_id = skill.get("id")
                    updated_at = skill.get("updatedAt")
                    if not skill_id or not updated_at:
                        continue
                    existing = db.find_existing(skill_id, updated_at)
                    if existing:
                        page_skills.append({"_action": "skipped", **skill})
                    else:
                        page_skills.append({"_action": "new", **skill})

                new_count = sum(1 for s in page_skills if s["_action"] == "new")
                skip_count = sum(1 for s in page_skills if s["_action"] == "skipped")
                logger.info(f"Page {page}: {len(page_skills)} skills ({new_count} new, {skip_count} skipped)")

                # Process this page as one task
                if page_skills:
                    self.parse_data(page_skills)

                logger.info(f"Page {page}/{total_pages} - Completed")

                if not pagination.get("hasNext", False):
                    logger.info("No more pages.")
                    break

                if page < total_pages:
                    logger.info(f"Waiting {SkillGuardConfig.API_PAGE_INTERVAL}s before next page...")
                    time.sleep(SkillGuardConfig.API_PAGE_INTERVAL)

        except Exception as e:
            logger.error(f"Error in page-by-page mode: {e}")
            import traceback
            logger.error(traceback.format_exc())
        finally:
            if driver:
                driver.quit()
                logger.info("Chrome driver stopped")

        logger.info(f"Page-by-page mode completed ({total_pages} pages)")

    def parse_data(self, skills: List[Dict]):
        """
        Process fetched skills: download, detect, store results.

        Args:
            skills: List of skill dicts from fetch_data() with _action field
        """
        if not skills:
            logger.info("No skills to process")
            return

        db = get_db_manager()

        # Create task
        if self.task_logger:
            self.current_task_id = self.task_logger.create_task(
                task_type="scan",
                trigger_source="cron",
            )
            self.task_logger.update_total_skills(self.current_task_id, len(skills))

        try:
            for skill in skills:
                action = skill.pop("_action", "new")
                skill_id = skill.get("id", "")
                name = skill.get("name", "")
                updated_at = skill.get("updatedAt", 0)

                if action == "skipped":
                    logger.info(f"Skipping (already exists): {name} ({skill_id})")
                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_skill_result(
                            self.current_task_id,
                            skill_id=skill_id,
                            name=name,
                            version=updated_at,
                            status="skipped",
                            github_url=skill.get("githubUrl"),
                            error="Already exists in database",
                        )
                    continue

                # Process new/updated skill
                logger.info(f"Processing: {name} ({skill_id}), version={updated_at}")
                skill_start_time = datetime.now()

                try:
                    self._process_skill(db, skill)

                    skill_end_time = datetime.now()
                    duration = (skill_end_time - skill_start_time).total_seconds()

                    # Get detection results from DB
                    record = db.get_threat_by_skill(skill_id, updated_at)
                    detection_results = record.get("detection_results", {}) if record else {}

                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_skill_result(
                            self.current_task_id,
                            skill_id=skill_id,
                            name=name,
                            version=updated_at,
                            status="success",
                            github_url=skill.get("githubUrl"),
                            detection_results=detection_results,
                            start_time=skill_start_time,
                            end_time=skill_end_time,
                            duration=duration,
                        )

                except Exception as e:
                    logger.error(f"Failed to process {name} ({skill_id}): {e}")
                    import traceback
                    logger.error(traceback.format_exc())

                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_skill_result(
                            self.current_task_id,
                            skill_id=skill_id,
                            name=name,
                            version=updated_at,
                            status="failed",
                            github_url=skill.get("githubUrl"),
                            error=str(e),
                        )
                        self.task_logger.add_error(
                            self.current_task_id,
                            error_type="processing",
                            message=str(e),
                            skill_id=skill_id,
                        )

            # Complete task
            if self.task_logger and self.current_task_id:
                self.task_logger.complete_task(self.current_task_id, status="completed")

        except Exception as e:
            logger.error(f"Unexpected error in parse_data: {e}")
            if self.task_logger and self.current_task_id:
                self.task_logger.fail_task(self.current_task_id, f"Unexpected error: {e}")

    def _process_skill(self, db, skill: Dict):
        """Process a single skill: insert -> download -> detect -> update"""
        skill_id = skill["id"]
        updated_at = skill["updatedAt"]
        github_url = skill.get("githubUrl", "")

        # Step 1: Insert threat record (pending status)
        sg_id, doc_id = db.insert_threat(skill)
        logger.info(f"Inserted threat record: {sg_id}")

        # Step 2: Download from GitHub
        save_dir = str(self.packages_dir / skill_id / str(updated_at))
        host_path = f"Packages/SkillGuard/{skill_id}/{updated_at}"

        try:
            logger.info(f"Downloading from {github_url} to {save_dir}")
            db.update_threat(sg_id, {"download_status": "downloading"})

            file_count, total_size = download_skill(github_url, save_dir)

            db.update_threat(sg_id, {
                "download_status": "completed",
                "local_path": save_dir,
                "host_path": host_path,
                "file_count": file_count,
                "total_size": total_size,
                "downloaded_at": datetime.utcnow().isoformat(),
            })
            logger.info(f"Download complete: {file_count} files, {total_size} bytes")

        except Exception as e:
            logger.error(f"Download failed for {skill_id}: {e}")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": str(e),
            })
            raise

        # Step 3: Run detection
        try:
            logger.info(f"Running detection on {skill_id}")
            db.update_threat(sg_id, {"detection_status": "running"})

            detect_result = self.detection_tools.detect(save_dir, skill_id)

            # Update threat record with detection results
            db.update_threat(sg_id, {
                "detection_status": "completed",
                "detection_flag": detect_result["detection_flag"],
                "detection_results": detect_result["detection_results"],
                "malicious_tool_count": detect_result["malicious_tool_count"],
                "benign_tool_count": detect_result["benign_tool_count"],
                "timeout_tool_count": detect_result["timeout_tool_count"],
                "error_tool_count": detect_result["error_tool_count"],
                "total_tool_count": detect_result["total_tool_count"],
                "risk_score": detect_result["risk_score"],
                "execution_times": detect_result["execution_times"],
                "detected_at": datetime.utcnow().isoformat(),
            })

            # Insert detail records for each tool
            for tool_name, tool_detail in detect_result["details"].items():
                db.insert_detail(
                    sg_id=sg_id,
                    skill_id=skill_id,
                    updated_at_version=updated_at,
                    tool_name=tool_name,
                    result=tool_detail["flag"],
                    report=tool_detail["report"],
                    execution_time=tool_detail["execution_time"],
                )

            logger.info(
                f"Detection complete for {skill_id}: "
                f"flag={detect_result['detection_flag']}, "
                f"risk_score={detect_result['risk_score']}"
            )

        except Exception as e:
            logger.error(f"Detection failed for {skill_id}: {e}")
            db.update_threat(sg_id, {
                "detection_status": "failed",
                "detection_flag": "error",
            })
            raise
