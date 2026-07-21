"""SkillMonitor core collector - scans API, downloads, detects via SkillGuard API, stores results"""

import json
import time
import queue
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from pathlib import Path
from loguru import logger

from curl_cffi import requests as curl_requests

from configs.config import SkillMonitorConfig
from database import get_db_manager, SkillGuardTaskLogger
from crawler.utils.download import download_skill
from detection_tools import DetectionTools

# Sentinel value to signal detection consumer to stop
_SENTINEL = object()

# Retry configuration for API requests
_RETRY_COUNT = 3
_RETRY_DELAY = 5


class SkillCollector:

    def __init__(self, task_logger: SkillGuardTaskLogger = None):
        self.api_url = SkillMonitorConfig.SKILLSMP_API_URL
        self.page_limit = SkillMonitorConfig.API_PAGE_LIMIT
        self.max_pages = SkillMonitorConfig.MAX_PAGES
        self.packages_dir = SkillMonitorConfig.PACKAGES_DIR

        self.task_logger = task_logger
        self.current_task_id = None
        self.detection_tools = DetectionTools()

        # Cached Cloudflare clearance (cf_clearance cookie + the UA it was issued
        # for). Obtained from FlareSolverr; reused across pages until it expires.
        self._cf_clearance = None
        self._cf_ua = None

    # ─────────────────── API Scanning (curl_cffi) ───────────────────

    def _solve_cloudflare(self) -> bool:
        """Solve skillsmp.com's Cloudflare JS challenge via FlareSolverr and cache
        the resulting cf_clearance cookie + matching User-Agent. Returns True on
        success. curl_cffi/TLS-impersonation alone can no longer pass this challenge."""
        try:
            import requests as _rq
            resp = _rq.post(
                SkillMonitorConfig.FLARESOLVERR_URL,
                json={"cmd": "request.get",
                      "url": SkillMonitorConfig.SKILLSMP_SITE_URL,
                      "maxTimeout": 70000},
                timeout=90,
            )
            sol = resp.json().get("solution", {}) or {}
            ua = sol.get("userAgent")
            cf = next((c for c in sol.get("cookies", []) if c.get("name") == "cf_clearance"), None)
            if cf and cf.get("value") and ua:
                self._cf_clearance = cf["value"]
                self._cf_ua = ua
                logger.info("Cloudflare challenge solved via FlareSolverr (cf_clearance obtained)")
                return True
            logger.error(f"FlareSolverr returned no cf_clearance (status={resp.json().get('status')})")
        except Exception as e:
            logger.error(f"FlareSolverr solve failed: {e}")
        return False

    def _create_session(self) -> curl_requests.Session:
        """Create a curl_cffi session with TLS impersonation, seeded with the
        FlareSolverr-issued cf_clearance cookie + matching UA when available."""
        session = curl_requests.Session(impersonate="chrome")
        headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://skillsmp.com/",
            "Origin": "https://skillsmp.com",
        }
        # cf_clearance is bound to the User-Agent it was issued for — must match.
        if self._cf_ua:
            headers["User-Agent"] = self._cf_ua
        session.headers.update(headers)
        if self._cf_clearance:
            session.cookies.set("cf_clearance", self._cf_clearance, domain=".skillsmp.com")
        return session

    def _fetch_page_json(self, session: curl_requests.Session, url: str) -> Optional[Dict]:
        """Fetch API URL and parse JSON response with retry logic"""
        for attempt in range(1, _RETRY_COUNT + 1):
            try:
                resp = session.get(url, timeout=SkillMonitorConfig.API_REQUEST_TIMEOUT)

                if resp.status_code == 200 and resp.text:
                    return json.loads(resp.text)
                elif resp.status_code == 429:
                    wait = _RETRY_DELAY * attempt * 2
                    logger.warning(f"Rate limited (429), waiting {wait}s ({attempt}/{_RETRY_COUNT})")
                    time.sleep(wait)
                    continue
                elif resp.status_code == 403:
                    logger.warning(f"Blocked (403), re-solving Cloudflare via FlareSolverr ({attempt}/{_RETRY_COUNT})")
                    self._solve_cloudflare()  # refresh cf_clearance (it may have expired)
                    session = self._create_session()
                    time.sleep(_RETRY_DELAY)
                    continue
                else:
                    logger.warning(f"HTTP {resp.status_code} from {url} ({attempt}/{_RETRY_COUNT})")
                    time.sleep(_RETRY_DELAY)
                    continue

            except json.JSONDecodeError:
                logger.error(f"Failed to parse JSON from: {url} ({attempt}/{_RETRY_COUNT})")
                time.sleep(_RETRY_DELAY)
                continue
            except Exception as e:
                logger.error(f"Request failed: {url}, error: {e} ({attempt}/{_RETRY_COUNT})")
                time.sleep(_RETRY_DELAY)
                continue

        return None

    def fetch_recent(self) -> List[Dict]:
        """
        Fetch recent skills from skillsmp.com API, sorted by recent.
        Paginates with limit=50 per page. Collects every skill not already in the
        DB and stops only when a FULL page yields zero new skills (the recent feed
        is not strictly monotonic, so it must not abort on the first known skill).

        Returns:
            List of new skill dicts to process
        """
        db = get_db_manager()
        new_skills = []
        seen = set()
        page = 1

        logger.info(f"Starting recent scan: {self.api_url}")

        # Solve Cloudflare upfront so the very first request carries a valid
        # cf_clearance (skillsmp.com 403s plain curl requests otherwise).
        self._solve_cloudflare()
        session = self._create_session()
        try:
            logger.info("HTTP session created for API scanning")

            while page <= self.max_pages:
                url = (
                    f"{self.api_url}?page={page}&limit={self.page_limit}"
                    f"&sortBy=recent&source=home"
                )

                data = self._fetch_page_json(session, url)
                if data is None:
                    logger.error(f"Failed to fetch page {page} after retries, stopping.")
                    break

                skills = data.get("skills", [])
                pagination = data.get("pagination", {})

                if not skills:
                    logger.info(f"No more skills on page {page}, stopping.")
                    break

                if page == 1:
                    total_found = pagination.get("total", len(skills))
                    logger.info(f"API reports {total_found} total skills")

                page_new = 0
                for skill in skills:
                    skill_id = skill.get("id")
                    updated_at = skill.get("updatedAt")

                    if not skill_id or updated_at is None:
                        continue

                    # Skip skills from ClawHub repo — ClawHub collector handles these
                    github_url = skill.get("githubUrl", "")
                    if github_url.startswith("https://github.com/openclaw/skills/"):
                        continue

                    key = (skill_id, str(updated_at))
                    if key in seen:
                        continue
                    seen.add(key)

                    if db.find_existing(skill_id, updated_at):
                        continue  # this exact (id, version) is already in the DB

                    new_skills.append(skill)
                    page_new += 1

                logger.info(f"Page {page}: {page_new} new ({len(new_skills)} total so far)")

                # Robust early-stop: the recent feed is NOT strictly monotonic, so a
                # single already-known skill must not abort the scan (that bug made the
                # incremental report "0 new" while hundreds of new skills sat below the
                # first known one). Stop only when a FULL page yields zero new skills.
                if page_new == 0:
                    logger.info(f"Page {page} had 0 new skills — recent tail exhausted, stopping.")
                    break

                has_next = pagination.get("hasNext", False)
                if not has_next:
                    logger.info(f"Reached last page: {page}")
                    break

                page += 1
                logger.info(f"Waiting {SkillMonitorConfig.API_PAGE_INTERVAL}s before next page...")
                time.sleep(SkillMonitorConfig.API_PAGE_INTERVAL)

        except Exception as e:
            logger.error(f"Error during API scan: {e}")
            import traceback
            logger.error(traceback.format_exc())

        logger.info(f"Recent scan complete: {len(new_skills)} new skills found across {page} pages")
        return new_skills

    # ─────────────────── Pipeline: Download → Detect ───────────────────

    def parse_data(self, skills: List[Dict], task_id: str = None):
        """
        Pipeline processing:
          Download threads (ThreadPool) → Queue → Detection consumer (single thread)

        Downloads and detection run concurrently. As soon as a skill finishes
        downloading, it enters the detection queue immediately.

        Args:
            skills: List of new skill dicts from fetch_recent()
            task_id: Task ID from caller (lifecycle managed externally)
        """
        if not skills:
            logger.info("No skills to process")
            return

        self.current_task_id = task_id
        db = get_db_manager()
        download_workers = SkillMonitorConfig.DOWNLOAD_WORKERS

        if self.task_logger and self.current_task_id:
            self.task_logger.update_total_skills(self.current_task_id, len(skills))

        logger.info(
            f"Starting pipeline: {len(skills)} skills, "
            f"{download_workers} download workers"
        )

        # Queue bridges download threads → detection workers
        detect_queue = queue.Queue()
        detection_workers = SkillMonitorConfig.DETECTION_WORKERS

        # ── Detection consumer pool ──
        consumers = []
        for i in range(detection_workers):
            t = threading.Thread(
                target=self._detection_consumer,
                args=(db, detect_queue),
                daemon=True,
                name=f"detect-worker-{i}",
            )
            t.start()
            consumers.append(t)

        logger.info(f"Started {detection_workers} detection workers")

        # ── Download producers (thread pool) ──
        with ThreadPoolExecutor(max_workers=download_workers) as pool:
            future_to_skill = {}
            for skill in skills:
                future = pool.submit(self._insert_and_download, db, skill)
                future_to_skill[future] = skill

            for future in as_completed(future_to_skill):
                skill = future_to_skill[future]
                try:
                    sg_id, save_dir = future.result()
                    detect_queue.put((skill, sg_id, save_dir))
                except Exception as e:
                    # Download failed, log directly (no detection needed)
                    skill_id = skill.get("id", "")
                    name = skill.get("name", "")
                    updated_at = skill.get("updatedAt", 0)
                    logger.error(f"Download failed for {name} ({skill_id}): {e}")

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
                            error_type="download",
                            message=str(e),
                            skill_id=skill_id,
                        )

        # All downloads done → signal all consumers to finish
        for _ in range(detection_workers):
            detect_queue.put(_SENTINEL)
        for t in consumers:
            t.join()

        logger.info("Pipeline complete")

    def _detection_consumer(self, db, detect_queue: queue.Queue):
        """
        Detection worker: pulls downloaded skills from queue and runs detection.
        Multiple instances run in parallel (configured by DETECTION_WORKERS).
        """
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                break

            skill, sg_id, save_dir = item
            skill_id = skill.get("id", "")
            name = skill.get("name", "")
            updated_at = skill.get("updatedAt", 0)
            detect_start = datetime.now()

            try:
                self._run_detection(db, skill, sg_id, save_dir)

                detect_end = datetime.now()
                duration = (detect_end - detect_start).total_seconds()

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
                        start_time=detect_start,
                        end_time=detect_end,
                        duration=duration,
                    )

            except Exception as e:
                logger.error(f"Detection failed for {name} ({skill_id}): {e}")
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
                        error_type="detection",
                        message=str(e),
                        skill_id=skill_id,
                    )

    # ─────────────────── Atomic operations ───────────────────

    def _insert_and_download(self, db, skill: Dict) -> Tuple[str, str]:
        """
        Insert threat record + download from GitHub.
        Runs in download thread pool. Thread-safe (pymongo is thread-safe).

        Returns:
            (sg_id, save_dir)
        """
        skill_id = skill["id"]
        updated_at = skill["updatedAt"]
        github_url = skill.get("githubUrl", "")

        sg_id, doc_id = db.insert_threat(skill)
        logger.info(f"Inserted threat record: {sg_id}")

        save_dir = str(self.packages_dir / skill_id / str(updated_at))
        host_path = f"Packages/SkillMonitor/{skill_id}/{updated_at}"

        try:
            logger.info(f"Downloading {skill_id} from {github_url}")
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
            logger.info(f"Download complete for {skill_id}: {file_count} files, {total_size} bytes")
            return sg_id, save_dir

        except Exception as e:
            logger.error(f"Download failed for {skill_id}: {e}")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": str(e),
            })
            raise

    def _run_detection(self, db, skill: Dict, sg_id: str, save_dir: str):
        """
        Run detection via SkillGuard API and write results to DB.
        Runs in detection consumer thread.
        """
        skill_id = skill["id"]
        updated_at = skill["updatedAt"]

        logger.info(f"Running detection on {skill_id}")
        db.update_threat(sg_id, {"detection_status": "running"})

        # Tools configured independently per pipeline via the admin console
        # (settings.detection_tools.skillguard_skillsmp_inc) — server resolves them.
        detect_result = self.detection_tools.detect(
            save_dir, skill_id, tool_profile="skillguard_skillsmp_inc")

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
