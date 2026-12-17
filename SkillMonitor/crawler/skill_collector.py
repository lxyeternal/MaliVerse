"""SkillMonitor SkillsMP collector - scans the API, downloads, stores records (detection runs separately in detect_worker.py)"""

import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from pathlib import Path
from loguru import logger

import requests
from curl_cffi import requests as curl_requests

from configs.config import SkillMonitorConfig
from database import get_db_manager, SkillGuardTaskLogger
from runtime_config import get_section
from crawler.utils.download import download_skill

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

        # Cached Cloudflare clearance (cf_clearance cookie + the UA it was issued
        # for). Obtained from FlareSolverr; reused across pages until it expires.
        self._cf_clearance = None
        self._cf_ua = None

        # Why the last fetch_recent() could not read the feed (None = it could).
        # An empty result with last_error set is a FAILURE, not "nothing new".
        self.last_error = None
        self.state_file = self.packages_dir / ".skillsmp_state.json"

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

    # ─────────────────── Official search API ───────────────────

    @staticmethod
    def _api_key() -> str:
        secrets = get_section("secrets", {}) or {}
        key = ((secrets.get("skillsmp") or {}).get("api_key") or "").strip()
        return key or SkillMonitorConfig.SKILLSMP_API_KEY

    def _read_state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def fetch_recent(self) -> List[Dict]:
        """New skills from SkillsMP. Sets ``last_error`` when the feed could not be read."""
        self.last_error = None
        if SkillMonitorConfig.SKILLSMP_FEED == "legacy":
            return self._fetch_recent_legacy()
        return self._fetch_recent_official()

    def _fetch_recent_official(self) -> List[Dict]:
        """Read the newest results of a few generic search terms.

        The API has no "everything, newest first" listing — a query term is
        mandatory — so each cycle spends its request budget on the next terms of a
        rotating list, sorted by recent, and goes one page deeper while a page is
        still entirely new to us. Coverage is bounded by the request quota, not by
        this code: the log line says how much of the budget was used.
        """
        db = get_db_manager()
        key = self._api_key()
        budget = (SkillMonitorConfig.SKILLSMP_REQUESTS_PER_CYCLE_KEYED if key
                  else SkillMonitorConfig.SKILLSMP_REQUESTS_PER_CYCLE)
        terms = SkillMonitorConfig.SKILLSMP_SEARCH_TERMS
        state = self._read_state()
        term_idx = int(state.get("term_idx", 0))
        # a term whose pages were still all new when the last cycle ran out of budget
        resume_page = int(state.get("page", 1))
        unfinished = None
        session = requests.Session()
        session.headers.update({"User-Agent": "MaliVerse-SkillMonitor/1.0", "Accept": "application/json"})
        if key:
            session.headers["Authorization"] = f"Bearer {key}"

        new_skills, seen = [], set()
        requests_made = requests_ok = returned = 0
        remaining = None
        logger.info(f"SkillsMP search API: budget {budget} requests ({'API key' if key else 'anonymous'})")

        while requests_made < budget and not self.last_error:
            term = terms[term_idx % len(terms)]
            term_idx += 1
            page, resume_page = resume_page, 1
            while requests_made < budget:
                requests_made += 1
                try:
                    resp = session.get(
                        SkillMonitorConfig.SKILLSMP_SEARCH_URL,
                        params={"q": term, "sortBy": "recent", "limit": 50, "page": page},
                        timeout=SkillMonitorConfig.API_REQUEST_TIMEOUT,
                    )
                except Exception as e:
                    self.last_error = f"request failed: {e}"
                    break
                remaining = resp.headers.get("x-ratelimit-daily-remaining", remaining)
                if resp.status_code == 429:
                    self.last_error = "request quota exhausted (HTTP 429)"
                    break
                if resp.status_code != 200:
                    self.last_error = f"HTTP {resp.status_code}: {resp.text[:120]!r}"
                    break
                try:
                    data = resp.json().get("data") or {}
                except ValueError:
                    self.last_error = "response is not JSON (blocked?)"
                    break
                requests_ok += 1
                skills = data.get("skills") or []
                returned += len(skills)

                page_new = 0
                for skill in skills:
                    skill_id, updated_at = skill.get("id"), skill.get("updatedAt")
                    if not skill_id or updated_at is None:
                        continue
                    # ClawHub's own repo is collected by the ClawHub collector
                    if (skill.get("githubUrl") or "").startswith("https://github.com/openclaw/skills/"):
                        continue
                    k = (skill_id, str(updated_at))
                    if k in seen:
                        continue
                    seen.add(k)
                    if db.find_existing(skill_id, updated_at):
                        continue
                    try:
                        skill["stars"] = int(skill.get("stars") or 0)   # the API sends a string
                    except (TypeError, ValueError):
                        skill["stars"] = 0
                    new_skills.append(skill)
                    page_new += 1
                logger.info(f"SkillsMP q={term!r} page {page}: {len(skills)} results, {page_new} new")

                has_next = (data.get("pagination") or {}).get("hasNext", False)
                if page_new < len(skills) or not has_next or page >= 20:
                    break                      # reached known skills / the 1,000-result cap
                page += 1
                if requests_made >= budget:
                    unfinished = {"term_idx": (term_idx - 1) % len(terms), "page": page}
                    break
                time.sleep(SkillMonitorConfig.API_PAGE_INTERVAL)
            if remaining is not None and str(remaining).isdigit() and int(remaining) <= 0:
                break

        self.state_file.write_text(json.dumps(unfinished or {"term_idx": term_idx % len(terms)}))
        if requests_ok:
            # Some pages were read: report what was found, the error only as a warning.
            if self.last_error:
                logger.warning(f"SkillsMP search stopped early: {self.last_error}")
                self.last_error = None
        logger.info(f"SkillsMP search complete: {len(new_skills)} new of {returned} returned, "
                    f"{requests_ok}/{requests_made} requests ok, daily quota left: {remaining}")
        return new_skills

    def _fetch_recent_legacy(self) -> List[Dict]:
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
                    if page == 1:
                        self.last_error = "feed unreachable (blocked or down) — page 1 could not be read"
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
        Collection only: insert each skill + download it (thread pool).

        Detection is NOT run here. Downloaded rows stay detection_status=pending
        and the independent detection pipeline (detect_worker.py) picks them up,
        so a slow detector can never hold up collection.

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

        logger.info(f"Collecting {len(skills)} skills, {download_workers} download workers")

        with ThreadPoolExecutor(max_workers=download_workers) as pool:
            future_to_skill = {pool.submit(self._insert_and_download, db, skill): skill
                               for skill in skills}

            for future in as_completed(future_to_skill):
                skill = future_to_skill[future]
                skill_id = skill.get("id", "")
                name = skill.get("name", "")
                updated_at = skill.get("updatedAt", 0)
                try:
                    future.result()
                    status, error = "success", None
                except Exception as e:
                    logger.error(f"Download failed for {name} ({skill_id}): {e}")
                    status, error = "failed", str(e)

                if self.task_logger and self.current_task_id:
                    self.task_logger.add_skill_result(
                        self.current_task_id,
                        skill_id=skill_id,
                        name=name,
                        version=updated_at,
                        status=status,
                        github_url=skill.get("githubUrl"),
                        error=error,
                    )
                    if error:
                        self.task_logger.add_error(
                            self.current_task_id,
                            error_type="download",
                            message=error,
                            skill_id=skill_id,
                        )

        logger.info("Collection complete; detection runs in the detection pipeline")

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
        db.update_threat(sg_id, {"detect_profile": "skillguard_skillsmp_inc"})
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
