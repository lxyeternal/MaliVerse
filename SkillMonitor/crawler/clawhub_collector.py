"""ClawHub collector — pulls skills from the clawhub.ai registry REST API (v1).

The original implementation cloned/diffed the github.com/openclaw/skills (later
openclaw/clawhub) git repo. ClawHub has moved off GitHub to a hosted registry at
https://clawhub.ai backed by a public REST API:

  GET /api/v1/skills?limit=&cursor=     paginated catalog, sorted by updatedAt desc
                                        (nextCursor is an opaque STRING — pass it back verbatim)
  GET /api/v1/packages/{slug}           package detail (ownerHandle, latestVersion, ...)
  GET /api/v1/packages/{slug}/download  307 -> ZIP archive of the skill's files

Identity stays compatible with the old records: ``clawhub-{ownerHandle}-{slug}``.
Skills already in the DB — including the ~66k collected from the old git repo —
are skipped by matching ``(platform=ClawHub, name=slug, updated_at_version=version)``
so a re-scan only downloads + detects genuinely new or updated versions.

The download/insert/detect pipeline downstream of ``parse_data`` is unchanged from
the git-based collector; only the data source (enumeration + file fetch) is new.
"""

import io
import json
import os
import queue
import shutil
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Tuple, Optional, Iterator
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from loguru import logger

from configs.config import SkillMonitorConfig
from database import get_db_manager, SkillGuardTaskLogger
from detection_tools import DetectionTools

_SENTINEL = object()

API_BASE = SkillMonitorConfig.CLAWHUB_API_BASE.rstrip("/")
PAGE_LIMIT = SkillMonitorConfig.CLAWHUB_PAGE_LIMIT
REQUEST_TIMEOUT = SkillMonitorConfig.CLAWHUB_REQUEST_TIMEOUT


class ClawHubCollector:

    def __init__(self, task_logger: SkillGuardTaskLogger = None):
        self.packages_dir = SkillMonitorConfig.PACKAGES_DIR
        # High-water mark (max updatedAt processed) so incremental runs only look
        # at skills changed since the last cycle. Lives on the persistent packages
        # volume; '.'-prefixed to keep it out of the way.
        self.state_file = self.packages_dir / ".clawhub_state.json"

        self.task_logger = task_logger
        self.current_task_id = None
        self.detection_tools = DetectionTools()
        self.session = self._build_session()

    # ─────────────────── HTTP ───────────────────

    @staticmethod
    def _build_session() -> requests.Session:
        s = requests.Session()
        retry = Retry(
            total=5,
            backoff_factor=1.0,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=("GET",),
            respect_retry_after_header=True,
        )
        s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=32))
        s.headers.update({"User-Agent": "MaliVerse-SkillMonitor/1.0"})
        return s

    def _get_json(self, path: str, params: dict = None) -> dict:
        resp = self.session.get(f"{API_BASE}{path}", params=params, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        return resp.json()

    def _iter_catalog(self, stop_at_updated_at: Optional[int] = None) -> Iterator[dict]:
        """Yield catalog items newest-first.

        The catalog is sorted by updatedAt desc, so when ``stop_at_updated_at`` is
        given we stop as soon as we reach an item at/older than it (incremental).
        """
        cursor = None
        while True:
            params = {"limit": PAGE_LIMIT}
            if cursor:
                params["cursor"] = cursor  # nextCursor is an opaque string — verbatim
            data = self._get_json("/skills", params=params)
            items = data.get("items", [])
            if not items:
                break
            for item in items:
                if stop_at_updated_at is not None and int(item.get("updatedAt") or 0) <= stop_at_updated_at:
                    return
                yield item
            cursor = data.get("nextCursor")
            if not cursor:
                break

    # ─────────────────── State ───────────────────

    def _read_state(self) -> Optional[int]:
        try:
            return json.loads(self.state_file.read_text()).get("last_updated_at")
        except (FileNotFoundError, json.JSONDecodeError):
            return None

    def _write_state(self, last_updated_at: int) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps({"last_updated_at": int(last_updated_at)}))

    # ─────────────────── Identity / dedup ───────────────────

    @staticmethod
    def _item_version(item: dict) -> str:
        latest = item.get("latestVersion") or {}
        return latest.get("version") or (item.get("tags") or {}).get("latest") or "1.0.0"

    def _is_known(self, db, slug: str, version: str) -> bool:
        """True if this slug+version is already in the DB (from a prior run or the
        old git-based collection) and can therefore be skipped."""
        return db.threats.find_one(
            {"platform": "ClawHub", "name": slug, "updated_at_version": version},
            {"_id": 1},
        ) is not None

    # ─────────────────── Build skill dict ───────────────────

    def _resolve_owner(self, slug: str, item: dict = None) -> Tuple[str, str]:
        """Return (owner_handle, owner_avatar) via the package detail endpoint.

        Slugs are NOT unique across owners: for an ambiguous slug the bare
        ``/packages/{slug}`` endpoint returns 409 AMBIGUOUS_SKILL_SLUG with the
        candidate owners listed in the body. We then re-fetch each candidate
        with ``?owner=`` and pick the one matching the catalog item's updatedAt
        (fallback: latest version). Without this, ambiguous skills got owner
        "unknown" (colliding ids) and their downloads 409'd.
        """
        try:
            data = self._get_json(f"/packages/{slug}")
            owner = data.get("owner") or {}
            pkg = data.get("package") or {}
            handle = owner.get("handle") or pkg.get("ownerHandle") or "unknown"
            return handle, owner.get("image", "")
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 409:
                resolved = self._resolve_ambiguous_owner(slug, e.response, item)
                if resolved:
                    return resolved
            logger.warning(f"ClawHub: resolve owner for {slug} failed: {e}")
            return "unknown", ""
        except Exception as e:
            logger.warning(f"ClawHub: resolve owner for {slug} failed: {e}")
            return "unknown", ""

    def _resolve_ambiguous_owner(self, slug: str, resp, item: dict = None) -> Optional[Tuple[str, str]]:
        """Disambiguate a 409 AMBIGUOUS_SKILL_SLUG response against the catalog item."""
        try:
            body = resp.json()
        except ValueError:
            return None
        if body.get("code") != "AMBIGUOUS_SKILL_SLUG":
            return None
        handles = [m.get("ownerHandle") for m in body.get("matches", []) if m.get("ownerHandle")]
        item_updated = int((item or {}).get("updatedAt") or 0)
        item_version = self._item_version(item) if item else None
        fallback = None
        for handle in handles:
            try:
                data = self._get_json(f"/packages/{slug}", params={"owner": handle})
            except Exception as e:
                logger.warning(f"ClawHub: probe candidate owner {handle} for {slug} failed: {e}")
                continue
            owner = data.get("owner") or {}
            pkg = data.get("package") or {}
            avatar = owner.get("image", "")
            if item_updated and int(pkg.get("updatedAt") or 0) == item_updated:
                return handle, avatar
            latest = pkg.get("latestVersion")
            if isinstance(latest, dict):
                latest = latest.get("version")
            if not latest:
                tags = pkg.get("tags")
                latest = tags.get("latest") if isinstance(tags, dict) else None
            if item_version and latest == item_version and fallback is None:
                fallback = (handle, avatar)
        if fallback:
            logger.info(f"ClawHub: ambiguous slug {slug} resolved to {fallback[0]} by version match")
        return fallback

    def _build_skill_data(self, item: dict) -> Dict:
        """Build a normalized skill dict (schema-compatible with the old collector)
        from a catalog item. Performs one detail call to resolve the owner handle."""
        slug = item["slug"]
        owner_handle, owner_avatar = self._resolve_owner(slug, item)
        version = self._item_version(item)
        stats = item.get("stats") or {}

        return {
            "id": f"clawhub-{owner_handle}-{slug}",
            "updatedAt": int(item.get("updatedAt") or 0),
            "version": version,
            "version_history": [],
            "name": slug,
            "author": owner_handle,
            "authorAvatar": owner_avatar,
            "description": item.get("description") or item.get("summary") or item.get("displayName", slug),
            "githubUrl": f"https://clawhub.ai/{owner_handle}/{slug}",
            "path": "SKILL.md",
            "branch": "main",
            "stars": int(stats.get("stars") or 0),
            "forks": 0,
            "platform": "ClawHub",
            "category": "",
            "_slug": slug,
            # Registry popularity metrics — not in the old git data; stored after insert.
            "_downloads": int(stats.get("downloads") or 0),
            "_installs": int(stats.get("installsAllTime") or 0),
        }

    # ─────────────────── Discover new skills ───────────────────

    def fetch_recent(self) -> List[dict]:
        """Incremental: return catalog items new/updated since the last cycle.

        Returns raw catalog items (cheap — no detail calls here); owner resolution
        and download happen in parallel inside ``parse_data``. Already-known
        slug+version pairs are filtered out so we never re-process them.
        """
        db = get_db_manager()
        last = self._read_state()

        if last is None:
            # First run after migration: record a baseline so this incremental path
            # doesn't treat the whole 70k catalog as "new". Full ingestion is the
            # job of full_scan() / clawhub_batch.py.
            newest = next((int(i.get("updatedAt") or 0) for i in self._iter_catalog()), None)
            if newest:
                self._write_state(newest)
                logger.info(f"ClawHub: no prior state — baseline updatedAt={newest}")
            return []

        candidates = []
        max_seen = last
        for item in self._iter_catalog(stop_at_updated_at=last):
            max_seen = max(max_seen, int(item.get("updatedAt") or 0))
            if self._is_known(db, item.get("slug"), self._item_version(item)):
                continue
            candidates.append(item)

        if max_seen > last:
            self._write_state(max_seen)
        logger.info(f"ClawHub: {len(candidates)} new/updated skills since last cycle")
        return candidates

    def full_scan(self) -> List[dict]:
        """Backfill: enumerate the entire catalog and return items not yet in the
        DB (skips everything already collected, incl. the old ~66k)."""
        db = get_db_manager()
        missing = []
        scanned = 0
        newest = self._read_state() or 0
        for item in self._iter_catalog():
            scanned += 1
            newest = max(newest, int(item.get("updatedAt") or 0))
            if not self._is_known(db, item.get("slug"), self._item_version(item)):
                missing.append(item)
            if scanned % 1000 == 0:
                logger.info(f"ClawHub full scan: {scanned} scanned, {len(missing)} to ingest")
        if newest:
            self._write_state(newest)
        logger.info(f"ClawHub full scan: {scanned} scanned, {len(missing)} to ingest")
        return missing

    # ─────────────────── Pipeline: resolve → download → detect ───────────────────

    def parse_data(self, items: List[dict], task_id: str = None):
        """Pipeline: per item, resolve owner + download ZIP (parallel), then detect.

        ``items`` are raw catalog items from fetch_recent()/full_scan().
        """
        if not items:
            logger.info("ClawHub: no skills to process")
            return

        self.current_task_id = task_id
        db = get_db_manager()
        download_workers = SkillMonitorConfig.DOWNLOAD_WORKERS

        if self.task_logger and self.current_task_id:
            self.task_logger.update_total_skills(self.current_task_id, len(items))

        logger.info(f"ClawHub pipeline: {len(items)} skills, {download_workers} workers")

        detect_queue = queue.Queue()
        consumer = threading.Thread(
            target=self._detection_consumer,
            args=(db, detect_queue),
            daemon=True,
        )
        consumer.start()

        with ThreadPoolExecutor(max_workers=download_workers) as pool:
            future_to_item = {pool.submit(self._prepare_and_copy, db, item): item for item in items}

            for future in as_completed(future_to_item):
                item = future_to_item[future]
                try:
                    skill, sg_id, save_dir = future.result()
                    detect_queue.put((skill, sg_id, save_dir))
                except Exception as e:
                    slug = item.get("slug", "")
                    logger.error(f"ClawHub prepare failed {slug}: {e}")
                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_skill_result(
                            self.current_task_id,
                            skill_id=f"clawhub-{slug}",
                            name=slug,
                            version=self._item_version(item),
                            status="failed",
                            error=str(e),
                        )

        detect_queue.put(_SENTINEL)
        consumer.join()
        logger.info("ClawHub pipeline complete")

    def _detection_consumer(self, db, detect_queue: queue.Queue):
        """Pull prepared skills from queue, run detection."""
        while True:
            item = detect_queue.get()
            if item is _SENTINEL:
                break

            skill, sg_id, save_dir = item
            skill_id = skill.get("id", "")
            name = skill.get("name", "")
            version = skill.get("version", str(skill.get("updatedAt", 0)))
            detect_start = datetime.now()

            try:
                self._run_detection(db, skill, sg_id, save_dir)

                detect_end = datetime.now()
                duration = (detect_end - detect_start).total_seconds()

                record = db.get_threat(sg_id)
                detection_results = record.get("detection_results", {}) if record else {}

                if self.task_logger and self.current_task_id:
                    self.task_logger.add_skill_result(
                        self.current_task_id,
                        skill_id=skill_id,
                        name=name,
                        version=version,
                        status="success",
                        detection_results=detection_results,
                        start_time=detect_start,
                        end_time=detect_end,
                        duration=duration,
                    )

            except Exception as e:
                logger.error(f"ClawHub detection failed {name} ({skill_id}): {e}")
                import traceback
                logger.error(traceback.format_exc())

                if self.task_logger and self.current_task_id:
                    self.task_logger.add_skill_result(
                        self.current_task_id,
                        skill_id=skill_id,
                        name=name,
                        version=version,
                        status="failed",
                        error=str(e),
                    )

    # ─────────────────── Atomic operations ───────────────────

    def _download_and_extract(self, slug: str, dst_dir: Path, owner: str = None) -> None:
        """Download the skill's ZIP artifact and extract it into dst_dir.

        ``GET /packages/{slug}/download`` 307-redirects to a storage URL serving a
        ZIP. Extraction is hardened against zip-slip — these are untrusted samples.
        ``owner`` is passed as ``?owner=`` to disambiguate non-unique slugs
        (bare-slug downloads 409 with AMBIGUOUS_SKILL_SLUG for those).
        """
        params = {"owner": owner} if owner and owner != "unknown" else None
        resp = self.session.get(
            f"{API_BASE}/packages/{slug}/download",
            params=params,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
        resp.raise_for_status()

        dst_dir.mkdir(parents=True, exist_ok=True)
        dst_root = dst_dir.resolve()
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                # A symlink is stored as an ordinary entry whose *content* is the
                # link target, so writing it produces a FILE where a DIRECTORY is
                # expected: the next member under that name made mkdir raise
                # FileExistsError and the whole skill failed to download (485
                # ClawHub skills). Whatever the link points at is extracted on its
                # own, so skipping the link itself loses nothing.
                if (member.external_attr >> 16) & 0o170000 == 0o120000:
                    continue
                target = (dst_dir / member.filename).resolve()
                # zip-slip guard: every extracted path must stay under dst_dir
                if dst_root != target and dst_root not in target.parents:
                    raise RuntimeError(f"unsafe path in archive: {member.filename}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)

    def _prepare_and_copy(self, db, item: dict) -> Tuple[Dict, str, str]:
        """Resolve owner, insert threat record, download + extract the skill files.
        Saves to {skill_id}/v{version}/ . Runs inside the download worker pool."""
        skill = self._build_skill_data(item)
        skill_id = skill["id"]
        slug = skill["_slug"]
        version = skill["version"]
        version_dir = f"v{version}"

        sg_id, doc_id = db.insert_threat(skill)

        db.update_threat(sg_id, {
            "updated_at_version": version,
            "version_history": skill.get("version_history", []),
            "downloads": skill.get("_downloads", 0),
            "installs": skill.get("_installs", 0),
        })

        save_dir = str(self.packages_dir / skill_id / version_dir)
        host_path = f"Packages/SkillMonitor/{skill_id}/{version_dir}"

        try:
            db.update_threat(sg_id, {"download_status": "downloading"})

            save_path = Path(save_dir)
            if save_path.exists():
                shutil.rmtree(save_path)
            self._download_and_extract(slug, save_path, owner=skill.get("author"))

            file_count = 0
            total_size = 0
            for root, _, files in os.walk(save_dir):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    file_count += 1
                    total_size += os.path.getsize(fpath)

            db.update_threat(sg_id, {
                "download_status": "completed",
                "local_path": save_dir,
                "host_path": host_path,
                "file_count": file_count,
                "total_size": total_size,
                "downloaded_at": datetime.utcnow().isoformat(),
            })
            logger.info(f"ClawHub copied {skill_id}: {file_count} files, {total_size} bytes")
            return skill, sg_id, save_dir

        except Exception as e:
            logger.error(f"ClawHub download failed {skill_id}: {e}")
            db.update_threat(sg_id, {
                "download_status": "failed",
                "download_error": str(e),
            })
            raise

    def _run_detection(self, db, skill: Dict, sg_id: str, save_dir: str):
        """Run detection via SkillGuard API (unchanged from the git-based collector)."""
        skill_id = skill["id"]
        version = skill.get("version", str(skill.get("updatedAt", 0)))

        logger.info(f"ClawHub detecting {skill_id}")
        db.update_threat(sg_id, {"detection_status": "running"})

        # Tools are configured independently per pipeline via the admin console
        # (settings.detection_tools.skillguard_clawhub) — the server resolves which
        # tools run from this profile.
        detect_result = self.detection_tools.detect(
            save_dir, skill_id, tool_profile="skillguard_clawhub")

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
                updated_at_version=version,
                tool_name=tool_name,
                result=tool_detail["flag"],
                report=tool_detail["report"],
                execution_time=tool_detail["execution_time"],
            )

        logger.info(
            f"ClawHub detected {skill_id}: "
            f"flag={detect_result['detection_flag']}, risk={detect_result['risk_score']}"
        )
