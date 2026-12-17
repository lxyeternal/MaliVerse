"""Tencent SkillHub collector (skillhub.cn / skillhub.tencent.com).

  GET {API}/api/skills?page=&pageSize=&sortBy=&order=    anonymous catalogue (~260k)
  GET {API}/api/v1/download?slug=&namespace=&version=    302 -> ZIP on Tencent COS

There is no "new since" feed: the only time sort is ``updated_at`` and the site
re-stamps it for the whole catalogue every few hours. The collector therefore
SWEEPS the catalogue (sorted by downloads, which barely moves) and relies on
(id, version) to tell what it already holds; a finished sweep is repeated after
SKILLHUB_SWEEP_INTERVAL. The position is kept in a state file, so a restart
resumes the sweep instead of starting over.

About a quarter of the catalogue (``source=clawhub``) mirrors ClawHub and carries
the original link in ``upstream_url``. When we already hold that ClawHub skill the
mirror is only recorded as a listing (``skill_listings``) — not downloaded, not
scanned. Everything else is inserted + downloaded like any other source and left
``detection_status=pending`` for the detection pipeline; identical content is
recognised there by its fingerprint (archive.py).
"""

import hashlib
import io
import json
import os
import re
import shutil
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests
from loguru import logger
from pymongo import UpdateOne
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from configs.config import SkillMonitorConfig
from database import get_db_manager

API_BASE = SkillMonitorConfig.SKILLHUB_API_BASE.rstrip("/")
PAGE_SIZE = SkillMonitorConfig.SKILLHUB_PAGE_SIZE
PLATFORM = "SkillHub"
PROFILE = "skillguard_skillhub"

MAX_DOWNLOAD_ATTEMPTS = 3

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(value: str, limit: int = 120) -> str:
    """A string usable as one path component (ids become directory names)."""
    cleaned = _UNSAFE.sub("_", str(value or "")).strip("._") or "x"
    if len(cleaned) > limit:
        cleaned = cleaned[:limit - 9] + "-" + hashlib.sha1(str(value).encode()).hexdigest()[:8]
    return cleaned


def extract_zip(content: bytes, dst_dir: Path) -> Tuple[int, int]:
    """Extract an untrusted ZIP into dst_dir. Returns (file_count, total_size).

    Guards: zip-slip, symlink entries (stored as files holding the link target),
    and archives that expand past the configured limits.
    """
    max_files = SkillMonitorConfig.ZIP_MAX_FILES
    max_bytes = SkillMonitorConfig.ZIP_MAX_BYTES
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_root = dst_dir.resolve()
    file_count = total_size = 0
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        for member in zf.infolist():
            if member.is_dir() or (member.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            target = (dst_dir / member.filename).resolve()
            if dst_root != target and dst_root not in target.parents:
                raise RuntimeError(f"unsafe path in archive: {member.filename}")
            if file_count >= max_files or total_size + member.file_size > max_bytes:
                raise RuntimeError(f"archive expands past {max_files} files / {max_bytes} bytes")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            file_count += 1
            total_size += member.file_size
    return file_count, total_size


class SkillHubCollector:

    def __init__(self):
        self.packages_dir = SkillMonitorConfig.PACKAGES_DIR
        self.state_file = self.packages_dir / ".skillhub_state.json"
        self.session = self._build_session()

    @staticmethod
    def _build_session() -> requests.Session:
        s = requests.Session()
        retry = Retry(total=4, backoff_factor=2.0, status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=("GET",), respect_retry_after_header=True)
        s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
        s.headers.update({"User-Agent": "MaliVerse-SkillMonitor/1.0"})
        return s

    # ─────────────────── state ───────────────────

    def read_state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def write_state(self, state: dict) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        os.replace(tmp, self.state_file)

    # ─────────────────── catalogue ───────────────────

    def fetch_page(self, page: int) -> Tuple[List[dict], int]:
        # The adapter retries connects and 5xx; a body that breaks off or stalls
        # mid-read (seen several times an hour) surfaces here and is retried too.
        for attempt in range(3):
            try:
                resp = self.session.get(
                    f"{API_BASE}/api/skills",
                    params={"page": page, "pageSize": PAGE_SIZE, "sortBy": "downloads", "order": "desc"},
                    timeout=SkillMonitorConfig.SKILLHUB_REQUEST_TIMEOUT,
                )
                resp.raise_for_status()
                body = resp.json()
                break
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout,
                    requests.exceptions.ChunkedEncodingError, ValueError) as e:
                if attempt == 2:
                    raise
                logger.warning(f"SkillHub page {page}: {str(e)[:120]}; retrying")
                time.sleep(5 * (attempt + 1))
        if body.get("code") != 0:
            raise RuntimeError(f"SkillHub API error: {str(body)[:200]}")
        data = body.get("data") or {}
        return data.get("skills") or [], int(data.get("total") or 0)

    @staticmethod
    def _identity(item: dict) -> Optional[dict]:
        ns = item.get("namespace") or {}
        handle, slug = ns.get("handle") or item.get("ownerName"), item.get("slug")
        if not handle or not slug:
            return None
        upstream = item.get("upstream_url") or ""
        mirror_of = None
        m = re.match(r"https://clawhub\.ai/([^/]+)/([^/?#]+)", upstream)
        if m:
            mirror_of = f"clawhub-{m.group(1)}-{m.group(2)}"
        return {
            "handle": handle,
            "slug": slug,
            "id": f"skillhub-{safe_name(handle, 60)}-{safe_name(slug)}",
            "version": str(item.get("version") or "0"),
            "mirror_of": mirror_of,
            "upstream": upstream,
        }

    def process_page(self, items: List[dict]) -> Dict[str, int]:
        """Record every item as a listing; download the ones we do not hold."""
        db = get_db_manager()
        idents = [(item, ident) for item in items if (ident := self._identity(item))]
        ids = {i["id"] for _, i in idents} | {i["mirror_of"] for _, i in idents if i["mirror_of"]}
        held_ids, rows = set(), {}
        for row in db.threats.find(
                {"id": {"$in": list(ids)}},
                {"_id": 0, "id": 1, "updated_at_version": 1, "sg_id": 1,
                 "download_status": 1, "download_attempts": 1}):
            held_ids.add(row["id"])
            rows[(row["id"], row["updated_at_version"])] = row

        now = datetime.utcnow().isoformat()
        listing_ops, todo = [], []
        stats = {"seen": len(idents), "mirror": 0, "known": 0, "new": 0, "failed": 0}
        for item, ident in idents:
            if ident["mirror_of"] and ident["mirror_of"] in held_ids:
                canonical = ident["mirror_of"]          # ClawHub collector owns this skill
                stats["mirror"] += 1
            else:
                canonical = ident["id"]
                row = rows.get((ident["id"], ident["version"]))
                if row is None:
                    todo.append((item, ident, None))
                elif (row.get("download_status") in ("failed", "downloading", "pending")
                      and int(row.get("download_attempts") or 1) < MAX_DOWNLOAD_ATTEMPTS):
                    todo.append((item, ident, row))      # earlier download failed: try again
                else:
                    stats["known"] += 1
            listing_ops.append(UpdateOne(
                {"_id": f"skillhub:{ident['handle']}/{ident['slug']}"},
                {"$set": {
                    "platform": PLATFORM,
                    "canonical_id": canonical,
                    "version": ident["version"],
                    "source": item.get("source"),
                    "upstream_url": ident["upstream"] or None,
                    "url": f"https://skillhub.cn/skills/{ident['handle']}/{ident['slug']}",
                    "downloads": int(item.get("downloads") or 0),
                    "last_seen": now,
                }, "$setOnInsert": {"first_seen": now}},
                upsert=True,
            ))
        if listing_ops:
            db.listings.bulk_write(listing_ops, ordered=False)

        if todo:
            with ThreadPoolExecutor(max_workers=SkillMonitorConfig.DOWNLOAD_WORKERS) as pool:
                futures = {pool.submit(self._insert_and_download, db, item, ident, row): ident
                           for item, ident, row in todo}
                for future in as_completed(futures):
                    try:
                        future.result()
                        stats["new"] += 1
                    except Exception as e:
                        stats["failed"] += 1
                        logger.error(f"SkillHub download failed {futures[future]['id']}: {e}")
        return stats

    # ─────────────────── insert + download ───────────────────

    def _insert_and_download(self, db, item: dict, ident: dict, row: Optional[dict] = None) -> None:
        skill_id, version = ident["id"], ident["version"]
        attempts = int((row or {}).get("download_attempts") or (1 if row else 0)) + 1
        sg_id = row["sg_id"] if row else db.insert_threat({
            "id": skill_id,
            "updatedAt": version,
            "name": ident["slug"],
            "author": ident["handle"],
            "authorAvatar": item.get("iconUrl") or "",
            "description": item.get("description") or item.get("description_zh") or item.get("name") or "",
            "githubUrl": f"https://skillhub.cn/skills/{ident['handle']}/{ident['slug']}",
            "path": "SKILL.md",
            "branch": "main",
            "stars": int(item.get("stars") or 0),
            "forks": 0,
            "platform": PLATFORM,
            "category": item.get("category") or "",
        })[0]
        version_dir = f"v{safe_name(version, 60)}"
        save_dir = self.packages_dir / skill_id / version_dir
        db.update_threat(sg_id, {
            "detect_profile": PROFILE,
            "display_name": item.get("name") or "",
            "source": item.get("source") or "",
            "upstream_url": ident["upstream"] or None,
            "downloads": int(item.get("downloads") or 0),
            "installs": int(item.get("installs") or 0),
            "download_status": "downloading",
            "download_attempts": attempts,
        })
        try:
            resp = self.session.get(
                f"{API_BASE}/api/v1/download",
                params={"slug": ident["slug"], "namespace": ident["handle"], "version": item.get("version") or None},
                timeout=SkillMonitorConfig.SKILLHUB_DOWNLOAD_TIMEOUT,
                stream=True,
            )
            resp.raise_for_status()
            buf = io.BytesIO()
            for chunk in resp.iter_content(chunk_size=1 << 16):
                buf.write(chunk)
                if buf.tell() > SkillMonitorConfig.ZIP_MAX_DOWNLOAD_BYTES:
                    resp.close()
                    raise RuntimeError(f"archive larger than {SkillMonitorConfig.ZIP_MAX_DOWNLOAD_BYTES} bytes")
            if save_dir.exists():
                shutil.rmtree(save_dir)
            file_count, total_size = extract_zip(buf.getvalue(), save_dir)
            db.update_threat(sg_id, {
                "download_status": "completed",
                "local_path": str(save_dir),
                "host_path": f"Packages/SkillMonitor/{skill_id}/{version_dir}",
                "file_count": file_count,
                "total_size": total_size,
                "download_error": None,
                "downloaded_at": datetime.utcnow().isoformat(),
            })
        except Exception as e:
            db.update_threat(sg_id, {"download_status": "failed", "download_error": str(e)[:500]})
            raise

    # ─────────────────── sweep ───────────────────

    def sweep_pages(self, max_pages: int, should_stop=lambda: False) -> dict:
        """Advance the sweep by up to ``max_pages`` catalogue pages.

        Returns the state; ``state["finished_at"]`` is set once the catalogue end
        was reached (the next call then starts a new sweep at page 1).
        """
        state = self.read_state()
        if not state.get("page") or state.get("finished_at"):
            state = {"page": 1, "started_at": datetime.utcnow().isoformat(),
                     "sweep": int(state.get("sweep", 0)) + 1,
                     "totals": {"seen": 0, "mirror": 0, "known": 0, "new": 0, "failed": 0}}
            logger.info(f"SkillHub sweep #{state['sweep']} started")
        totals = state["totals"]

        for _ in range(max_pages):
            if should_stop():
                break
            page = state["page"]
            t0 = time.time()
            items, total = self.fetch_page(page)
            if not items:
                state["finished_at"] = datetime.utcnow().isoformat()
                logger.info(f"SkillHub sweep #{state['sweep']} finished at page {page}: {totals}")
                self.write_state(state)
                break
            stats = self.process_page(items)
            for k, v in stats.items():
                totals[k] = totals.get(k, 0) + v
            state["page"] = page + 1
            state["catalogue_total"] = total
            self.write_state(state)
            logger.info(
                f"SkillHub page {page}/{(total + PAGE_SIZE - 1) // PAGE_SIZE}: {stats['new']} new, "
                f"{stats['known']} known, {stats['mirror']} ClawHub mirrors, {stats['failed']} failed "
                f"({time.time() - t0:.0f}s)")
        return state
