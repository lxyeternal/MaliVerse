"""skills.sh collector.

skills.sh is a directory of skills that live in GitHub repositories; a skill is
addressed as ``<owner>/<repo>/<skill>``. The site publishes its catalogue as
sitemaps (10,000 skills per file), which is what we enumerate.

A sweep groups the catalogue by repository and fetches each repository ONCE as a
tarball from codeload.github.com (anonymous, not subject to the API rate limit).
The tarball's ETag is remembered per repository, so a later sweep costs one
conditional request (304) for every repository that did not change.

skills.sh has no version numbers. The version of a row is the first 12 hex digits
of the skill directory's content fingerprint: unchanged content is recognised
before anything is inserted, and a changed skill becomes a new version.
"""

import os
import re
import shutil
import tarfile
import tempfile
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Dict, List, Optional

import requests
from loguru import logger
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import archive
from configs.config import SkillMonitorConfig
from crawler.skillhub_collector import safe_name
from crawler.utils.download import (ROOT_MAX_BYTES, ROOT_MAX_FILE_BYTES, ROOT_MAX_FILES,
                                    ROOT_MAX_TARBALL_BYTES, ROOT_SKIP_DIRS, ROOT_SKIP_EXT)
from database import get_db_manager

PLATFORM = "skills.sh"
TARBALL_MAX_SECONDS = int(os.getenv("SKILLSSH_TARBALL_SECONDS", "900"))
PROFILE = "skillguard_skillssh"
SITE = "https://www.skills.sh"

_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>")
_NAME = re.compile(r"^name:\s*(.+?)\s*$", re.M)
_DESC = re.compile(r"^description:\s*(.+?)\s*$", re.M)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().strip("\"'").lower()).strip("-")


def _front_matter(text: str) -> Dict[str, str]:
    """name / description from a SKILL.md front matter block (best effort)."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    block = text[3:end if end != -1 else 4000]
    out = {}
    for key, rx in (("name", _NAME), ("description", _DESC)):
        m = rx.search(block)
        if not m:
            continue
        value = m.group(1).strip()
        if value in (">", "|", ">-", "|-", ">+", "|+"):          # YAML block scalar
            lines = []
            for line in block[m.end():].split("\n")[1:]:
                if line.strip() and not line.startswith((" ", "\t")):
                    break
                lines.append(line.strip())
            value = " ".join(x for x in lines if x)
        out[key] = value.strip("\"'")[:2000]
    return out


class SkillsShCollector:

    def __init__(self):
        self.packages_dir = SkillMonitorConfig.PACKAGES_DIR
        self.staging_dir = self.packages_dir / ".staging"
        self.session = self._build_session()

    @staticmethod
    def _build_session() -> requests.Session:
        s = requests.Session()
        retry = Retry(total=3, backoff_factor=3.0, status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=("GET",), respect_retry_after_header=True)
        s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
        s.headers.update({"User-Agent": "MaliVerse-SkillMonitor/1.0"})
        return s

    # ─────────────────── catalogue ───────────────────

    def fetch_catalogue(self) -> Dict[str, List[str]]:
        """{"owner/repo": [skill, ...]} from the site's sitemaps."""
        resp = self.session.get(SkillMonitorConfig.SKILLSSH_SITEMAP_URL, timeout=60)
        resp.raise_for_status()
        sitemaps = [u for u in _LOC.findall(resp.text) if "sitemap-skills" in u]
        if not sitemaps:
            raise RuntimeError("skills.sh sitemap index lists no skill sitemaps")
        repos = defaultdict(set)
        for url in sitemaps:
            resp = self.session.get(url, timeout=120)
            resp.raise_for_status()
            for loc in _LOC.findall(resp.text):
                parts = loc.split("skills.sh/", 1)[-1].strip("/").split("/")
                if len(parts) == 3 and all(parts):
                    repos[f"{parts[0]}/{parts[1]}"].add(parts[2])
        return {repo: sorted(skills) for repo, skills in repos.items()}

    # ─────────────────── one repository ───────────────────

    def process_repo(self, db, repo: str, skills: List[str]) -> Dict[str, int]:
        stats = {"listed": len(skills), "new": 0, "known": 0, "missing": 0, "unchanged_repo": 0}
        state_id = f"skillssh:{repo}"
        state = db.source_state.find_one({"_id": state_id}) or {}
        headers = {}
        # The stored ETag is only usable when every listed skill was already looked at.
        if state.get("etag") and set(skills) <= set(state.get("skills") or []):
            headers["If-None-Match"] = state["etag"]

        resp = self.session.get(f"https://codeload.github.com/{repo}/tar.gz/HEAD",
                                headers=headers, stream=True, timeout=(10, 180))
        now = datetime.utcnow().isoformat()
        if resp.status_code == 304:
            resp.close()
            db.source_state.update_one({"_id": state_id}, {"$set": {"checked_at": now}})
            stats["unchanged_repo"] = 1
            stats["known"] = len(skills)
            return stats
        if resp.status_code != 200:
            resp.close()
            db.source_state.update_one(
                {"_id": state_id},
                {"$set": {"platform": PLATFORM, "checked_at": now, "error": f"HTTP {resp.status_code}"}},
                upsert=True)
            raise RuntimeError(f"tarball HTTP {resp.status_code}")

        with tempfile.NamedTemporaryFile(suffix=".tar.gz", dir=str(self.staging_dir)) as tmp:
            streamed = 0
            deadline = time.time() + TARBALL_MAX_SECONDS
            for chunk in resp.iter_content(chunk_size=1 << 16):
                tmp.write(chunk)
                streamed += len(chunk)
                # The read timeout only bounds one socket read; a connection that
                # drips a few KB/s would otherwise hold the sweep on one repo for hours.
                problem = (f"tarball larger than {ROOT_MAX_TARBALL_BYTES} bytes"
                           if streamed > ROOT_MAX_TARBALL_BYTES else
                           f"tarball not finished after {TARBALL_MAX_SECONDS}s ({streamed} bytes)"
                           if time.time() > deadline else None)
                if problem:
                    resp.close()
                    db.source_state.update_one(
                        {"_id": state_id},
                        {"$set": {"platform": PLATFORM, "checked_at": now, "error": problem}},
                        upsert=True)
                    raise RuntimeError(problem)
            tmp.flush()

            with tarfile.open(tmp.name, "r:gz") as tar:
                commit = (tar.pax_headers or {}).get("comment", "")
                located = self._locate(tar, skills)
            stats["missing"] = len(skills) - len(located)
            if located:
                with tarfile.open(tmp.name, "r:gz") as tar:
                    staged = self._extract(tar, located)
                for skill, info in located.items():
                    try:
                        if self._store(db, repo, skill, info, staged.get(skill), commit):
                            stats["new"] += 1
                        else:
                            stats["known"] += 1
                    finally:
                        if staged.get(skill) and os.path.isdir(staged[skill]):
                            shutil.rmtree(staged[skill], ignore_errors=True)

        db.source_state.update_one(
            {"_id": state_id},
            {"$set": {"platform": PLATFORM, "etag": resp.headers.get("ETag"), "commit": commit,
                      "skills": skills, "found": len(located), "checked_at": now, "error": None}},
            upsert=True)
        return stats

    @staticmethod
    def _locate(tar: tarfile.TarFile, skills: List[str]) -> Dict[str, dict]:
        """Find the directory of each listed skill: {skill: {"dir", "name", "description"}}.

        A skill directory is one that holds a SKILL.md. It answers to the name in
        its front matter and to its own directory name; when several match, the
        front-matter match closest to the repository root wins.
        """
        wanted = {_slug(s): s for s in skills}
        best = {}
        for member in tar:
            if not member.isfile() or os.path.basename(member.name) != "SKILL.md":
                continue
            parts = member.name.split("/")[1:-1]             # drop "<repo>-HEAD/" and the file
            if ".." in parts or any(p in ROOT_SKIP_DIRS for p in parts):
                continue
            src = tar.extractfile(member)
            meta = _front_matter(src.read(8192).decode("utf-8", "replace")) if src else {}
            keys = [(0, _slug(meta.get("name", "")))]
            if parts:
                keys.append((1, _slug(parts[-1])))
            for kind, key in keys:
                skill = wanted.get(key)
                if not skill:
                    continue
                rank = (kind, len(parts), "/".join(parts))
                if skill not in best or rank < best[skill]["rank"]:
                    best[skill] = {"rank": rank, "dir": "/".join(parts),
                                   "name": meta.get("name") or skill,
                                   "description": meta.get("description", "")}
        return best

    def _extract(self, tar: tarfile.TarFile, located: Dict[str, dict]) -> Dict[str, str]:
        """Extract every located skill directory into its own staging directory."""
        by_dir = {info["dir"]: skill for skill, info in located.items()}
        staged = {skill: str(self.staging_dir / uuid.uuid4().hex) for skill in located}
        counts = defaultdict(lambda: [0, 0])
        for member in tar:
            if not member.isfile():
                continue
            parts = member.name.split("/")[1:]
            if not parts or ".." in parts or any(p in ROOT_SKIP_DIRS for p in parts[:-1]):
                continue
            # the deepest located directory that contains this file owns it
            skill = rel = None
            for depth in range(len(parts) - 1, -1, -1):
                skill = by_dir.get("/".join(parts[:depth]))
                if skill:
                    rel = parts[depth:]
                    break
            if not skill:
                continue
            if os.path.splitext(parts[-1])[1].lower() in ROOT_SKIP_EXT or member.size > ROOT_MAX_FILE_BYTES:
                continue
            n = counts[skill]
            if n[0] >= ROOT_MAX_FILES or n[1] + member.size > ROOT_MAX_BYTES:
                continue
            src = tar.extractfile(member)
            if src is None:
                continue
            dest = os.path.join(staged[skill], *rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            n[0] += 1
            n[1] += member.size
        return staged

    def _store(self, db, repo: str, skill: str, info: dict, staged: Optional[str], commit: str) -> bool:
        """Insert the staged skill unless this exact content is already held. True = new."""
        if not staged or not os.path.isdir(staged):
            return False
        scanned = archive.scan(staged)
        if scanned is None:
            return False
        owner, repo_name = repo.split("/", 1)
        skill_id = f"skillssh-{safe_name(owner, 50)}-{safe_name(repo_name, 60)}-{safe_name(skill, 100)}"
        version = scanned["hash"][:12]
        existing = db.find_existing(skill_id, version)
        if existing and existing.get("download_status") == "completed":
            return False

        ref = commit or "HEAD"
        # a row left without files by an interrupted run is completed, not duplicated
        sg_id = existing["sg_id"] if existing else db.insert_threat({
            "id": skill_id,
            "updatedAt": version,
            "name": skill,
            "author": owner,
            "authorAvatar": f"https://github.com/{owner}.png",
            "description": info.get("description") or "",
            "githubUrl": f"https://github.com/{repo}/tree/{ref}/{info['dir']}".rstrip("/"),
            "path": f"{info['dir']}/SKILL.md".lstrip("/"),
            "branch": ref,
            "platform": PLATFORM,
        })[0]
        save_dir = self.packages_dir / skill_id / version
        save_dir.parent.mkdir(parents=True, exist_ok=True)
        if save_dir.exists():
            shutil.rmtree(save_dir)
        os.rename(staged, save_dir)
        db.update_threat(sg_id, {
            "detect_profile": PROFILE,
            "display_name": info.get("name") or skill,
            "source_url": f"{SITE}/{repo}/{skill}",
            "repo": repo,
            "commit": commit,
            "download_status": "completed",
            "local_path": str(save_dir),
            "host_path": f"Packages/SkillMonitor/{skill_id}/{version}",
            "file_count": scanned["file_count"],
            "total_size": scanned["total_size"],
            "downloaded_at": datetime.utcnow().isoformat(),
        })
        return True

    # ─────────────────── sweep ───────────────────

    def sweep(self, should_stop=lambda: False) -> Dict[str, int]:
        """One pass over the whole catalogue. Raises when the catalogue cannot be read."""
        db = get_db_manager()
        if self.staging_dir.exists():
            shutil.rmtree(self.staging_dir, ignore_errors=True)      # leftovers of a killed run
        self.staging_dir.mkdir(parents=True, exist_ok=True)

        catalogue = self.fetch_catalogue()
        totals = {"repos": len(catalogue), "repos_failed": 0, "listed": 0, "new": 0, "known": 0,
                  "missing": 0, "unchanged_repo": 0}
        logger.info(f"skills.sh sweep: {sum(len(v) for v in catalogue.values())} skills "
                    f"in {len(catalogue)} repositories")
        done = 0
        with ThreadPoolExecutor(max_workers=SkillMonitorConfig.DOWNLOAD_WORKERS) as pool:
            futures = {}
            for repo, skills in catalogue.items():
                futures[pool.submit(self._guarded, db, repo, skills, should_stop)] = repo
            for future in as_completed(futures):
                repo = futures[future]
                done += 1
                try:
                    stats = future.result()
                    if stats is None:
                        continue                                  # stopped / disk floor
                    for k, v in stats.items():
                        totals[k] = totals.get(k, 0) + v
                    if stats["new"] or stats["missing"]:
                        logger.info(f"skills.sh {repo}: {stats['new']} new, {stats['known']} known, "
                                    f"{stats['missing']} not found in the repository")
                except Exception as e:
                    totals["repos_failed"] += 1
                    logger.warning(f"skills.sh {repo}: {e}")
                if done % 200 == 0:
                    logger.info(f"skills.sh sweep progress: {done}/{len(catalogue)} repositories, {totals}")
        logger.info(f"skills.sh sweep finished: {totals}")
        return totals

    def _guarded(self, db, repo, skills, should_stop):
        if should_stop() or not archive.disk_ok():
            return None
        return self.process_repo(db, repo, skills)
