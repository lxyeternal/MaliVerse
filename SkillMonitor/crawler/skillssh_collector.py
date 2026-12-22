"""skills.sh collector.

skills.sh is a directory of skills that live in GitHub repositories; a skill is
addressed as ``<owner>/<repo>/<skill>``. The skill sitemaps stop at 20,000 skills
and the home page at about 10,000, a small part of the directory. The owner pages
have no such cap: ``/<owner>`` lists every repository with its skill count and
``/<owner>/<repo>`` lists every skill. So a sweep walks the owners named in the
sitemaps, least recently checked first (a restart therefore resumes), and reads a
repository page only when its skill count changed.

Each repository is fetched ONCE as a tarball from codeload.github.com (anonymous, not subject to the API rate limit).
The tarball's ETag is remembered per repository, so a later sweep costs one
conditional request (304) for every repository that did not change.

skills.sh has no version numbers. The version of a row is the first 12 hex digits
of the skill directory's content fingerprint: unchanged content is recognised
before anything is inserted, and a changed skill becomes a new version.
"""

import html
import os
import re
import shutil
import tarfile
import tempfile
import threading
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote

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
# Pause between two catalogue page requests, over all workers.
PAGE_INTERVAL = float(os.getenv("SKILLSSH_PAGE_INTERVAL", "0.5"))
# A repository whose tarball is too large or too slow costs a worker 15 minutes per
# attempt: leave it alone for this long before trying again.
SLOW_REPO_RETRY_DAYS = int(os.getenv("SKILLSSH_SLOW_REPO_RETRY_DAYS", "7"))

# A repository's skill list is read again after this long even if its count is the same.
LISTING_MAX_AGE_DAYS = int(os.getenv("SKILLSSH_LISTING_MAX_AGE_DAYS", "7"))
# GitHub account names have no dots; dotted sources are web sites, not repositories.
_OWNER = re.compile(r"[A-Za-z0-9_-]+")
_REPO = re.compile(r"[A-Za-z0-9_-]+/(?!\.{1,2}$)[A-Za-z0-9._-]+")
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
        self._page_lock = threading.Lock()
        self._next_page = 0.0

    @staticmethod
    def _build_session() -> requests.Session:
        s = requests.Session()
        retry = Retry(total=3, backoff_factor=3.0, status_forcelist=(429, 500, 502, 503, 504),
                      allowed_methods=("GET",), respect_retry_after_header=True)
        s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
        s.headers.update({"User-Agent": "MaliVerse-SkillMonitor/1.0"})
        return s

    # ─────────────────── catalogue ───────────────────

    def fetch_catalogue(self) -> Dict[str, Dict[str, List[str]]]:
        """{owner: {"owner/repo": [skill, ...]}} from the site's sitemaps.

        The skills are only the ones the sitemaps name; the owner pages add the rest.
        """
        resp = self.session.get(SkillMonitorConfig.SKILLSSH_SITEMAP_URL, timeout=60)
        resp.raise_for_status()
        index = _LOC.findall(resp.text)
        if not any("sitemap-skills" in u for u in index):
            raise RuntimeError("skills.sh sitemap index lists no skill sitemaps")
        if not any("sitemap-owners" in u for u in index):
            logger.warning("skills.sh sitemap index lists no owner sitemap: only owners of listed skills are swept")
        owners = {}                                   # lower-case owner -> (owner, {lower-case repo: (repo, skills)})
        for url in index:
            if "sitemap-skills" not in url and "sitemap-owners" not in url:
                continue
            resp = self.session.get(url, timeout=120)
            resp.raise_for_status()
            for loc in _LOC.findall(resp.text):
                parts = [unquote(p) for p in html.unescape(loc).split("skills.sh/", 1)[-1].strip("/").split("/")]
                if len(parts) > 3 or not all(parts) or not _OWNER.fullmatch(parts[0]):
                    continue
                if len(parts) > 1 and not _REPO.fullmatch(f"{parts[0]}/{parts[1]}"):
                    continue
                repos = owners.setdefault(parts[0].lower(), (parts[0], {}))[1]
                if len(parts) > 1:
                    repo = f"{parts[0]}/{parts[1]}"
                    skills = repos.setdefault(repo.lower(), (repo, set()))[1]
                    if len(parts) == 3:
                        skills.add(parts[2])
        return {owner: {repo: sorted(skills) for repo, skills in repos.values()}
                for owner, repos in owners.values()}

    def _page(self, path: str) -> str:
        """HTML of a public skills.sh page; requests of all workers are spaced out."""
        with self._page_lock:
            wait = self._next_page - time.time()
            if wait > 0:
                time.sleep(wait)
            self._next_page = time.time() + PAGE_INTERVAL
        resp = self.session.get(f"{SITE}/{path}", timeout=(10, 90))
        resp.raise_for_status()
        return resp.text

    @staticmethod
    def parse_owner_page(page: str, owner: str) -> Dict[str, Optional[int]]:
        """{"owner/repo": number of skills} from an owner page."""
        out = {}
        for m in re.finditer(rf'href="/({re.escape(owner)}/[^"/?#]+)"(.*?)</a>', page, re.S | re.I):
            repo = unquote(html.unescape(m.group(1)))
            if not _REPO.fullmatch(repo):
                continue
            # The count opens the paragraph under the heading; the heading is the
            # repository's own name and may itself look like a count ("5skills").
            p = re.search(r"<p\b[^>]*>(.*?)</p>", m.group(2), re.S)
            n = re.match(r"\s*([\d,]+)\s*skills?\b", re.sub(r"<[^>]+>", "", p.group(1))) if p else None
            out[repo] = int(n.group(1).replace(",", "")) if n else None
        if not out:
            # An owner with a single repository is redirected to that repository's page.
            for m in re.finditer(rf'href="/({re.escape(owner)}/[^"/?#]+)/[^"/?#]+"', page, re.I):
                repo = unquote(html.unescape(m.group(1)))
                if _REPO.fullmatch(repo):
                    out[repo] = None
        return out

    @staticmethod
    def parse_repo_page(page: str, repo: str) -> List[str]:
        """Skill names from a repository page."""
        return sorted({unquote(html.unescape(x)) for x in
                       re.findall(rf'href="/{re.escape(repo)}/([^"/?#]+)"', page, re.I)})

    def list_repo(self, db, repo: str, count: Optional[int], known: List[str]) -> List[str]:
        """Every skill the site lists for the repository.

        The page is read again when the count on the owner page changed, when the last
        read did not yield that many, and after LISTING_MAX_AGE_DAYS (one skill swapped
        for another leaves the count as it was). A page that cannot be read leaves what
        the sitemaps and earlier sweeps know.
        """
        state = db.source_state.find_one({"_id": f"skillssh:{repo}"},
                                         {"listed": 1, "listed_count": 1, "listed_at": 1}) or {}
        listed = state.get("listed") or []
        oldest = (datetime.utcnow() - timedelta(days=LISTING_MAX_AGE_DAYS)).isoformat()
        if (count is None or state.get("listed_count") != count or len(listed) != count
                or (state.get("listed_at") or "") < oldest):
            try:
                page = self.parse_repo_page(self._page(repo), repo)
            except requests.RequestException as e:
                logger.warning(f"skills.sh {repo}: repository page not read: {e}")
            else:
                if page:
                    listed = page
                    db.source_state.update_one(
                        {"_id": f"skillssh:{repo}"},
                        {"$set": {"platform": PLATFORM, "listed": page, "listed_count": count,
                                  "listed_at": datetime.utcnow().isoformat()}}, upsert=True)
        return sorted(set(listed) | set(known))

    # ─────────────────── one repository ───────────────────

    def process_repo(self, db, repo: str, skills: List[str]) -> Dict[str, int]:
        stats = {"listed": len(skills), "new": 0, "known": 0, "missing": 0, "unchanged_repo": 0, "skipped_slow_repo": 0}
        state_id = f"skillssh:{repo}"
        state = db.source_state.find_one({"_id": state_id}) or {}
        if str(state.get("error") or "").startswith("tarball "):
            retry_from = (datetime.utcnow() - timedelta(days=SLOW_REPO_RETRY_DAYS)).isoformat()
            if (state.get("checked_at") or "") > retry_from:
                stats["skipped_slow_repo"] = 1
                return stats
        headers = {}
        # The stored ETag is only usable when every listed skill was already looked at.
        if state.get("etag") and set(skills) <= set(state.get("skills") or []):
            headers["If-None-Match"] = state["etag"]

        resp = self.session.get(f"https://codeload.github.com/{repo}/tar.gz/HEAD",
                                headers=headers, stream=True, timeout=(10, 180))
        now = datetime.utcnow().isoformat()
        if resp.status_code == 304:
            resp.close()
            db.source_state.update_one({"_id": state_id}, {"$set": {"checked_at": now, "error": None}})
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
        totals = {"owners": len(catalogue), "owners_done": 0, "repos": 0, "repos_failed": 0, "listed": 0,
                  "new": 0, "known": 0, "missing": 0, "unchanged_repo": 0, "skipped_slow_repo": 0}
        checked = {d["_id"]: d.get("checked_at") or "" for d in
                   db.source_state.find({"_id": {"$regex": "^skillssh-owner:"}}, {"checked_at": 1})}
        order = sorted(catalogue, key=lambda o: checked.get(f"skillssh-owner:{o}", ""))
        logger.info(f"skills.sh sweep: {len(catalogue)} owners, "
                    f"{sum(1 for o in order if f'skillssh-owner:{o}' not in checked)} never checked")
        done = 0
        with ThreadPoolExecutor(max_workers=SkillMonitorConfig.DOWNLOAD_WORKERS) as pool:
            futures = {pool.submit(self.process_owner, db, owner, catalogue[owner], should_stop): owner
                       for owner in order}
            for future in as_completed(futures):
                done += 1
                try:
                    for k, v in future.result().items():
                        totals[k] = totals.get(k, 0) + v
                except Exception as e:
                    logger.warning(f"skills.sh {futures[future]}: {e}")
                if done % 200 == 0:
                    logger.info(f"skills.sh sweep progress: {done}/{len(catalogue)} owners, {totals}")
        logger.info(f"skills.sh sweep finished: {totals}")
        return totals

    def process_owner(self, db, owner: str, sitemap: Dict[str, List[str]], should_stop) -> Dict[str, int]:
        """List and fetch every repository of one owner; stamps the owner when nothing was cut short."""
        totals = defaultdict(int)
        if should_stop() or not archive.disk_ok():
            return totals
        page_ok = True
        try:
            counts = self.parse_owner_page(self._page(owner), owner)
        except requests.RequestException as e:
            logger.warning(f"skills.sh {owner}: owner page not read: {e}")
            counts, page_ok = {}, False
        repos = {r.lower(): (r, skills) for r, skills in sitemap.items()}
        for repo in counts:
            repos.setdefault(repo.lower(), (repo, []))
        by_lower = {r.lower(): n for r, n in counts.items()}
        for key, (repo, known) in sorted(repos.items()):
            if should_stop() or not archive.disk_ok():
                return totals
            totals["repos"] += 1
            try:
                skills = self.list_repo(db, repo, by_lower.get(key), known)
                if not skills:
                    continue
                stats = self.process_repo(db, repo, skills)
            except Exception as e:
                totals["repos_failed"] += 1
                logger.warning(f"skills.sh {repo}: {e}")
                continue
            for k, v in stats.items():
                totals[k] += v
            if stats["new"] or stats["missing"]:
                logger.info(f"skills.sh {repo}: {stats['new']} new, {stats['known']} known, "
                            f"{stats['missing']} not found in the repository")
        if page_ok:
            totals["owners_done"] = 1
            db.source_state.update_one(
                {"_id": f"skillssh-owner:{owner}"},
                {"$set": {"platform": PLATFORM, "kind": "owner", "repos": len(repos),
                          "listed": sum(n or 0 for n in counts.values()),
                          "checked_at": datetime.utcnow().isoformat()}}, upsert=True)
        return totals
