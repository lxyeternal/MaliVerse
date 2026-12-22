"""GitHub skill directory download utilities"""

import os
import time
import threading
import requests
from pathlib import Path
from typing import Tuple, Optional
from urllib.parse import urlparse
from loguru import logger

from configs.config import SkillMonitorConfig

MAX_RETRIES = 3
RETRY_BACKOFF = [10, 30, 60]  # seconds to wait on 429


class _TokenManager:
    """Manage multiple GitHub tokens with auto-rotation on rate limit."""

    def __init__(self):
        self._tokens = list(SkillMonitorConfig.GITHUB_TOKENS)
        self._index = 0
        self._lock = threading.Lock()

    @property
    def current(self) -> str:
        with self._lock:
            return self._tokens[self._index] if self._tokens else ""

    def rotate(self) -> str:
        """Switch to the next token. Returns the new token."""
        with self._lock:
            if len(self._tokens) <= 1:
                # not self.current: it takes the same non-reentrant lock
                return self._tokens[0] if self._tokens else ""
            old_index = self._index
            self._index = (self._index + 1) % len(self._tokens)
            logger.info(f"Rotated GitHub token: #{old_index} -> #{self._index}")
            return self._tokens[self._index]


_token_manager = _TokenManager()


def _github_request(url: str, params: dict = None, stream: bool = False) -> requests.Response:
    """Make a GitHub API request with token auto-rotation on rate limit"""
    tokens_tried = 0
    total_tokens = len(SkillMonitorConfig.GITHUB_TOKENS)

    for attempt in range(MAX_RETRIES):
        token = _token_manager.current
        headers = {"Accept": "application/vnd.github.v3+json"}
        if token:
            headers["Authorization"] = f"token {token}"

        try:
            resp = requests.get(
                url, params=params, headers=headers,
                timeout=SkillMonitorConfig.GITHUB_DOWNLOAD_TIMEOUT,
                stream=stream,
            )
        except requests.exceptions.ConnectionError as e:
            # DNS blip / reset. Without a retry the row stays `failed` and the
            # collectors, which skip known versions, never fetch the skill again.
            if attempt == MAX_RETRIES - 1:
                raise
            wait = min(5 * (attempt + 1), 30)
            logger.warning(f"GitHub connection error, retrying in {wait}s "
                           f"(attempt {attempt + 1}/{MAX_RETRIES}): {str(e)[:120]}")
            time.sleep(wait)
            continue

        if resp.status_code in (429, 403):
            # Try rotating to next token first
            tokens_tried += 1
            if tokens_tried < total_tokens:
                new_token = _token_manager.rotate()
                logger.warning(
                    f"GitHub {resp.status_code} on token, "
                    f"switched to next token (attempt {attempt + 1}/{MAX_RETRIES})"
                )
                continue

            # All tokens exhausted, wait and reset rotation count
            tokens_tried = 0
            wait = RETRY_BACKOFF[attempt] if attempt < len(RETRY_BACKOFF) else 60
            logger.warning(
                f"GitHub {resp.status_code} all tokens rate limited, "
                f"waiting {wait}s (attempt {attempt + 1}/{MAX_RETRIES})"
            )
            _token_manager.rotate()
            time.sleep(wait)
            continue

        resp.raise_for_status()
        return resp

    raise requests.exceptions.HTTPError(f"GitHub API rate limited after {MAX_RETRIES} retries: {url}")



def _default_branch(owner: str, repo: str) -> str:
    """Resolve a repository's default branch via the API (falls back to 'main')."""
    try:
        resp = _github_request(f"https://api.github.com/repos/{owner}/{repo}")
        branch = (resp.json() or {}).get("default_branch")
        if branch:
            return branch
    except Exception as e:
        logger.warning(f"Could not resolve default branch for {owner}/{repo}: {e}")
    return "main"

def parse_github_url(github_url: str) -> Optional[dict]:
    """
    Parse a GitHub URL into components.

    Supports:
        https://github.com/{owner}/{repo}/tree/{branch}/{path}
        https://github.com/{owner}/{repo}/blob/{branch}/{path}
        https://github.com/{owner}/{repo}            (repo root → default branch, whole repo)

    Returns:
        Dict with owner, repo, branch, path or None if parsing fails
    """
    try:
        parsed = urlparse(github_url)
        if parsed.hostname not in ("github.com", "www.github.com"):
            logger.warning(f"Not a GitHub URL: {github_url}")
            return None

        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            logger.warning(f"URL too short to parse: {github_url}")
            return None

        owner = parts[0]
        repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]

        # Repository root (https://github.com/{owner}/{repo}[/tree|/blob]) — the skill is the
        # whole repo. ~18.7k SkillsMP entries use this form; they used to be rejected outright.
        if len(parts) < 4 or parts[2] not in ("tree", "blob"):
            if len(parts) > 2 and parts[2] not in ("tree", "blob"):
                logger.warning(f"Unrecognised GitHub URL form, treating as repo root: {github_url}")
            branch = _default_branch(owner, repo)
            return {"owner": owner, "repo": repo, "branch": branch, "path": ""}

        # parts[2] is "tree" or "blob"
        branch = parts[3]
        path = "/".join(parts[4:]) if len(parts) > 4 else ""

        return {
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "path": path,
        }
    except Exception as e:
        logger.error(f"Failed to parse GitHub URL {github_url}: {e}")
        return None


def download_skill(github_url: str, save_dir: str) -> Tuple[int, int]:
    """
    Download all files from a GitHub skill directory.

    Args:
        github_url: GitHub URL pointing to the skill directory
        save_dir: Local directory to save files into

    Returns:
        Tuple of (file_count, total_size_bytes)
    """
    parsed = parse_github_url(github_url)
    if not parsed:
        raise ValueError(f"Cannot parse GitHub URL: {github_url}")

    owner = parsed["owner"]
    repo = parsed["repo"]
    branch = parsed["branch"]
    path = parsed["path"]

    os.makedirs(save_dir, exist_ok=True)

    if path == "":
        # Whole repository: one tarball request instead of one Contents-API call per
        # directory plus one raw fetch per file, with size/type limits (see below).
        file_count, total_size = _download_repo_tarball(owner, repo, branch, save_dir)
    else:
        file_count, total_size = _download_directory(
            owner, repo, branch, path, save_dir
        )

    logger.info(f"Downloaded {file_count} files ({total_size} bytes) to {save_dir}")
    return file_count, total_size



# Limits for whole-repository downloads (repo-root skill URLs). A skill's detectable content
# is SKILL.md + scripts; media, build output and dependencies only cost disk and API budget.
ROOT_SKIP_DIRS = {"node_modules", ".git", "dist", "build", "vendor", "__pycache__", ".venv", "venv",
                  "site-packages", "target", ".next", "coverage"}
ROOT_SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp", ".psd",
                 ".mp4", ".mov", ".avi", ".mp3", ".wav", ".ogg", ".pdf", ".zip", ".gz", ".tgz", ".tar",
                 ".7z", ".rar", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".bin", ".exe", ".dll",
                 ".so", ".dylib", ".pyc", ".jar", ".whl", ".class", ".parquet", ".sqlite", ".db"}
ROOT_MAX_FILES = int(os.getenv("ROOT_MAX_FILES", "400"))
ROOT_MAX_BYTES = int(os.getenv("ROOT_MAX_BYTES", str(10 * 1024 * 1024)))       # 10 MB per skill
ROOT_MAX_FILE_BYTES = int(os.getenv("ROOT_MAX_FILE_BYTES", str(1024 * 1024)))  # 1 MB per file
# The tarball must be fetched before it can be filtered; a few repos are hundreds of MB and
# stalled a download worker for 10-30 min each. Abort past this many streamed bytes.
ROOT_MAX_TARBALL_BYTES = int(os.getenv("ROOT_MAX_TARBALL_BYTES", str(150 * 1024 * 1024)))


def _download_repo_tarball(owner: str, repo: str, branch: str, save_dir: str) -> Tuple[int, int]:
    """Download a whole repository via the tarball endpoint and extract it with limits."""
    import tarfile
    import tempfile

    api_url = f"https://api.github.com/repos/{owner}/{repo}/tarball/{branch}"
    resp = _github_request(api_url, stream=True)
    file_count = 0
    total_size = 0
    skipped = 0
    truncated = False
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=True) as tmp:
        streamed = 0
        for chunk in resp.iter_content(chunk_size=1 << 16):
            if chunk:
                tmp.write(chunk)
                streamed += len(chunk)
                if streamed > ROOT_MAX_TARBALL_BYTES:
                    resp.close()
                    raise ValueError(f"repository tarball exceeds {ROOT_MAX_TARBALL_BYTES} bytes ({owner}/{repo}@{branch}); not a skill-sized repo")
        tmp.flush()
        with tarfile.open(tmp.name, "r:gz") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                parts = member.name.split("/")[1:]          # drop "{owner}-{repo}-{sha}/" prefix
                if not parts or any(p in ROOT_SKIP_DIRS for p in parts[:-1]) or ".." in parts:
                    skipped += 1
                    continue
                if os.path.splitext(parts[-1])[1].lower() in ROOT_SKIP_EXT or member.size > ROOT_MAX_FILE_BYTES:
                    skipped += 1
                    continue
                if file_count >= ROOT_MAX_FILES or total_size + member.size > ROOT_MAX_BYTES:
                    truncated = True
                    break
                dest = os.path.join(save_dir, *parts)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                src = tar.extractfile(member)
                if src is None:
                    continue
                _write_atomic(dest, src.read())
                file_count += 1
                total_size += member.size
    if truncated:
        logger.warning(f"Repo {owner}/{repo}@{branch}: download truncated at {file_count} files / {total_size} bytes "
                       f"(limits {ROOT_MAX_FILES} files / {ROOT_MAX_BYTES} bytes)")
    if skipped:
        logger.info(f"Repo {owner}/{repo}@{branch}: skipped {skipped} media/binary/dependency files")
    return file_count, total_size

def _download_directory(owner: str, repo: str, branch: str,
                        path: str, save_dir: str) -> Tuple[int, int]:
    """Recursively download a GitHub directory via Contents API"""
    api_url = f"https://api.github.com/repos/{owner}/{repo}/contents/{path}"
    params = {"ref": branch}

    try:
        resp = _github_request(api_url, params=params)
    except requests.RequestException as e:
        logger.error(f"GitHub API request failed for {path}: {e}")
        raise

    data = resp.json()

    # Single file (not a directory)
    if isinstance(data, dict):
        data = [data]

    file_count = 0
    total_size = 0

    for item in data:
        item_type = item.get("type")
        item_name = item.get("name")
        item_path = item.get("path", "")

        if item_type == "file":
            download_url = item.get("download_url")
            if not download_url:
                continue

            file_path = os.path.join(save_dir, item_name)
            size = _download_file(download_url, file_path)
            file_count += 1
            total_size += size

        elif item_type == "dir":
            sub_dir = os.path.join(save_dir, item_name)
            sub_count, sub_size = _download_directory(
                owner, repo, branch, item_path, sub_dir
            )
            file_count += sub_count
            total_size += sub_size

    return file_count, total_size


def _write_atomic(path: str, data: bytes) -> None:
    """Write via a temp name + rename, never in place.

    Archived files are hard links into the shared file store (archive.py); opening
    one with "wb" on a re-download would truncate every other copy of that file.
    """
    tmp = f"{path}.part~{os.getpid()}"
    with open(tmp, "wb") as out:
        out.write(data)
    os.replace(tmp, path)


def _download_file(url: str, file_path: str) -> int:
    """Download a single file and return its size"""
    try:
        resp = _github_request(url)

        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        _write_atomic(file_path, resp.content)

        size = len(resp.content)
        logger.debug(f"Downloaded: {file_path} ({size} bytes)")
        return size

    except requests.RequestException as e:
        logger.error(f"Failed to download {url}: {e}")
        raise
