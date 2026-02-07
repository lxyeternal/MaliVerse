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
                return self.current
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

        resp = requests.get(
            url, params=params, headers=headers,
            timeout=SkillMonitorConfig.GITHUB_DOWNLOAD_TIMEOUT,
            stream=stream,
        )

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


def parse_github_url(github_url: str) -> Optional[dict]:
    """
    Parse a GitHub URL into components.

    Supports:
        https://github.com/{owner}/{repo}/tree/{branch}/{path}
        https://github.com/{owner}/{repo}/blob/{branch}/{path}

    Returns:
        Dict with owner, repo, branch, path or None if parsing fails
    """
    try:
        parsed = urlparse(github_url)
        if parsed.hostname not in ("github.com", "www.github.com"):
            logger.warning(f"Not a GitHub URL: {github_url}")
            return None

        parts = parsed.path.strip("/").split("/")
        if len(parts) < 4:
            logger.warning(f"URL too short to parse: {github_url}")
            return None

        owner = parts[0]
        repo = parts[1]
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

    file_count, total_size = _download_directory(
        owner, repo, branch, path, save_dir
    )

    logger.info(f"Downloaded {file_count} files ({total_size} bytes) to {save_dir}")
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


def _download_file(url: str, file_path: str) -> int:
    """Download a single file and return its size"""
    try:
        resp = _github_request(url)

        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, 'wb') as f:
            f.write(resp.content)

        size = len(resp.content)
        logger.debug(f"Downloaded: {file_path} ({size} bytes)")
        return size

    except requests.RequestException as e:
        logger.error(f"Failed to download {url}: {e}")
        raise
