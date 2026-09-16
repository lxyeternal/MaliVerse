"""Wrapper for GPU LLM skill scanner"""

import hashlib
import json
import os
import time
import requests
from pathlib import Path
from typing import Dict
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


# Payload limits for the GPU scanner request (transport only — the scanner's own logic and
# thresholds are unchanged). Overridable via env without a rebuild.
MAX_FILES = int(os.getenv("LLM_GUARD_MAX_FILES", "50"))
# The GPU server rejects any SINGLE file over ~200 KB with 413 (total payload is
# not the constraint — 800 KB across 8 files is accepted). 256 KB here let such a
# file through and the whole request failed, so the skill got flag 3 instead of a
# verdict (351 skills on 2026-09-16). Stay clear of the server's per-file ceiling.
MAX_FILE_BYTES = int(os.getenv("LLM_GUARD_MAX_FILE_BYTES", str(150 * 1024)))
# Second server ceiling: the whole request body. Measured 2026-09-16 — 800 KB of
# content is accepted, 1.0 MB is 413'd. `total` below counts raw content bytes
# while the server measures the JSON body (escaping inflates it ~10-20%), so keep
# a margin: 700 KB of content stays under ~900 KB on the wire.
MAX_PAYLOAD_BYTES = int(os.getenv("LLM_GUARD_MAX_PAYLOAD_BYTES", str(700 * 1024)))


class LLMGuard:
    """
    Sends skill file contents to GPU server for LLM-based security analysis.

    Output mapping:
        is_safe=True  -> flag 0 (benign)
        is_safe=False -> flag 1 (malicious)
        timeout       -> flag 2
        error         -> flag 3
    """

    def __init__(self, reports_dir: Path = None):
        # GPU scanner endpoint — admin-configurable at runtime via
        # settings.endpoints.gpu_scanner_url (change the IP/port from the console
        # without a rebuild); falls back to the GPU_SCANNER_URL env default.
        gpu_url = SkillGuardConfig.GPU_SCANNER_URL
        # Request timeout is runtime-configurable too. The 60 s default was too
        # tight: a 50-file / 270 KB skill takes ~90 s on the A5000, so real
        # verdicts (measured: one "critical" with 4 issues) were being discarded
        # as flag 2 timeouts. Default 300 s; tune from the console.
        timeout = SkillGuardConfig.GPU_SCANNER_TIMEOUT
        try:
            from runtime_config import get_section
            endpoints = get_section("endpoints", {}) or {}
            cfg = endpoints.get("gpu_scanner_url")
            if cfg:
                gpu_url = cfg
            cfg_t = endpoints.get("gpu_scanner_timeout")
            if cfg_t:
                timeout = int(cfg_t)
        except Exception:
            pass
        self.gpu_url = (gpu_url or "").rstrip("/")
        self.timeout = timeout
        self.reports_dir = reports_dir or SkillGuardConfig.REPORTS_DIR / "llm_guard"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run GPU LLM scan on a skill directory.

        Args:
            skill_path: Path to the downloaded skill version directory
            skill_id: Skill identifier (for logging/report naming)

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()

        try:
            path = Path(skill_path)
            if not path.exists():
                logger.error(f"[llm-guard] Path does not exist: {skill_path}")
                return self._make_result(3, f"Path does not exist: {skill_path}", time.time() - start_time)

            # Collect all target files
            files_content = self._collect_files(path)
            if not files_content:
                logger.warning(f"[llm-guard] No scannable files found in {skill_path}")
                return self._make_result(0, "No scannable files found", time.time() - start_time)

            logger.info(f"[llm-guard] Scanning {skill_id}: {len(files_content)} files")

            # Send to GPU server
            response = requests.post(
                f"{self.gpu_url}/scan/skill",
                json={
                    "skill_name": skill_id,
                    "source_code": files_content,
                },
                timeout=self.timeout,
            )
            response.raise_for_status()
            scan_result = response.json()

            execution_time = time.time() - start_time

            # Save report — best effort only. The verdict lives in the DB; a file
            # that cannot be written must never turn a completed scan into flag 3.
            # (Some skill_ids run past 255 chars, so the naive name raised
            # OSError "File name too long" and discarded 31 real verdicts.)
            try:
                stem = f"lg_{skill_id}_report.json"
                if len(stem.encode("utf-8")) > 200:
                    digest = hashlib.sha1(skill_id.encode("utf-8")).hexdigest()[:12]
                    stem = f"lg_{skill_id[:150]}_{digest}_report.json"
                report_data = {
                    "skill_id": skill_id,
                    "files_scanned": list(files_content.keys()),
                    "scan_result": scan_result,
                    "execution_time": execution_time,
                }
                (self.reports_dir / stem).write_text(
                    json.dumps(report_data, ensure_ascii=False, indent=2))
            except Exception as e:
                logger.warning(f"[llm-guard] could not write report for {skill_id}: {e}")

            # Map result to flag
            flag = self._map_risk_to_flag(scan_result)
            report_str = json.dumps(scan_result, ensure_ascii=False)

            logger.info(
                f"[llm-guard] {skill_id}: is_safe={scan_result.get('is_safe')}, "
                f"risk_level={scan_result.get('risk_level')}, flag={flag}"
            )
            return self._make_result(flag, report_str, execution_time)

        except requests.exceptions.Timeout:
            execution_time = time.time() - start_time
            logger.warning(f"[llm-guard] Timeout for {skill_id} after {execution_time:.1f}s")
            return self._make_result(2, f"GPU server timeout after {self.timeout}s", execution_time)

        except requests.exceptions.ConnectionError as e:
            execution_time = time.time() - start_time
            logger.error(f"[llm-guard] Cannot connect to GPU server: {e}")
            return self._make_result(3, f"GPU server unreachable: {e}", execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[llm-guard] Error for {skill_id}: {e}")
            return self._make_result(3, str(e), execution_time)

    def _collect_files(self, skill_path: Path) -> Dict[str, str]:
        """Traverse directory and collect target file contents.

        Transport limits only (no change to what the scanner does with the files): the GPU
        server rejects oversized requests with HTTP 413, which whole-repository skills (a few
        hundred files) used to trigger. Files are ordered by relevance — SKILL.md / manifests
        first, then the shallowest and smallest files — and the payload is capped.
        """
        candidates = []
        oversized = 0
        for file_path in skill_path.rglob("*"):
            if not file_path.is_file():
                continue
            ext = file_path.suffix.lower()
            if ext in SkillGuardConfig.SCAN_EXTENSIONS or file_path.name in SkillGuardConfig.SCAN_FILENAMES:
                try:
                    size = file_path.stat().st_size
                except Exception:
                    continue
                if size > MAX_FILE_BYTES:
                    oversized += 1
                    continue
                relative_path = str(file_path.relative_to(skill_path))
                candidates.append((self._file_priority(file_path, relative_path), size, relative_path, file_path))

        candidates.sort(key=lambda c: (c[0], c[1]))

        files_content = {}
        total = 0
        skipped = 0
        for _, size, relative_path, file_path in candidates:
            if len(files_content) >= MAX_FILES or total + size > MAX_PAYLOAD_BYTES:
                skipped += 1
                continue
            try:
                content = file_path.read_text(errors='ignore')
                # st_size is the on-disk length; decoding can grow it (and the JSON
                # body is what the server measures), so re-check before sending.
                encoded = len(content.encode("utf-8", errors="ignore"))
                if encoded > MAX_FILE_BYTES:
                    content = content[:MAX_FILE_BYTES]
                    encoded = len(content.encode("utf-8", errors="ignore"))
                files_content[relative_path] = content
                total += encoded
            except Exception:
                pass
        if skipped or oversized:
            logger.info(f"[llm-guard] {skill_path.name}: sending {len(files_content)} files "
                        f"({total} bytes); {skipped} lower-priority files omitted (payload cap), "
                        f"{oversized} skipped for exceeding {MAX_FILE_BYTES} bytes")
        return files_content

    @staticmethod
    def _file_priority(file_path: Path, relative_path: str) -> int:
        """0 = skill manifest, 1 = other top-level, 2 = nested (by depth)."""
        name = file_path.name.lower()
        if name in ("skill.md", "readme.md", "manifest.json", "package.json", "plugin.json"):
            return 0
        return 1 + relative_path.count("/")

    @staticmethod
    def _map_risk_to_flag(scan_result: dict) -> int:
        """Map GPU server result to standard flag."""
        if scan_result.get("is_safe") is True:
            return 0  # benign
        elif scan_result.get("is_safe") is False:
            return 1  # malicious
        else:
            return 3  # error / unknown

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {
            "flag": flag,
            "report": report,
            "execution_time": execution_time,
        }
