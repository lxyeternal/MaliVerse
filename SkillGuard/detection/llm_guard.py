"""Wrapper for GPU LLM skill scanner"""

import json
import time
import requests
from pathlib import Path
from typing import Dict
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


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
        try:
            from runtime_config import get_section
            cfg = (get_section("endpoints", {}) or {}).get("gpu_scanner_url")
            if cfg:
                gpu_url = cfg
        except Exception:
            pass
        self.gpu_url = (gpu_url or "").rstrip("/")
        self.timeout = SkillGuardConfig.GPU_SCANNER_TIMEOUT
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

            # Save report
            report_path = self.reports_dir / f"lg_{skill_id}_report.json"
            report_data = {
                "skill_id": skill_id,
                "files_scanned": list(files_content.keys()),
                "scan_result": scan_result,
                "execution_time": execution_time,
            }
            report_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2))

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
        """Traverse directory and collect target file contents."""
        files_content = {}

        for file_path in skill_path.rglob("*"):
            if not file_path.is_file():
                continue
            ext = file_path.suffix.lower()
            if ext in SkillGuardConfig.SCAN_EXTENSIONS or file_path.name in SkillGuardConfig.SCAN_FILENAMES:
                try:
                    content = file_path.read_text(errors='ignore')
                    relative_path = str(file_path.relative_to(skill_path))
                    files_content[relative_path] = content
                except Exception:
                    pass

        return files_content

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
