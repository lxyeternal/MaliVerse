"""Wrapper for skill-security-scan CLI tool"""

import shutil
import subprocess
import json
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


class SkillSecurityScanner:
    """
    Runs the skill-security-scan CLI tool on a skill directory.

    Output mapping:
        risk_level CRITICAL/HIGH/MEDIUM/LOW → flag 1 (malicious)
        risk_level SAFE → flag 0 (benign)
        timeout → flag 2
        error → flag 3
    """

    def __init__(self, reports_dir: Path = None):
        self.timeout = SkillGuardConfig.DETECTION_TIMEOUT

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run skill-security-scan on a skill directory.

        Args:
            skill_path: Path to the downloaded skill directory
            skill_id: Skill identifier (for logging/report naming)

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()
        # The CLI only writes its report to a file: use a scratch dir, removed after reading
        # (the report itself is returned and stored in skillguard_details by the caller).
        scratch = Path(tempfile.mkdtemp(prefix="sss-"))

        try:
            if not Path(skill_path).exists():
                logger.error(f"[skill-security-scan] Path does not exist: {skill_path}")
                return self._make_result(3, f"Path does not exist: {skill_path}", time.time() - start_time)

            output_path = scratch / "report.json"

            logger.info(f"[skill-security-scan] Scanning skill: {skill_id}")
            result = subprocess.run(
                ["skill-security-scan", "scan",
                 "--format", "json",
                 "--output", str(output_path),
                 str(skill_path)],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )

            execution_time = time.time() - start_time

            if result.returncode == 0 and output_path.exists():
                with open(output_path, 'r', encoding='utf-8') as f:
                    report_data = json.load(f)

                risk_level = report_data.get("risk_level", "SAFE").upper()
                report_str = json.dumps(report_data, ensure_ascii=False)

                # Map risk_level to flag
                if risk_level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                    flag = 1  # malicious
                else:
                    flag = 0  # benign (SAFE only)

                logger.info(f"[skill-security-scan] {skill_id}: risk_level={risk_level}, flag={flag}")
                return self._make_result(flag, report_str, execution_time)
            else:
                error_msg = result.stderr or result.stdout or "Unknown error"
                logger.error(f"[skill-security-scan] Failed for {skill_id}: {error_msg}")
                return self._make_result(3, error_msg, execution_time)

        except subprocess.TimeoutExpired:
            execution_time = time.time() - start_time
            logger.warning(f"[skill-security-scan] Timeout for {skill_id} after {execution_time:.1f}s")
            return self._make_result(2, f"Timeout after {self.timeout}s", execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[skill-security-scan] Error for {skill_id}: {e}")
            return self._make_result(3, str(e), execution_time)

        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {
            "flag": flag,
            "report": report,
            "execution_time": execution_time,
        }
