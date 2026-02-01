"""Wrapper for SkillGuard scanner — integrates into detection framework"""

import json
import time
from pathlib import Path
from typing import Dict
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


class SkillGuardDetector:
    """
    Runs the SkillGuard scanner (prompt injection + malicious code)
    on a skill directory.

    Output mapping:
        is_safe=True  -> flag 0 (benign)
        is_safe=False -> flag 1 (malicious)
        error         -> flag 3
    """

    def __init__(self, reports_dir: Path = None):
        self.reports_dir = reports_dir or SkillGuardConfig.REPORTS_DIR / "skillguard_scan"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self._scanner = None
        self._init_scanner()

    def _init_scanner(self):
        """Initialize the SkillGuard scanner with LLM agent."""
        try:
            from utils.llmquery import LLMAgent
            from tools.skillguard import SkillGuardScanner

            llm_agent = LLMAgent()
            self._scanner = SkillGuardScanner(llm_agent=llm_agent)
            logger.info("[skillguard-scan] Scanner initialized with LLM agent")
        except Exception as e:
            logger.warning(f"[skillguard-scan] Failed to init LLM agent: {e}, running code-only mode")
            try:
                from tools.skillguard import SkillGuardScanner
                self._scanner = SkillGuardScanner(llm_agent=None)
                logger.info("[skillguard-scan] Scanner initialized without LLM (code scan only)")
            except Exception as e2:
                logger.error(f"[skillguard-scan] Failed to init scanner: {e2}")
                self._scanner = None

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run SkillGuard scan on a skill directory.

        Args:
            skill_path: Path to the downloaded skill version directory
            skill_id: Skill identifier (for logging/report naming)

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()

        if self._scanner is None:
            return self._make_result(3, "Scanner not initialized", time.time() - start_time)

        try:
            path = Path(skill_path)
            if not path.exists():
                logger.error(f"[skillguard-scan] Path does not exist: {skill_path}")
                return self._make_result(3, f"Path does not exist: {skill_path}", time.time() - start_time)

            logger.info(f"[skillguard-scan] Scanning {skill_id}")
            scan_result = self._scanner.scan(skill_path)

            execution_time = time.time() - start_time

            # Save report
            report_path = self.reports_dir / f"sg_{skill_id}_report.json"
            report_data = {
                "skill_id": skill_id,
                "scan_result": scan_result,
                "execution_time": execution_time,
            }
            report_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2, default=str))

            # Map result to flag
            flag = self._map_to_flag(scan_result)
            report_str = json.dumps(scan_result, ensure_ascii=False, default=str)

            logger.info(
                f"[skillguard-scan] {skill_id}: is_safe={scan_result.get('is_safe')}, "
                f"risk_level={scan_result.get('risk_level')}, flag={flag}"
            )
            return self._make_result(flag, report_str, execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[skillguard-scan] Error for {skill_id}: {e}")
            return self._make_result(3, str(e), execution_time)

    @staticmethod
    def _map_to_flag(scan_result: dict) -> int:
        """Map scan result to standard flag."""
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
