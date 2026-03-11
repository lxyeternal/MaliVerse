"""Wrapper for Clawdex skill security lookup API"""

import json
import time
import requests
from pathlib import Path
from typing import Dict
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


class ClawdexScanner:
    """
    Queries the Clawdex API (clawdex.koi.security) for skill verdict.

    Output mapping:
        verdict "benign"    -> flag 0 (safe)
        verdict "malicious" -> flag 1 (malicious)
        verdict "unknown"   -> flag 0 (no data, treat as neutral)
        timeout             -> flag 2
        connection error    -> flag 3
    """

    def __init__(self, reports_dir: Path = None):
        self.api_url = SkillGuardConfig.CLAWDEX_API_URL
        self.timeout = SkillGuardConfig.CLAWDEX_TIMEOUT
        self.reports_dir = reports_dir or SkillGuardConfig.REPORTS_DIR / "clawdex"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Query Clawdex API for a skill verdict.

        Args:
            skill_path: Path to downloaded skill directory
            skill_id: Skill identifier (used to extract skill name)

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()

        try:
            # Extract skill name from skill_id or directory name
            skill_name = self._extract_skill_name(skill_path, skill_id)
            if not skill_name:
                logger.warning(f"[clawdex] Could not extract skill name from {skill_id}")
                return self._make_result(3, "Could not extract skill name", time.time() - start_time)

            logger.info(f"[clawdex] Querying skill: {skill_name} (id: {skill_id})")

            # Call Clawdex API
            url = f"{self.api_url}/api/skill/{skill_name}"
            response = requests.get(url, timeout=self.timeout)
            response.raise_for_status()
            scan_result = response.json()

            execution_time = time.time() - start_time

            # Save report
            report_path = self.reports_dir / f"cx_{skill_id}_report.json"
            report_data = {
                "skill_id": skill_id,
                "skill_name": skill_name,
                "query_url": url,
                "scan_result": scan_result,
                "execution_time": execution_time,
            }
            report_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2))

            # Map verdict to flag
            verdict = scan_result.get("verdict", "unknown").lower()
            flag = self._map_verdict_to_flag(verdict)
            report_str = json.dumps(scan_result, ensure_ascii=False)

            logger.info(f"[clawdex] {skill_id}: verdict={verdict}, flag={flag}")
            return self._make_result(flag, report_str, execution_time)

        except requests.exceptions.Timeout:
            execution_time = time.time() - start_time
            logger.warning(f"[clawdex] Timeout for {skill_id} after {execution_time:.1f}s")
            return self._make_result(2, f"Clawdex API timeout after {self.timeout}s", execution_time)

        except requests.exceptions.ConnectionError as e:
            execution_time = time.time() - start_time
            logger.error(f"[clawdex] Cannot connect to Clawdex API: {e}")
            return self._make_result(3, f"Clawdex API unreachable: {e}", execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[clawdex] Error for {skill_id}: {e}")
            return self._make_result(3, str(e), execution_time)

    @staticmethod
    def _extract_skill_name(skill_path: str, skill_id: str) -> str:
        """
        Extract skill name for Clawdex API query.

        skill_id format: "owner-repo-skills-skillname-skill-md"
        We extract the skill name part before the trailing "-skill-md".
        Falls back to directory name from skill_path.
        """
        # Try extracting from skill_id
        # Pattern: ...-{skill_name}-skill-md
        sid = skill_id.strip()
        if sid.endswith("-skill-md"):
            # Remove trailing "-skill-md"
            trimmed = sid[:-len("-skill-md")]
            # Find the skill name: last segment after "skills-" or "skill-"
            for marker in ("-skills-", "-skill-"):
                idx = trimmed.rfind(marker)
                if idx != -1:
                    return trimmed[idx + len(marker):]
            # Fallback: use the last hyphen-separated meaningful segment
            parts = trimmed.rsplit("-", 1)
            if parts:
                return parts[-1]

        # Fallback: use directory name from skill_path
        dir_name = Path(skill_path).name
        if dir_name:
            return dir_name

        return skill_id

    @staticmethod
    def _map_verdict_to_flag(verdict: str) -> int:
        """Map Clawdex verdict to standard flag.

        'unknown' means Clawdex has no data on this skill — not an error.
        Treating it as benign (flag 0) prevents polluting the aggregation,
        since error (flag 3) would override other tools' benign results.
        """
        if verdict == "malicious":
            return 1
        else:
            # benign, unknown, or any other value → flag 0
            return 0

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {
            "flag": flag,
            "report": report,
            "execution_time": execution_time,
        }
