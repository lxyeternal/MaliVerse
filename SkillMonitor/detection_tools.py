"""
Detection proxy - calls SkillGuard API and converts results to the same
format as the original SkillGuard DetectionTools.detect() output.

This allows skill_collector.py and batch_process.py to work without
changes to their detection calling logic.
"""

from typing import Dict
from loguru import logger

from skillguard_client import SkillGuardClient

logger = logger.bind(detection=True)


class DetectionTools:
    """
    Drop-in replacement for SkillGuard's DetectionTools.
    Calls the SkillGuard API instead of running tools locally.

    Result codes: 0=clean, 1=malicious, 2=timeout, 3=error
    """

    def __init__(self):
        self.client = SkillGuardClient()
        health = self.client.check_health()
        if health:
            logger.info("SkillGuard API: connected")
        else:
            logger.warning("SkillGuard API: not available (will retry on each request)")

    def detect(self, skill_path: str, skill_id: str, detect_tools: list = None,
               tool_profile: str = None) -> Dict:
        """
        Run detection via SkillGuard API.

        Args:
            skill_path: Path to downloaded skill directory
            skill_id: Skill identifier
            detect_tools: List of specific tools to run (None = all enabled on server)
            tool_profile: Per-source profile key (settings.detection_tools.<profile>) —
                the server resolves the enabled tools from it, so each pipeline
                (clawhub-inc / skillsmp-inc / skillsmp-full) is configured independently.

        Returns:
            Dict with same structure as original DetectionTools:
                detection_flag, risk_score, detection_results,
                execution_times, details, *_tool_count, total_tool_count
        """
        success, results = self.client.detect_skill(
            skill_path, skill_id, detect_tools=detect_tools, tool_profile=tool_profile)

        if not results:
            logger.error(f"No results from SkillGuard API for {skill_id}")
            return self._empty_result()

        return self._convert_results(results)

    def _convert_results(self, api_results: Dict) -> Dict:
        """Convert API response results into the original DetectionTools format."""
        detection_results = {}
        execution_times = {}
        details = {}

        malicious_count = 0
        benign_count = 0
        timeout_count = 0
        error_count = 0

        for tool_name, tool_data in api_results.items():
            flag = tool_data["flag"]
            report = tool_data["report"]
            execution_time = tool_data["execution_time"]

            detection_results[tool_name] = flag
            execution_times[tool_name] = execution_time
            details[tool_name] = {
                "flag": flag,
                "report": report,
                "execution_time": execution_time,
            }

            if flag == 1:
                malicious_count += 1
            elif flag == 0:
                benign_count += 1
            elif flag == 2:
                timeout_count += 1
            else:
                error_count += 1

        total = len(api_results)

        # Determine overall flag (same priority: malicious > error > timeout > benign)
        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        risk_score = int((malicious_count / total) * 100) if total > 0 else 0

        return {
            "detection_flag": detection_flag,
            "risk_score": risk_score,
            "detection_results": detection_results,
            "execution_times": execution_times,
            "details": details,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total,
        }

    @staticmethod
    def _empty_result() -> Dict:
        """Return empty result when API is unreachable."""
        return {
            "detection_flag": "error",
            "risk_score": 0,
            "detection_results": {},
            "execution_times": {},
            "details": {},
            "malicious_tool_count": 0,
            "benign_tool_count": 0,
            "timeout_tool_count": 0,
            "error_tool_count": 0,
            "total_tool_count": 0,
        }
