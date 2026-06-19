"""
SkillGuard API Client for UserDetect
Calls SkillGuard API for MCP skill detection
"""

import requests
import time
from typing import Tuple, Dict, Any, List, Optional
from loguru import logger

from configs.config import UserDetectConfig
from utils.file_handler import FileHandler


class SkillGuardClient:
    """Client to communicate with SkillGuard detection API"""

    def __init__(self, api_url: str = None):
        self.api_url = (api_url or UserDetectConfig.SKILLGUARD_API_URL).rstrip('/')
        self.timeout = UserDetectConfig.SKILLGUARD_TIMEOUT

    def check_health(self) -> bool:
        """Check if SkillGuard API is available"""
        try:
            response = requests.get(f"{self.api_url}/health", timeout=5)
            return response.status_code == 200
        except Exception as e:
            logger.error(f"SkillGuard API health check failed: {e}")
            return False

    def detect_skill(
        self,
        skill_path: str,
        skill_id: str,
        detect_tools: Optional[List[str]] = None
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Call SkillGuard API to detect a skill.

        Args:
            skill_path: Path to extracted skill directory (UserDetect container path)
            skill_id: Skill identifier (used as skill name in SkillGuard)
            detect_tools: List of tools to use. If None, uses config defaults.

        Returns:
            Tuple of (success, results_dict)
        """
        try:
            logger.info(f"Calling SkillGuard API for {skill_id}")

            # Convert path for SkillGuard container
            skillguard_path = FileHandler.convert_path_for_skillguard(skill_path)
            logger.debug(f"Path conversion: {skill_path} -> {skillguard_path}")

            if detect_tools is None:
                detect_tools = UserDetectConfig.SKILL_DETECT_TOOLS

            request_data = {
                "skill_path": skillguard_path,
                "skill_id": skill_id,
                "detect_tools": detect_tools,
                "llm_context": "userdetect"  # user-facing → settings.llm.userdetect (separate/better model)
            }

            start_time = time.time()
            response = requests.post(
                f"{self.api_url}/detect",
                json=request_data,
                timeout=self.timeout
            )
            api_time = time.time() - start_time

            if response.status_code != 200:
                logger.error(f"SkillGuard API returned status {response.status_code}: {response.text}")
                return False, {}

            data = response.json()
            results = data.get("results", {})

            if not data.get("success", False):
                error_msg = data.get('error', 'Unknown error')
                logger.warning(f"SkillGuard API returned success=False: {error_msg}")
                if results:
                    logger.info("SkillGuard API returned partial results, using available data")
                    return False, results
                return False, {}

            logger.info(f"SkillGuard API detection completed in {api_time:.2f}s")
            return True, results

        except requests.Timeout:
            logger.error(f"SkillGuard API request timeout after {self.timeout}s")
            return False, {}
        except Exception as e:
            logger.error(f"SkillGuard API request failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, {}

    def process_results(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process SkillGuard detection results into standard format.
        Same logic as PyGuard client.
        """
        detection_results = {}
        malicious_count = 0
        benign_count = 0
        timeout_count = 0
        error_count = 0

        for tool_name, tool_result in results.items():
            flag = tool_result.get("flag", 3)
            detection_results[tool_name] = flag

            if flag == 1:
                malicious_count += 1
            elif flag == 0:
                benign_count += 1
            elif flag == 2:
                timeout_count += 1
            else:
                error_count += 1

        total_count = len(detection_results)

        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        risk_score = int((malicious_count / total_count) * 100) if total_count > 0 else 0

        return {
            "detection_flag": detection_flag,
            "detection_results": detection_results,
            "risk_score": risk_score,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
        }


# Singleton
_skillguard_client = None


def get_skillguard_client() -> SkillGuardClient:
    global _skillguard_client
    if _skillguard_client is None:
        _skillguard_client = SkillGuardClient()
    return _skillguard_client
