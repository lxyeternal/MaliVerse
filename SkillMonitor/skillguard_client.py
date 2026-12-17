"""
SkillGuard API Client for SkillMonitor
Calls SkillGuard API for skill detection
"""

import requests
import time
from typing import Tuple, Dict, Any, List, Optional
from loguru import logger

from configs.config import SkillMonitorConfig


class SkillGuardClient:
    """Client to communicate with SkillGuard detection API"""

    def __init__(self, api_url: str = None):
        self.api_url = (api_url or SkillMonitorConfig.SKILLGUARD_API_URL).rstrip('/')
        self.timeout = 1800  # 30 minutes timeout for detection

    def check_health(self) -> bool:
        """Check if SkillGuard API is available"""
        try:
            response = requests.get(
                f"{self.api_url}/health",
                timeout=5
            )
            return response.status_code == 200
        except Exception as e:
            logger.error(f"SkillGuard API health check failed: {e}")
            return False

    def _convert_path(self, path: str) -> str:
        """
        Convert SkillMonitor container path to SkillGuard container path.

        SkillMonitor uses: /app/skillmonitor/packages/...
        SkillGuard uses:   /app/skillguard/packages/SkillMonitor/...

        SkillGuard mounts the entire ./Packages directory.
        """
        return path.replace("/app/skillmonitor/packages", "/app/skillguard/packages/SkillMonitor")

    def detect_skill(
        self,
        skill_path: str,
        skill_id: str,
        detect_tools: Optional[List[str]] = None,
        tool_profile: Optional[str] = None
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Call SkillGuard API to detect a skill.

        Args:
            skill_path: Path to downloaded skill directory (SkillMonitor path)
            skill_id: Skill identifier
            detect_tools: List of tools to use. If None, server uses all enabled tools.
            tool_profile: Per-source profile key; the server resolves enabled tools
                from settings.detection_tools.<profile> (independent per pipeline).

        Returns:
            Tuple of (success, results_dict)
            results_dict contains per-tool results:
                {tool_name: {flag, report, execution_time}}
        """
        try:
            logger.info(f"Calling SkillGuard API for {skill_id}")

            # Convert path for SkillGuard container
            skillguard_path = self._convert_path(skill_path)
            logger.debug(f"Path conversion: {skill_path} -> {skillguard_path}")

            request_data = {
                "skill_path": skillguard_path,
                "skill_id": skill_id,
            }
            if detect_tools:
                request_data["detect_tools"] = detect_tools
            if tool_profile:
                request_data["tool_profile"] = tool_profile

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
                    logger.info(f"SkillGuard API returned partial results, using available data")
                    return False, results
                else:
                    logger.error(f"SkillGuard API detection failed with no results: {error_msg}")
                    return False, {}

            logger.debug(f"SkillGuard API detection completed in {api_time:.2f}s")
            return True, results

        except requests.Timeout:
            logger.error(f"SkillGuard API request timeout after {self.timeout}s")
            return False, {}
        except Exception as e:
            logger.error(f"SkillGuard API request failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, {}
