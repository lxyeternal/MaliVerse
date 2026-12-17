"""
PyGuard API Client for UserDetect Service
Calls PyGuard API for package detection
"""

import requests
import time
from typing import Tuple, Dict, Any, List
from loguru import logger

from configs.config import UserDetectConfig
from utils.file_handler import FileHandler


class PyGuardClient:
    """Client to communicate with PyGuard detection API"""

    def __init__(self, api_url: str = None):
        """
        Initialize PyGuard API client

        Args:
            api_url: Base URL of PyGuard API service
        """
        self.api_url = (api_url or UserDetectConfig.PYGUARD_API_URL).rstrip('/')
        self.timeout = UserDetectConfig.PYGUARD_TIMEOUT

    def check_health(self) -> bool:
        """Check if PyGuard API is available"""
        try:
            response = requests.get(
                f"{self.api_url}/health",
                timeout=5
            )
            return response.status_code == 200
        except Exception as e:
            logger.error(f"PyGuard API health check failed: {e}")
            return False

    def detect_package(
        self,
        package_path: str,
        compressed_path: str,
        package_name: str,
        version: str,
        package_manager: str = "pypi",
        detect_tools: List[str] = None
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Call PyGuard API to detect package

        Args:
            package_path: Path to unzipped package directory
            compressed_path: Path to compressed package file
            package_name: Name of the package
            version: Version string
            package_manager: Package manager type ("pypi" or "npm")
            detect_tools: List of tools to use. If None, uses default for package_manager.

        Returns:
            Tuple of (success, results_dict)
            results_dict contains:
                - tool_name: {flag, report, execution_time}
        """
        try:
            logger.info(f"Calling PyGuard API for {package_name} {version}")

            # Convert paths for PyGuard container
            pyguard_package_path = FileHandler.convert_path_for_pyguard(package_path)
            pyguard_compressed_path = FileHandler.convert_path_for_pyguard(compressed_path)

            logger.debug(f"Path conversion: {package_path} -> {pyguard_package_path}")
            logger.debug(f"Path conversion: {compressed_path} -> {pyguard_compressed_path}")

            # Set default tools if not provided
            if detect_tools is None:
                detect_tools = UserDetectConfig.get_detect_tools(package_manager)

            logger.info(f"Using detection tools: {detect_tools}")

            request_data = {
                "package_path": pyguard_package_path,
                "compressed_path": pyguard_compressed_path,
                "package_name": package_name,
                "version": version,
                "package_manager": package_manager,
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
                logger.error(f"PyGuard API returned status {response.status_code}: {response.text}")
                return False, {}

            data = response.json()

            # Extract results
            results = data.get("results", {})

            if not data.get("success", False):
                error_msg = data.get('error', 'Unknown error')
                logger.warning(f"PyGuard API returned success=False: {error_msg}")
                if results:
                    logger.info(f"PyGuard API returned partial results, using available data")
                    return False, results
                else:
                    logger.error(f"PyGuard API detection failed with no results: {error_msg}")
                    return False, {}

            logger.info(f"PyGuard API detection completed in {api_time:.2f}s")
            return True, results

        except requests.Timeout:
            logger.error(f"PyGuard API request timeout after {self.timeout}s")
            return False, {}
        except Exception as e:
            logger.error(f"PyGuard API request failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, {}

    def process_results(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process PyGuard results and calculate statistics

        Args:
            results: Raw results from PyGuard API

        Returns:
            Processed results with statistics
        """
        detection_results = {}
        malicious_count = 0
        benign_count = 0
        timeout_count = 0
        error_count = 0

        for tool_name, tool_result in results.items():
            flag = tool_result.get("flag", 3)
            detection_results[tool_name] = flag

            if flag == 0:
                benign_count += 1
            elif flag == 1:
                malicious_count += 1
            elif flag == 2:
                timeout_count += 1
            else:
                error_count += 1

        total_count = len(results)

        # Determine overall detection flag
        # pyguard decides the verdict (same rule as PkgMonitor); the old
        # any-tool rule only applies when pyguard did not run
        names = {0: "benign", 1: "malicious", 2: "timeout", 3: "error"}
        pg = detection_results.get("pyguard")
        if pg in names:
            detection_flag = names[pg]
        elif malicious_count > 0:
            detection_flag = "malicious"
        elif error_count == total_count:
            detection_flag = "error"
        elif timeout_count == total_count:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        # Calculate risk score (percentage of tools that detected malicious)
        if total_count > 0:
            risk_score = int((malicious_count / total_count) * 100)
        else:
            risk_score = 0

        return {
            "detection_flag": detection_flag,
            "detection_results": detection_results,
            "risk_score": risk_score,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total_count,
            "raw_results": results
        }


# Singleton instance
_pyguard_client = None


def get_pyguard_client() -> PyGuardClient:
    """Get or create singleton PyGuard client instance"""
    global _pyguard_client
    if _pyguard_client is None:
        _pyguard_client = PyGuardClient()
    return _pyguard_client
