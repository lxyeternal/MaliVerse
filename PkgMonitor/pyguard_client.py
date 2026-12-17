"""
PyGuard API Client for Monitor
Calls PyGuard API for package detection
"""

import requests
import time
from typing import Tuple, Dict, Any
from loguru import logger


class PyGuardClient:
    """Client to communicate with PyGuard detection API"""
    
    def __init__(self, api_url: str = "http://pkgguard:8001"):
        """
        Initialize PyGuard API client
        
        Args:
            api_url: Base URL of PyGuard API service
        """
        self.api_url = api_url.rstrip('/')
        self.timeout = 1800  # 30 minutes timeout for detection (must be longer than PyGuard's TOOL_TIMEOUT)
        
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
    
    def _convert_path_for_pyguard(self, path: str) -> str:
        """
        Convert PkgMonitor container path to PkgGuard container path

        PkgMonitor uses: /app/pkgmonitor/packages/... (mounts host ./Packages/PkgMonitor)
        PkgGuard uses:   /app/pkgguard/packages/...   (mounts host ./Packages)

        So PkgMonitor's /app/pkgmonitor/packages maps to PkgGuard's /app/pkgguard/packages/PkgMonitor
        """
        return path.replace("/app/pkgmonitor/packages", "/app/pkgguard/packages/PkgMonitor")
    
    def detect_package(
        self,
        package_path: str,
        compressed_path: str,
        package_name: str,
        version: str,
        package_manager: str = None,
        detect_tools: list = None
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Call PyGuard API to detect package
        
        Args:
            package_path: Path to unzipped package directory
            compressed_path: Path to compressed package file
            package_name: Name of the package
            version: Version string
            package_manager: Package manager type ("pypi" or "npm"). If None, inferred from path.
            detect_tools: List of tools to use. If None, uses default (all tools for pypi, pyguard/ossgadget/guarddog for npm).
            
        Returns:
            Tuple of (success, results_dict)
            results_dict contains:
                - bandit: {flag, report, execution_time}
                - warehouse: {flag, report, execution_time}
                - ossgadget: {flag, report, execution_time}
                - guarddog: {flag, report, execution_time}
                - pyguard: {flag, report, execution_time}
        """
        try:
            logger.info(f"Calling PyGuard API for {package_name} {version}")
            
            # Convert paths for PyGuard container
            pyguard_package_path = self._convert_path_for_pyguard(package_path)
            pyguard_compressed_path = self._convert_path_for_pyguard(compressed_path)
            
            logger.debug(f"Path conversion: {package_path} -> {pyguard_package_path}")
            
            # Infer package_manager from path if not provided
            if package_manager is None:
                if "/npm/" in package_path or "/npm/" in compressed_path:
                    package_manager = "npm"
                elif "/pypi/" in package_path or "/pypi/" in compressed_path:
                    package_manager = "pypi"
                else:
                    package_manager = "pypi"
                    logger.warning(f"Could not infer package_manager from path, defaulting to 'pypi'")
            
            # Set default tools if not provided
            if detect_tools is None:
                if package_manager == "npm":
                    detect_tools = ["pyguard", "ossgadget", "guarddog"]
                else:
                    detect_tools = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]
            
            logger.debug(f"Using detection tools: {detect_tools}")
            
            request_data = {
                "package_path": pyguard_package_path,
                "compressed_path": pyguard_compressed_path,
                "package_name": package_name,
                "version": version,
                "package_manager": package_manager,
                "detect_tools": detect_tools
            }
            
            start_time = time.time()
            # PkgGuard restarts (image rebuilds) used to turn every in-flight package into
            # an all-tools "error" row. Retry connection-level failures for a short while.
            response = None
            for attempt in range(1, 4):
                try:
                    response = requests.post(
                        f"{self.api_url}/detect",
                        json=request_data,
                        timeout=self.timeout
                    )
                    break
                except requests.exceptions.ConnectionError as ce:
                    if attempt == 3:
                        raise
                    logger.warning(f"PyGuard API connection failed (attempt {attempt}/3): {ce}; retrying in 20s")
                    time.sleep(20)
            api_time = time.time() - start_time
            
            if response.status_code != 200:
                logger.error(f"PyGuard API returned status {response.status_code}: {response.text}")
                return False, {}
            
            data = response.json()
            
            # Extract results first (even if success=False, API may return partial results)
            results = data.get("results", {})
            
            if not data.get("success", False):
                error_msg = data.get('error', 'Unknown error')
                logger.warning(f"PyGuard API returned success=False: {error_msg}")
                # If we have results (even partial), return them with success=False
                # Monitor will handle partial results appropriately
                if results:
                    logger.info(f"PyGuard API returned partial results, using available data")
                    return False, results
                else:
                    logger.error(f"PyGuard API detection failed with no results: {error_msg}")
                    return False, {}
            
            logger.debug(f"PyGuard API detection completed in {api_time:.2f}s")
            return True, results
            
        except requests.Timeout:
            logger.error(f"PyGuard API request timeout after {self.timeout}s")
            return False, {}
        except Exception as e:
            logger.error(f"PyGuard API request failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return False, {}

