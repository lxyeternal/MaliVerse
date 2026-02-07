"""
Detection Tools for Monitor
Integrates with PyGuard API and handles result processing, database storage, and notifications
"""

import os
from pathlib import Path
from typing import Optional, Dict, Any
from loguru import logger

from database import get_db_manager
from pyguard_client import PyGuardClient


class DetectionTools:
    """
    Detection tools that call PyGuard API and process results
    Maintains the same interface as the original CascadeTools
    """
    
    def __init__(self, pyguard_api_url: str = None):
        """
        Initialize detection tools
        
        Args:
            pyguard_api_url: URL of PkgGuard API (default: http://pkgguard:8001)
        """
        if pyguard_api_url is None:
            pyguard_api_url = os.getenv("PKGGUARD_API_URL", "http://pkgguard:8001")
        
        self.client = PyGuardClient(pyguard_api_url)
        self.db = get_db_manager()
        
        self.zip_filepath = ""
        self.unzip_path = ""
        self.filename = ""
        self.version = ""
        
        logger.info(f"DetectionTools initialized with PyGuard API: {pyguard_api_url}")
    
    def detect_main(
        self,
        type: str,
        filename: str,
        version: str,
        fullpath: str,
        unzip_path: str,
        package_metadata: Optional[Dict[str, Any]] = None
    ):
        """
        Main detection function - calls PyGuard API and processes results
        
        Args:
            type: Detection type ("release" or "update")
            filename: Package name
            version: Package version
            fullpath: Path to compressed package file
            unzip_path: Path to unzipped package directory
            package_metadata: Package metadata from crawler
        """
        self.zip_filepath = fullpath
        self.unzip_path = unzip_path
        self.filename = filename
        self.version = version
        
        logger.info(f"Starting detection for {filename} {version}")
        logger.info(f"Compressed: {fullpath}")
        logger.info(f"Unzipped: {unzip_path}")
        
        # Infer package_manager from path
        package_manager = "pypi"
        if "/npm/" in fullpath or "/npm/" in unzip_path:
            package_manager = "npm"
        elif "/pypi/" in fullpath or "/pypi/" in unzip_path:
            package_manager = "pypi"
        
        logger.info(f"Detected package_manager: {package_manager}")
        
        # Determine which tools to use based on package_manager
        if package_manager == "npm":
            # NPM only uses 3 tools: pyguard, ossgadget, guarddog
            detect_tools = ["pyguard", "ossgadget", "guarddog"]
            required_tools = ["pyguard", "ossgadget", "guarddog"]
        else:
            # PyPI uses all 5 tools
            detect_tools = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]
            required_tools = ["bandit4mal", "pypiwarehouse", "ossgadget", "guarddog", "pyguard"]
        
        logger.info(f"Using detection tools: {detect_tools}")
        
        # Call PyGuard API for detection
        # Note: No health check needed - detect_package will handle failures appropriately
        # Note: Each tool has 600s timeout, so API will always return results (even if timeout/error)
        success, results = self.client.detect_package(
            package_path=unzip_path,
            compressed_path=fullpath,
            package_name=filename,
            version=version,
            package_manager=package_manager,
            detect_tools=detect_tools
        )
        
        # Even if API returns success=False, check if we have results
        # If results dict is empty or None, use error results
        # If results dict has data (even partial), use those results
        if not results:
            logger.error("PyGuard API detection failed or returned no results")
            self._save_error_results(type, package_metadata, package_manager, required_tools)
            return
        
        # Log if API returned success=False but we have results (partial results case)
        if not success:
            logger.warning("PyGuard API returned success=False but provided results, using available results")
        
        # Ensure all required tools have results (default to error if missing)
        # This ensures every tool always has a result, even if API didn't return it
        for tool_name in required_tools:
            if tool_name not in results:
                logger.warning(f"Missing result for {tool_name}, defaulting to error (flag=3)")
                results[tool_name] = {
                    "flag": 3,
                    "report": f"Tool result not returned from PyGuard API",
                    "execution_time": 0
                }
        
        # Extract tool results (same format as original)
        # Each tool result is a dict with: flag, report, execution_time
        # For npm, only extract the 3 tools; for pypi, extract all 5
        detection_results = {}
        execution_times = {}
        tool_results = {}  # Store all tool results for saving details
        
        if package_manager == "npm":
            # NPM: only 3 tools
            pyguard_result = results.get("pyguard", {}).get("flag", 3)
            pyguard_report = results.get("pyguard", {}).get("report", "Tool result not available")
            pyguard_time = results.get("pyguard", {}).get("execution_time", 0)
            
            ossgadget_result = results.get("ossgadget", {}).get("flag", 3)
            ossgadget_report = results.get("ossgadget", {}).get("report", "Tool result not available")
            ossgadget_time = results.get("ossgadget", {}).get("execution_time", 0)
            
            guarddog_result = results.get("guarddog", {}).get("flag", 3)
            guarddog_report = results.get("guarddog", {}).get("report", "Tool result not available")
            guarddog_time = results.get("guarddog", {}).get("execution_time", 0)
            
            detection_results = {
                "pyguard": pyguard_result,
                "ossgadget": ossgadget_result,
                "guarddog": guarddog_result
            }
            execution_times = {
                "pyguard": pyguard_time,
                "ossgadget": ossgadget_time,
                "guarddog": guarddog_time
            }
            tool_results = {
                "pyguard": (pyguard_result, pyguard_report, pyguard_time),
                "ossgadget": (ossgadget_result, ossgadget_report, ossgadget_time),
                "guarddog": (guarddog_result, guarddog_report, guarddog_time)
            }
        else:
            # PyPI: all 5 tools
            bandit_result = results.get("bandit4mal", {}).get("flag", 3)
            bandit_report = results.get("bandit4mal", {}).get("report", "Tool result not available")
            bandit_time = results.get("bandit4mal", {}).get("execution_time", 0)
            
            warehouse_result = results.get("pypiwarehouse", {}).get("flag", 3)
            warehouse_report = results.get("pypiwarehouse", {}).get("report", "Tool result not available")
            warehouse_time = results.get("pypiwarehouse", {}).get("execution_time", 0)
            
            ossgadget_result = results.get("ossgadget", {}).get("flag", 3)
            ossgadget_report = results.get("ossgadget", {}).get("report", "Tool result not available")
            ossgadget_time = results.get("ossgadget", {}).get("execution_time", 0)
            
            guarddog_result = results.get("guarddog", {}).get("flag", 3)
            guarddog_report = results.get("guarddog", {}).get("report", "Tool result not available")
            guarddog_time = results.get("guarddog", {}).get("execution_time", 0)
            
            pyguard_result = results.get("pyguard", {}).get("flag", 3)
            pyguard_report = results.get("pyguard", {}).get("report", "Tool result not available")
            pyguard_time = results.get("pyguard", {}).get("execution_time", 0)
            
            detection_results = {
                "bandit4mal": bandit_result,
                "pypiwarehouse": warehouse_result,
                "ossgadget": ossgadget_result,
                "guarddog": guarddog_result,
                "pyguard": pyguard_result
            }
            execution_times = {
                "bandit4mal": bandit_time,
                "pypiwarehouse": warehouse_time,
                "ossgadget": ossgadget_time,
                "guarddog": guarddog_time,
                "pyguard": pyguard_time
            }
            tool_results = {
                "bandit4mal": (bandit_result, bandit_report, bandit_time),
                "pypiwarehouse": (warehouse_result, warehouse_report, warehouse_time),
                "ossgadget": (ossgadget_result, ossgadget_report, ossgadget_time),
                "guarddog": (guarddog_result, guarddog_report, guarddog_time),
                "pyguard": (pyguard_result, pyguard_report, pyguard_time)
            }
        
        # Calculate statistics
        malicious_count = sum(1 for r in detection_results.values() if r == 1)
        benign_count = sum(1 for r in detection_results.values() if r == 0)
        timeout_count = sum(1 for r in detection_results.values() if r == 2)
        error_count = sum(1 for r in detection_results.values() if r == 3)
        
        # Determine detection_flag
        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"
        
        # Calculate risk score (only for malicious packages)
        risk_score = int((malicious_count / len(detection_results)) * 100) if malicious_count > 0 else 0
        
        # Get package metadata
        meta = package_metadata or {}
        
        # Insert package record first to get package ID (for ALL packages, not just malicious ones)
        package_id, doc_id = self.db.insert_package_record(
            package_name=filename,
            version=version,
            package_manager=package_manager,
            download_link=meta.get("download_link"),
            author=meta.get("author"),
            description=meta.get("description"),
            publish_time=meta.get("publish_time"),
            download_time=meta.get("download_time"),
            local_path=fullpath,
            unzip_path=unzip_path,
            detection_flag=detection_flag,
            detection_results=detection_results,
            malicious_tool_count=malicious_count,
            benign_tool_count=benign_count,
            timeout_tool_count=timeout_count,
            error_tool_count=error_count,
            total_tool_count=len(detection_results),
            risk_score=risk_score,
            detection_source=f"monitor_{type}",
            execution_times=execution_times
        )
        
        # Now save detection details for each tool with the same package ID
        for tool_name, (tool_result, tool_report, tool_time) in tool_results.items():
            self.db.insert_detection_detail(
                filename, version, tool_name, tool_result, tool_report,
                id=package_id,
                metadata={"execution_time": tool_time},
                package_manager=package_manager
            )
        
        logger.info(f"Source: {type}, Analysis File: {self.zip_filepath}")
        logger.info(f"Package ID: {package_id}")
        logger.info(f"Detection Results: {detection_results}")
        logger.info(f"Detection Flag: {detection_flag}, Risk Score: {risk_score}")
    
    def _save_error_results(self, type: str, package_metadata: Optional[Dict[str, Any]], package_manager: str = "pypi", required_tools: list = None):
        """Save error results when PyGuard API is unavailable"""
        if required_tools is None:
            if package_manager == "npm":
                required_tools = ["pyguard", "ossgadget", "guarddog"]
            else:
                required_tools = ["bandit4mal", "pypiwarehouse", "ossgadget", "guarddog", "pyguard"]
        
        detection_results = {tool: 3 for tool in required_tools}
        execution_times = {tool: 0 for tool in required_tools}
        
        meta = package_metadata or {}
        
        package_id, doc_id = self.db.insert_package_record(
            package_name=self.filename,
            version=self.version,
            package_manager=package_manager,
            download_link=meta.get("download_link"),
            author=meta.get("author"),
            description=meta.get("description"),
            publish_time=meta.get("publish_time"),
            download_time=meta.get("download_time"),
            local_path=self.zip_filepath,
            unzip_path=self.unzip_path,
            detection_flag="error",
            detection_results=detection_results,
            malicious_tool_count=0,
            benign_tool_count=0,
            timeout_tool_count=0,
            error_tool_count=len(required_tools),
            total_tool_count=len(required_tools),
            risk_score=0,
            detection_source=f"monitor_{type}",
            execution_times=execution_times
        )
        
        # Save detection details for each tool with error status
        # This ensures the detail page can display all tools even when API fails
        error_report = "PyGuard API is unavailable or detection failed"
        for tool_name in required_tools:
            self.db.insert_detection_detail(
                self.filename, self.version, tool_name, 3, error_report,
                id=package_id,
                metadata={"execution_time": 0},
                package_manager=package_manager
            )
        
        logger.error(f"Saved error results for {self.filename} {self.version}, package_id={package_id}")

