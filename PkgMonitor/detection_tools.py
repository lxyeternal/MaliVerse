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
from runtime_config import get_section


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
    
    _FLAG_NAMES = {0: "benign", 1: "malicious", 2: "timeout", 3: "error"}

    @classmethod
    def final_verdict(cls, detection_results: dict):
        """The package verdict is pyguard's verdict (NTU review 6.3).

        pyguard malicious -> malicious, benign -> benign, timeout/error -> the
        same; the other tools stay on record but no longer decide. Only when
        pyguard did not run (switched off) does the old any-tool rule apply.
        Returns (detection_flag, flag_rule).
        """
        pg = detection_results.get("pyguard")
        if pg in cls._FLAG_NAMES:
            return cls._FLAG_NAMES[pg], "pyguard"
        vals = list(detection_results.values())
        if 1 in vals:
            return "malicious", "any_tool"
        if 3 in vals:
            return "error", "any_tool"
        if 2 in vals:
            return "timeout", "any_tool"
        return "benign", "any_tool"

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
        
        logger.debug(f"Detected package_manager: {package_manager}")
        
        # Determine which tools to use based on package_manager
        if package_manager == "npm":
            all_tools = ["pyguard", "ossgadget", "guarddog"]
        else:
            all_tools = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]

        # Honour the admin runtime toggles (settings.detection_tools.pkgguard_<pm>) so a
        # tool switched off in /admin/config is neither requested nor recorded as an error.
        try:
            toggles = (get_section("detection_tools", {}) or {}).get(f"pkgguard_{package_manager}", {})
            if toggles:
                disabled = [t for t in all_tools if not toggles.get(t, True)]
                if disabled:
                    logger.debug(f"Admin toggle disabled tools for {package_manager}: {disabled}")
                    all_tools = [t for t in all_tools if t not in disabled]
        except Exception as e:
            logger.warning(f"detection_tools toggle lookup skipped: {e}")
        required_tools = list(all_tools)

        if not all_tools:
            logger.error(f"No detection tools enabled for {package_manager}; skipping {filename} {version}")
            return

        # All tools run independently and in parallel inside PkgGuard — every package gets
        # the full set. PyGuard v2 (pkg-detector static tiers + legacy LLM+RAG analyst) is no
        # longer gated behind guarddog: its own static tiers decide which packages reach the LLM.
        logger.debug(f"Using detection tools: {all_tools}")
        success, results = self.client.detect_package(
            package_path=unzip_path,
            compressed_path=fullpath,
            package_name=filename,
            version=version,
            package_manager=package_manager,
            detect_tools=all_tools
        )
        
        # Even if API returns success=False, check if we have results
        # If results dict is empty or None, use error results
        # If results dict has data (even partial), use those results
        if not results:
            logger.error("PyGuard API detection failed or returned no results")
            self._save_error_results(type, package_metadata, package_manager, required_tools,
                                     filename, version, fullpath, unzip_path)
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
        
        # Extract tool results dynamically based on required_tools
        detection_results = {}
        execution_times = {}
        tool_results = {}

        for tool_name in required_tools:
            tool_data = results.get(tool_name, {})
            flag = tool_data.get("flag", 3)
            report = tool_data.get("report", "Tool result not available")
            exec_time = tool_data.get("execution_time", 0)
            detection_results[tool_name] = flag
            execution_times[tool_name] = exec_time
            tool_results[tool_name] = (flag, report, exec_time)
        
        # Calculate statistics
        malicious_count = sum(1 for r in detection_results.values() if r == 1)
        benign_count = sum(1 for r in detection_results.values() if r == 0)
        timeout_count = sum(1 for r in detection_results.values() if r == 2)
        error_count = sum(1 for r in detection_results.values() if r == 3)
        
        detection_flag, flag_rule = self.final_verdict(detection_results)

        # risk_score = share of tools that flagged the package (0-100), NOT a
        # severity; documented in Docs/NTU_REVIEW_FIXES.md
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
            flag_rule=flag_rule,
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
        
        logger.debug(f"Source: {type}, Analysis File: {fullpath}")
        logger.debug(f"Package ID: {package_id}")
        logger.info(f"Detection Results: {detection_results}")
        logger.info(f"Detection Flag: {detection_flag}, Risk Score: {risk_score}")
    
    def _save_error_results(self, type: str, package_metadata: Optional[Dict[str, Any]], package_manager: str = "pypi", required_tools: list = None,
                            filename: str = None, version: str = None, fullpath: str = None, unzip_path: str = None):
        """Save error results when PyGuard API is unavailable.

        Takes the package identity as explicit arguments: DetectionTools is shared by the
        collector's worker threads (PARALLEL_WORKERS > 1), so instance attributes set in
        detect_main() may belong to a different package by the time this runs."""
        filename = filename if filename is not None else self.filename
        version = version if version is not None else self.version
        fullpath = fullpath if fullpath is not None else self.zip_filepath
        unzip_path = unzip_path if unzip_path is not None else self.unzip_path
        if required_tools is None:
            if package_manager == "npm":
                required_tools = ["pyguard", "ossgadget", "guarddog"]
            else:
                required_tools = ["bandit4mal", "pypiwarehouse", "ossgadget", "guarddog", "pyguard"]
        
        detection_results = {tool: 3 for tool in required_tools}
        execution_times = {tool: 0 for tool in required_tools}
        
        meta = package_metadata or {}
        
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
                filename, version, tool_name, 3, error_report,
                id=package_id,
                metadata={"execution_time": 0},
                package_manager=package_manager
            )
        
        logger.error(f"Saved error results for {filename} {version}, package_id={package_id}")

