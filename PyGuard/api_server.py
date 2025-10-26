#!/usr/bin/env python3
"""
PyGuard API Server
Provides detection service endpoints for Monitor to consume
Returns all tool detection results without saving to database
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, Any
import uvicorn
import os
import sys
import time
import json
import subprocess
from pathlib import Path
from datetime import datetime
from loguru import logger

# Add parent directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

from configs.config import PyGuardConfig
from core.package_analyzer import PackageAnalyzer

# Setup logging
PyGuardConfig.LOGS_DIR.mkdir(parents=True, exist_ok=True)
log_file = PyGuardConfig.LOGS_DIR / "api_server.log"
logger.add(
    log_file,
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
)

app = FastAPI(
    title="PyGuard Detection API",
    description="API for malicious package detection - returns all tool results",
    version="1.0.0"
)


class DetectionRequest(BaseModel):
    """Request model for package detection"""
    package_path: str  # Path to unzipped package
    compressed_path: str  # Path to compressed package file
    package_name: str
    version: str
    detect_tools: list[str] = ["pyguard", "bandit", "warehouse", "ossgadget", "guarddog"]  # Tools to run


class ToolResult(BaseModel):
    """Result from a single detection tool"""
    flag: int  # 0=benign, 1=malicious, 2=timeout, 3=error
    report: str
    execution_time: float


class DetectionResponse(BaseModel):
    """Response model containing all tool detection results"""
    success: bool
    package_name: str
    version: str
    results: Dict[str, ToolResult]  # tool_name -> ToolResult
    error: Optional[str] = None


def run_with_timeout(cmd, timeout=None):
    """Run command with timeout"""
    if timeout is None:
        timeout = PyGuardConfig.TOOL_TIMEOUT
    start_time = time.time()
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return_code = process.returncode
        execution_time = time.time() - start_time
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=return_code,
            stdout=stdout,
            stderr=stderr
        ), execution_time
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=5)
        except:
            pass
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=-1,
            stdout=f"Command execution timed out, terminated after {timeout} seconds",
            stderr=""
        ), timeout


def bandit_tool(unzip_path: str):
    """Run Bandit tool"""
    cmd = ["bandit", "-r", unzip_path]
    result, execution_time = run_with_timeout(cmd)
    flag = 1
    if result.returncode == -1:
        logger.info(f"Bandit tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif ("No issues identified." in result.stdout) or (result.stdout == ""):
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def warehouse_tool(unzip_path: str):
    """Run PyPI Warehouse YARA tool"""
    yara_rules = PyGuardConfig.YARA_SETUP_RULES
    if not yara_rules.exists():
        logger.warning(f"YARA rules file not found: {yara_rules}")
        return 3, f"YARA rules file not found: {yara_rules}", 0  # error
    
    cmd = ["yara", "-r", str(yara_rules), unzip_path]
    result, execution_time = run_with_timeout(cmd)
    flag = 1
    if result.returncode == -1:
        logger.info(f"Warehouse tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif result.stdout.strip() == "":
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def ossgadget_tool(unzip_path: str):
    """Run OSSGadget tool"""
    ossgadget_bin = PyGuardConfig.OSSGADGET_BINARY
    if not ossgadget_bin.exists():
        logger.warning(f"OSSGadget binary not found: {ossgadget_bin}")
        return 3, f"OSSGadget binary not found: {ossgadget_bin}", 0  # error
    
    cmd_backdoor = [str(ossgadget_bin), unzip_path]
    result, execution_time = run_with_timeout(cmd_backdoor)
    flag = 1
    if result.returncode == -1:
        logger.info(f"Ossgadget tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif ("0 matches found." in result.stdout) or (result.stdout.strip() == ""):
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def guarddog_tool(zip_filepath: str):
    """Run Guarddog tool"""
    cmd = ["guarddog", "pypi", "scan", zip_filepath]
    result, execution_time = run_with_timeout(cmd)
    flag = 1
    if result.returncode == -1:
        logger.info(f"Guarddog tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif ("0 potentially malicious indicators" in result.stdout) or (result.stdout.strip() == ""):
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def pyguard_tool(unzip_path: str):
    """Run PyGuard package-level analysis tool"""
    start_time = time.time()
    try:
        logger.info(f"PyGuard tool analyzing package: {unzip_path}")
        
        analyzer = PackageAnalyzer()
        result = analyzer.analyze_package(
            package_path=Path(unzip_path),
            package_manager="pypi",
            output_path=None
        )
        
        flag = 1 if result.is_package_malicious else 0
        
        report_data = {
            "is_malicious": result.is_package_malicious,
            "risk_level": result.max_risk_level,
            "malicious_file_count": result.malicious_file_count,
            "total_files_analyzed": result.total_files_analyzed,
            "high_priority_files": result.high_priority_files,
            "total_analysis_time": result.total_analysis_time,
            "analysis_timestamp": result.analysis_timestamp,
            "malicious_files": []
        }
        
        for file_result in result.file_results:
            if file_result.is_malicious:
                file_info = {
                    "file_path": file_result.file_path,
                    "file_type": file_result.file_type,
                    "priority": file_result.priority,
                    "max_confidence": file_result.max_confidence,
                    "max_risk_level": file_result.max_risk_level,
                    "malicious_slice_count": file_result.malicious_slice_count,
                    "slice_count": file_result.slice_count,
                    "malicious_slices": []
                }
                
                for slice_analysis in file_result.slice_analyses:
                    if slice_analysis.get("is_malicious", False):
                        file_info["malicious_slices"].append({
                            "slice_id": slice_analysis.get("slice_id"),
                            "confidence": slice_analysis.get("confidence"),
                            "risk_level": slice_analysis.get("risk_level"),
                            "matched_patterns": slice_analysis.get("matched_patterns", []),
                            "explanation": slice_analysis.get("explanation", ""),
                            "action_sequence": slice_analysis.get("action_sequence", [])
                        })
                
                report_data["malicious_files"].append(file_info)
        
        report = json.dumps(report_data, indent=2, ensure_ascii=False)
        execution_time = time.time() - start_time
        
        logger.info(f"PyGuard tool detection completed: flag={flag}, "
              f"malicious_files={result.malicious_file_count}/{result.total_files_analyzed}, "
              f"risk_level={result.max_risk_level}")
        
        return flag, report, execution_time
        
    except Exception as e:
        logger.error(f"PyGuard tool execution exception: {str(e)}")
        import traceback
        logger.error(traceback.format_exc())
        execution_time = time.time() - start_time
        return 3, f"PyGuard tool execution exception: {str(e)}", execution_time  # error


@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "service": "PyGuard Detection API",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
async def health_check():
    """Detailed health check"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "tools": {
            "bandit": "available",
            "yara": "available" if PyGuardConfig.YARA_SETUP_RULES.exists() else "missing",
            "ossgadget": "available" if PyGuardConfig.OSSGADGET_BINARY.exists() else "missing",
            "guarddog": "available",
            "pyguard": "available"
        }
    }


@app.post("/detect", response_model=DetectionResponse)
async def detect_package(request: DetectionRequest):
    """
    Analyze a package with all detection tools
    
    Args:
        request: DetectionRequest containing package info and paths
        
    Returns:
        DetectionResponse with all tool results
    """
    logger.info(f"Received detection request for {request.package_name} {request.version}")
    logger.info(f"Package path: {request.package_path}")
    logger.info(f"Compressed path: {request.compressed_path}")
    
    try:
        # Validate paths
        package_path = Path(request.package_path)
        compressed_path = Path(request.compressed_path)
        
        if not package_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Package path not found: {request.package_path}"
            )
        
        if not compressed_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Compressed path not found: {request.compressed_path}"
            )
        
        # Run requested detection tools
        logger.info(f"Running detection tools: {request.detect_tools}")
        results = {}
        
        # Map tool names to functions
        tool_functions = {
            "bandit": lambda: bandit_tool(str(package_path)),
            "warehouse": lambda: warehouse_tool(str(package_path)),
            "ossgadget": lambda: ossgadget_tool(str(package_path)),
            "guarddog": lambda: guarddog_tool(str(compressed_path)),
            "pyguard": lambda: pyguard_tool(str(package_path))
        }
        
        # Run only requested tools
        for tool_name in request.detect_tools:
            if tool_name not in tool_functions:
                logger.warning(f"Unknown tool requested: {tool_name}, skipping")
                continue
            
            try:
                logger.info(f"Running {tool_name} tool...")
                flag, report, exec_time = tool_functions[tool_name]()
                results[tool_name] = ToolResult(
                    flag=flag,
                    report=report,
                    execution_time=exec_time
                )
                logger.info(f"{tool_name} completed: flag={flag}, time={exec_time:.2f}s")
            except Exception as e:
                logger.error(f"Error running {tool_name}: {e}")
                results[tool_name] = ToolResult(
                    flag=3,
                    report=f"Error: {str(e)}",
                    execution_time=0.0
                )
        
        logger.info(f"Detection completed for {request.package_name} {request.version}")
        result_summary = {tool: res.flag for tool, res in results.items()}
        logger.info(f"Results summary: {result_summary}")
        
        return DetectionResponse(
            success=True,
            package_name=request.package_name,
            version=request.version,
            results=results
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error analyzing package {request.package_name} {request.version}: {e}")
        import traceback
        logger.error(traceback.format_exc())
        
        return DetectionResponse(
            success=False,
            package_name=request.package_name,
            version=request.version,
            results={},
            error=str(e)
        )


def main():
    """Start the API server"""
    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", "8001"))
    
    logger.info("=" * 80)
    logger.info("PyGuard API Server Starting")
    logger.info(f"Host: {host}")
    logger.info(f"Port: {port}")
    logger.info(f"Environment: {'Docker' if PyGuardConfig.IS_DOCKER else 'Local'}")
    logger.info("=" * 80)
    
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info"
    )


if __name__ == "__main__":
    main()
