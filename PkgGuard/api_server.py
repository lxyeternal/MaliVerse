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
import multiprocessing
from multiprocessing import Process, Queue
import signal
import asyncio

# Add parent directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

from configs.config import PyGuardConfig
from core.package_analyzer import PackageAnalyzer
from detect.cascade_tools import (
    bandit_tool,
    warehouse_tool,
    ossgadget_tool,
    guarddog_tool,
    pyguard_tool,
    kill_process_tree,
)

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
    package_manager: str = "pypi"  # Package manager: "pypi" or "npm"
    detect_tools: list[str] = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]  # Tools to run
    max_workers: Optional[int] = None  # Maximum number of parallel processes (None = use config default)
    llm_context: Optional[str] = None  # LLM context (e.g. "userdetect") → settings.llm.<context>; None = service default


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


def _run_tool_worker(result_queue: multiprocessing.Queue, tool_name: str, package_path: str, compressed_path: str, package_manager: str = "pypi", llm_context: str = None):
    """
    Worker function that runs a detection tool and puts result into a Queue.
    Runs in a separate Process so it can be killed on timeout.

    Calls os.setsid() to start a new session so that if this worker is killed
    by the outer asyncio timeout, kill_process_tree() can reliably clean up
    all descendants spawned by the detection tools.

    Args:
        result_queue: Queue to put results into
        tool_name: Name of the tool to run
        package_path: Path to unzipped package directory
        compressed_path: Path to compressed package file
        package_manager: Package manager type ("pypi" or "npm")
    """
    try:
        os.setsid()
    except OSError:
        pass

    # Per-subprocess LLM context (set by the request's llm_context, e.g. "userdetect")
    # so this detection uses settings.llm.<context> instead of the service default.
    if llm_context:
        os.environ["LLM_CONTEXT"] = llm_context
    # Tag any LLM call this tool makes with its tool name → per-tool cost breakdown.
    os.environ["LLM_TOOL"] = tool_name or ""

    try:
        tool_functions = {
            "bandit4mal": lambda: bandit_tool(package_path),
            "pypiwarehouse": lambda: warehouse_tool(package_path),
            "ossgadget": lambda: ossgadget_tool(package_path),
            "guarddog": lambda: guarddog_tool(compressed_path, package_manager),
            "pyguard": lambda: pyguard_tool(package_path, package_manager, compressed_path)
        }

        if tool_name not in tool_functions:
            result_queue.put((tool_name, 3, f"Unknown tool: {tool_name}", 0.0))
            return

        flag, report, exec_time = tool_functions[tool_name]()
        result_queue.put((tool_name, flag, report, exec_time))

    except Exception as e:
        import traceback
        error_msg = f"Process error running {tool_name}: {str(e)}\n{traceback.format_exc()}"
        result_queue.put((tool_name, 3, error_msg, 0.0))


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
            "bandit4mal": "available",
            "pypiwarehouse": "available" if PyGuardConfig.YARA_SETUP_RULES.exists() else "missing",
            "ossgadget": "available" if PyGuardConfig.OSSGADGET_BINARY.exists() else "missing",
            "guarddog": "available",
            "pyguard": "available"
        }
    }


@app.post("/detect", response_model=DetectionResponse)
async def detect_package(request: DetectionRequest):
    """
    Analyze a package with all detection tools in parallel
    
    Args:
        request: DetectionRequest containing package info and paths
        
    Returns:
        DetectionResponse with all tool results
    """
    logger.info(f"Received detection request for {request.package_name} {request.version}")
    logger.debug(f"Package manager: {request.package_manager}")
    logger.debug(f"Package path: {request.package_path}")
    logger.debug(f"Compressed path: {request.compressed_path}")
    logger.debug(f"Tools to run: {request.detect_tools}")
    
    # Validate package_manager
    package_manager = request.package_manager.lower()
    if package_manager not in ["pypi", "npm"]:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported package manager: {request.package_manager}. Must be 'pypi' or 'npm'"
        )
    
    # Filter tools based on package_manager support
    # bandit4mal and pypiwarehouse only support pypi
    tools_to_run = list(request.detect_tools)
    if package_manager == "npm":
        pypi_only_tools = ["bandit4mal", "pypiwarehouse"]
        filtered_tools = [tool for tool in tools_to_run if tool not in pypi_only_tools]
        if filtered_tools != tools_to_run:
            removed = set(tools_to_run) - set(filtered_tools)
            logger.info(f"Filtered out PyPI-only tools for npm package: {removed}")
            tools_to_run = filtered_tools
    
    # Admin runtime toggle (settings.detection_tools.pkgguard_<pm>): drop tools the
    # admin disabled, even if requested. Default True → no behavior change if unset.
    try:
        from runtime_config import get_section
        toggles = (get_section("detection_tools", {}) or {}).get(f"pkgguard_{package_manager}", {})
        if toggles:
            kept = [t for t in tools_to_run if toggles.get(t, True)]
            if kept != tools_to_run:
                logger.debug(f"Admin toggle disabled tools: {set(tools_to_run) - set(kept)}")
                tools_to_run = kept
    except Exception as e:
        logger.warning(f"detection_tools toggle skipped: {e}")

    if not tools_to_run:
        raise HTTPException(
            status_code=400,
            detail=f"No valid tools to run for package_manager '{package_manager}'"
        )

    logger.debug(f"Final tools to run: {tools_to_run}")
    
    # Use config default if max_workers not specified
    max_workers = request.max_workers if request.max_workers is not None else PyGuardConfig.MAX_WORKERS
    logger.debug(f"Max parallel workers: {max_workers}")
    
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
        
        # Run detection tools in parallel using multiprocessing.Process
        # Using Process directly (instead of ProcessPoolExecutor) so we can kill timed-out processes
        logger.debug(f"Starting parallel execution of {len(tools_to_run)} tools with {max_workers} workers")
        results = {}
        timeout_per_tool = PyGuardConfig.TOOL_TIMEOUT

        loop = asyncio.get_running_loop()

        # Start a Process for each tool
        processes = {}  # tool_name -> (Process, Queue)
        for tool_name in tools_to_run:
            q = multiprocessing.Queue()
            p = Process(
                target=_run_tool_worker,
                args=(q, tool_name, str(package_path), str(compressed_path), package_manager, request.llm_context),
                daemon=False
            )
            p.start()
            processes[tool_name] = (p, q)
            logger.debug(f"Started process for {tool_name} (pid={p.pid})")

        # Helper: wait for a single process with timeout (non-blocking to event loop)
        async def wait_for_process(tool_name, process, queue, timeout):
            try:
                # Use run_in_executor to avoid blocking the event loop
                result = await asyncio.wait_for(
                    loop.run_in_executor(None, queue.get, True, timeout),
                    timeout=timeout + 5  # small extra margin for queue.get
                )
                process.join(timeout=5)
                return tool_name, result, None
            except (asyncio.TimeoutError, Exception) as e:
                is_timeout = isinstance(e, (asyncio.TimeoutError,))
                if not is_timeout:
                    # Check if it's a queue.Empty (from queue.get timeout)
                    import queue as queue_module
                    is_timeout = isinstance(e, queue_module.Empty)

                if is_timeout:
                    logger.warning(f"{tool_name} exceeded timeout of {timeout}s, killing process tree (pid={process.pid})")
                    kill_process_tree(process.pid)
                    process.join(timeout=5)
                    return tool_name, None, "timeout"
                else:
                    logger.error(f"Error waiting for {tool_name}: {e}")
                    kill_process_tree(process.pid)
                    process.join(timeout=5)
                    return tool_name, None, str(e)

        # Wait for all processes concurrently
        tasks = [
            wait_for_process(tool_name, p, q, timeout_per_tool)
            for tool_name, (p, q) in processes.items()
        ]
        completed_results = await asyncio.gather(*tasks)

        # Process completed results
        for tool_name, result, error in completed_results:
            if error == "timeout":
                results[tool_name] = ToolResult(
                    flag=2,
                    report=f"Tool execution exceeded timeout of {timeout_per_tool} seconds",
                    execution_time=timeout_per_tool
                )
            elif error is not None:
                results[tool_name] = ToolResult(
                    flag=3,
                    report=f"Process execution error: {error}",
                    execution_time=0.0
                )
            else:
                tool_name_result, flag, report, exec_time = result
                results[tool_name] = ToolResult(
                    flag=flag,
                    report=report,
                    execution_time=exec_time
                )
                if flag == 3:
                    error_preview = report[:500] if len(report) > 500 else report
                    logger.error(f"{tool_name} failed: flag={flag}, time={exec_time:.2f}s, error_preview={error_preview}")
                else:
                    logger.info(f"{tool_name} completed: flag={flag}, time={exec_time:.2f}s")
        
        # Ensure all requested tools have results (even if they failed to execute)
        # This guarantees that every tool always returns a result
        for tool_name in tools_to_run:
            if tool_name not in results:
                logger.warning(f"Tool {tool_name} did not return a result, defaulting to error")
                results[tool_name] = ToolResult(
                    flag=3,
                    report=f"Tool {tool_name} failed to execute or return a result",
                    execution_time=0.0
                )
        
        logger.debug(f"All processes completed and cleaned up")
        logger.info(f"Detection completed for {request.package_name} {request.version}")
        result_summary = {tool: res.flag for tool, res in results.items()}
        logger.info(f"Results summary: {result_summary}")
        
        # Always return success=True if we have results for all tools
        # This ensures Monitor can always process the results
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
        
        # Even in error case, try to return error results for all requested tools
        # This ensures Monitor always gets results for all tools
        error_results = {}
        for tool_name in tools_to_run:
            error_results[tool_name] = ToolResult(
                flag=3,
                report=f"API error: {str(e)}",
                execution_time=0.0
            )
        
        return DetectionResponse(
            success=False,
            package_name=request.package_name,
            version=request.version,
            results=error_results,  # Return error results instead of empty dict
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
