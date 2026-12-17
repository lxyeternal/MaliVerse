#!/usr/bin/env python3
"""
SkillGuard API Server
Provides detection service endpoints for SkillMonitor to consume.
Returns all tool detection results without saving to database.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, List
import uvicorn
import os
import sys
import time
from pathlib import Path
from datetime import datetime
from loguru import logger
import asyncio

# Add parent directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

from configs.config import SkillGuardConfig
from worker_pool import KillablePool, PoolBusy, ScanTimeout

# NOTE: Do NOT set signal.signal(signal.SIGCHLD, signal.SIG_IGN) here.
# The worker pool relies on waitpid() to manage its processes. Setting SIG_IGN
# causes the kernel to auto-reap children before the pool can collect their
# status, leading to pipe fd leaks (~16 fds per request, reaching ulimit after
# ~65k requests).

# Setup logging
SkillGuardConfig.ensure_dirs()
log_file = SkillGuardConfig.LOGS_DIR / "api_server.log"
logger.add(
    log_file,
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
)

app = FastAPI(
    title="SkillGuard Detection API",
    description="API for skill security detection - returns all tool results",
    version="1.0.0"
)

# Global worker pool, reused across requests. Its workers can be killed: a scan
# that never returns (cisco_skill_scanner spins forever on some skills) costs one
# DETECTION_TIMEOUT instead of a worker — see worker_pool.py.
_pool: Optional[KillablePool] = None


def _get_pool() -> KillablePool:
    """Get or create the global worker pool."""
    global _pool
    if _pool is None:
        # Each worker is recycled after N tasks so per-worker memory (semgrep,
        # tree-sitter, FAISS, LLM client state) can't accumulate unbounded — a
        # long-lived pool had grown to ~2GB/worker (~9GB total) over weeks
        # without this. Restart cost is a ~1s spawn, amortized over N tasks.
        _pool = KillablePool(
            run_tool_in_process,
            size=SkillGuardConfig.MAX_WORKERS,
            max_tasks_per_child=SkillGuardConfig.MAX_TASKS_PER_CHILD,
            max_rss_mb=SkillGuardConfig.WORKER_MAX_RSS_MB,
        )
        logger.info(
            f"Created worker pool with {SkillGuardConfig.MAX_WORKERS} workers (spawn, "
            f"max_tasks_per_child={SkillGuardConfig.MAX_TASKS_PER_CHILD}, "
            f"max_rss_mb={SkillGuardConfig.WORKER_MAX_RSS_MB})"
        )
    return _pool


@app.on_event("shutdown")
def _shutdown_executor():
    """Stop the worker pool on server shutdown."""
    global _pool
    if _pool is not None:
        _pool.shutdown()
        _pool = None
        logger.info("Worker pool shut down")


class DetectionRequest(BaseModel):
    """Request model for skill detection"""
    skill_path: str  # Path to downloaded skill directory
    skill_id: str  # Skill identifier
    detect_tools: Optional[List[str]] = None  # Tools to run (None = all enabled)
    llm_context: Optional[str] = None  # LLM context (e.g. "userdetect") → settings.llm.<context>; None = service default
    tool_profile: Optional[str] = None  # Per-source tool profile key under settings.detection_tools
                                        # (e.g. skillguard_clawhub / skillguard_skillsmp_inc /
                                        # skillguard_skillsmp_full). When set, the enabled tools come
                                        # from that profile (independent per pipeline).


class ToolResult(BaseModel):
    """Result from a single detection tool"""
    flag: int  # 0=benign, 1=malicious, 2=timeout, 3=error
    report: str
    execution_time: float


class DetectionResponse(BaseModel):
    """Response model containing all tool detection results"""
    success: bool
    skill_id: str
    results: Dict[str, ToolResult]  # tool_name -> ToolResult
    error: Optional[str] = None


def run_tool_in_process(tool_name: str, skill_path: str, skill_id: str, llm_context: str = None):
    """
    Wrapper function to run a tool in a separate process.
    This function must be picklable (top-level function).

    Args:
        tool_name: Name of the tool to run
        skill_path: Path to downloaded skill directory
        skill_id: Skill identifier
        llm_context: LLM context (e.g. "userdetect") for this call → settings.llm.<context>

    Returns: (tool_name, flag, report, execution_time)
    """
    # Pool workers are reused, so always (re)set LLM_CONTEXT per call —
    # set to the request's context, or clear it so monitoring uses the service default.
    os.environ["LLM_CONTEXT"] = llm_context or ""
    # Tag any LLM call this tool makes with its tool name → per-tool cost breakdown.
    os.environ["LLM_TOOL"] = tool_name or ""
    try:
        if tool_name == "skill_security_scan":
            from detection.skill_security_scan import SkillSecurityScanner
            scanner = SkillSecurityScanner()
            result = scanner.run(skill_path, skill_id)

        elif tool_name == "cisco_skill_scanner":
            from detection.cisco_skill_scanner import CiscoSkillScanner
            scanner = CiscoSkillScanner()
            result = scanner.run(skill_path, skill_id)

        elif tool_name == "skillguard_scan":
            from detection.skillguard_scan import SkillGuardDetector
            scanner = SkillGuardDetector()
            result = scanner.run(skill_path, skill_id)

        elif tool_name == "clawdex":
            from detection.clawdex import ClawdexScanner
            scanner = ClawdexScanner()
            result = scanner.run(skill_path, skill_id)

        else:
            return tool_name, 3, f"Unknown tool: {tool_name}", 0.0

        return tool_name, result["flag"], result["report"], result["execution_time"]

    except Exception as e:
        import traceback
        error_msg = f"Process error running {tool_name}: {str(e)}\n{traceback.format_exc()}"
        return tool_name, 3, error_msg, 0.0


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "service": "SkillGuard Detection API",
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
            "skill_security_scan": "enabled" if SkillGuardConfig.ENABLE_SECURITY_SCAN else "disabled",
            "cisco_skill_scanner": "enabled" if SkillGuardConfig.ENABLE_CISCO_SKILL_SCANNER else "disabled",
            "skillguard_scan": "enabled" if SkillGuardConfig.ENABLE_SKILLGUARD_SCAN else "disabled",
            "clawdex": "enabled" if SkillGuardConfig.ENABLE_CLAWDEX else "disabled",
        },
        # killed = scans stopped at the timeout since this process started
        "pool": _pool.stats() if _pool is not None else None,
    }


@app.post("/detect", response_model=DetectionResponse)
async def detect_skill(request: DetectionRequest):
    """
    Analyze a skill with all enabled detection tools in parallel.

    Args:
        request: DetectionRequest containing skill path and ID

    Returns:
        DetectionResponse with all tool results
    """
    logger.info(f"Received detection request for {request.skill_id}")
    logger.debug(f"Skill path: {request.skill_path}")

    # Determine which tools to run
    # All supported tools that can be requested
    SUPPORTED_TOOLS = {
        "skill_security_scan", "cisco_skill_scanner", "skillguard_scan",
        "clawdex",
    }

    _CANON = ["skill_security_scan", "cisco_skill_scanner", "skillguard_scan", "clawdex"]
    tools_to_run = None

    # Per-source profile: when the caller declares a tool_profile (clawhub-inc /
    # skillsmp-inc / skillsmp-full), the enabled tools come straight from
    # settings.detection_tools.<profile> — independently configurable per pipeline.
    if request.tool_profile:
        try:
            from runtime_config import get_section
            prof = (get_section("detection_tools", {}) or {}).get(request.tool_profile)
            if prof is not None:
                tools_to_run = [t for t in _CANON if t in SUPPORTED_TOOLS and prof.get(t, False)]
                logger.debug(f"tool_profile '{request.tool_profile}' enabled: {tools_to_run}")
        except Exception as e:
            logger.warning(f"tool_profile '{request.tool_profile}' resolution failed: {e}")

    if tools_to_run is None:
        if request.detect_tools:
            # Client specifies tools directly — no ENABLE_* gating
            tools_to_run = [t for t in request.detect_tools if t in SUPPORTED_TOOLS]
        else:
            # No tools specified — fall back to ENABLE_* defaults
            tools_to_run = []
            if SkillGuardConfig.ENABLE_SECURITY_SCAN:
                tools_to_run.append("skill_security_scan")
            if SkillGuardConfig.ENABLE_CISCO_SKILL_SCANNER:
                tools_to_run.append("cisco_skill_scanner")
            if SkillGuardConfig.ENABLE_SKILLGUARD_SCAN:
                tools_to_run.append("skillguard_scan")
            if SkillGuardConfig.ENABLE_CLAWDEX:
                tools_to_run.append("clawdex")

        # Admin runtime toggle (settings.detection_tools.skillguard): drop tools the
        # admin disabled, even if requested. Governs the non-profile path (e.g.
        # UserDetect). Default True → no behavior change if unset.
        try:
            from runtime_config import get_section
            toggles = (get_section("detection_tools", {}) or {}).get("skillguard", {})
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
            detail="No valid/enabled tools to run"
        )

    logger.debug(f"Tools to run: {tools_to_run}")

    try:
        # Validate path
        skill_path = Path(request.skill_path)
        if not skill_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Skill path not found: {request.skill_path}"
            )

        # Run the tools in parallel on the shared worker pool. The timeout counts
        # from the moment a worker takes the tool, not from when it was queued.
        timeout_per_tool = SkillGuardConfig.DETECTION_TIMEOUT
        queue_timeout = SkillGuardConfig.DETECTION_QUEUE_TIMEOUT
        pool = _get_pool()
        logger.debug(f"Starting parallel execution of {len(tools_to_run)} tools")

        results = {}

        async def run_tool(tool_name):
            try:
                result = await pool.run(
                    (tool_name, str(skill_path), request.skill_id, request.llm_context),
                    timeout=timeout_per_tool,
                    queue_timeout=queue_timeout,
                )
                return tool_name, result, None
            except ScanTimeout:
                logger.warning(f"{tool_name} exceeded timeout of {timeout_per_tool}s "
                               f"on {request.skill_id}; worker killed")
                return tool_name, None, "timeout"
            except PoolBusy:
                return tool_name, None, "busy"
            except Exception as e:
                logger.error(f"Error executing {tool_name} on {request.skill_id}: {e}")
                return tool_name, None, str(e)

        completed_results = await asyncio.gather(*[run_tool(t) for t in tools_to_run])

        # A tool that never got a worker has said nothing about the skill. Answer
        # "try again" rather than a verdict: callers keep the skill queued on a
        # non-200 and would store a timeout as the result.
        if any(error == "busy" for _, _, error in completed_results):
            logger.warning(f"No free worker within {queue_timeout}s for {request.skill_id}; "
                           f"answering 503 (pool: {pool.stats()})")
            raise HTTPException(status_code=503, detail="All scan workers are busy, retry later")

        # Process completed results
        for tool_name, result, error in completed_results:
            if error == "timeout":
                results[tool_name] = ToolResult(
                    flag=2,
                    report=f"Tool execution exceeded timeout of {timeout_per_tool} seconds",
                    execution_time=float(timeout_per_tool)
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
                logger.info(f"{tool_name} completed: flag={flag}, time={exec_time:.2f}s")

        # Ensure all requested tools have results
        for tool_name in tools_to_run:
            if tool_name not in results:
                logger.warning(f"Tool {tool_name} did not return a result, defaulting to error")
                results[tool_name] = ToolResult(
                    flag=3,
                    report=f"Tool {tool_name} failed to execute or return a result",
                    execution_time=0.0
                )

        logger.info(f"Detection completed for {request.skill_id}")
        result_summary = {tool: res.flag for tool, res in results.items()}
        logger.info(f"Results summary: {result_summary}")

        return DetectionResponse(
            success=True,
            skill_id=request.skill_id,
            results=results
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error analyzing skill {request.skill_id}: {e}")
        import traceback
        logger.error(traceback.format_exc())

        error_results = {}
        for tool_name in tools_to_run:
            error_results[tool_name] = ToolResult(
                flag=3,
                report=f"API error: {str(e)}",
                execution_time=0.0
            )

        return DetectionResponse(
            success=False,
            skill_id=request.skill_id,
            results=error_results,
            error=str(e)
        )


def main():
    """Start the API server"""
    host = os.getenv("API_HOST", "0.0.0.0")
    port = int(os.getenv("API_PORT", "8004"))

    logger.info("=" * 80)
    logger.info("SkillGuard Detection API Server Starting")
    logger.info(f"Host: {host}")
    logger.info(f"Port: {port}")
    logger.info(f"Environment: {'Docker' if SkillGuardConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Security scan: {'enabled' if SkillGuardConfig.ENABLE_SECURITY_SCAN else 'disabled'}")
    logger.info(f"Cisco skill-scanner: {'enabled' if SkillGuardConfig.ENABLE_CISCO_SKILL_SCANNER else 'disabled'}")
    logger.info(f"SkillGuard scan: {'enabled' if SkillGuardConfig.ENABLE_SKILLGUARD_SCAN else 'disabled'}")
    logger.info(f"Clawdex: {'enabled' if SkillGuardConfig.ENABLE_CLAWDEX else 'disabled'}")
    logger.info("=" * 80)

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info"
    )


if __name__ == "__main__":
    main()
