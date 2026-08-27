"""
Cascade detection tools - shared functions for both API and CLI detection
All detection tool implementations in one place to avoid code duplication
"""

import os
import glob
import time
import json
import shutil
import subprocess
import sys
import signal
from pathlib import Path

from configs.config import PyGuardConfig

# guarddog leaks temp files in /tmp on every scan: its own semgrep rule JSONs
# (tmp*.json), archive-extraction dirs (tmp*/), and semgrep-core's internal
# rule files (semgrep-*). SIGKILL on timeout skips their cleanup entirely, so
# they accumulate without bound. Swept after each guarddog run; the age floor
# stays above TOOL_TIMEOUT so files belonging to any still-running scan are
# never touched.
GUARDDOG_TMP_MAX_AGE = 3600


def cleanup_guarddog_tmp(max_age: int = GUARDDOG_TMP_MAX_AGE) -> None:
    now = time.time()
    for name in os.listdir("/tmp"):
        if not (name.startswith("semgrep-") or name.startswith("tmp")):
            continue
        path = os.path.join("/tmp", name)
        try:
            if now - os.path.getmtime(path) < max_age:
                continue
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.remove(path)
        except OSError:
            continue


def _collect_descendants(pid: int) -> list:
    """Recursively collect all descendant PIDs of `pid` via /proc.

    Uses /proc/<pid>/task/*/children which lists direct children regardless of
    process group. This bypasses setsid() tricks that child processes (like
    pysemgrep/semgrep-core spawned by guarddog) use to escape their parent's
    process group.

    Returns descendants in BFS order (parents before children).
    """
    result = []
    stack = [pid]
    while stack:
        current = stack.pop()
        for children_file in glob.glob(f"/proc/{current}/task/*/children"):
            try:
                with open(children_file) as f:
                    for token in f.read().split():
                        try:
                            child_pid = int(token)
                        except ValueError:
                            continue
                        result.append(child_pid)
                        stack.append(child_pid)
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
    return result


def kill_process_tree(pid: int, sig=signal.SIGKILL) -> None:
    """SIGKILL `pid` and every descendant. Safe to call on already-dead pids.

    Kills descendants first (leaves before root) so grandchildren can't be
    reparented to PID 1 mid-kill.
    """
    try:
        descendants = _collect_descendants(pid)
    except Exception:
        descendants = []
    for child_pid in reversed(descendants):
        try:
            os.kill(child_pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def run_with_timeout(cmd, timeout=None):
    """Run command with timeout and ensure process cleanup"""
    if timeout is None:
        timeout = PyGuardConfig.TOOL_TIMEOUT
    start_time = time.time()
    process = None
    
    try:
        process = subprocess.Popen(
            cmd, 
            stdout=subprocess.PIPE, 
            stderr=subprocess.PIPE, 
            text=True,
            preexec_fn=os.setsid  # Create new process group for cleanup
        )
        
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
        execution_time = time.time() - start_time
        # Kill the entire descendant tree (including grandchildren like
        # pysemgrep/semgrep-core that escape guarddog's process group).
        if process:
            kill_process_tree(process.pid)
            try:
                process.wait(timeout=5)
            except Exception:
                pass
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=-1,
            stdout=f"Command execution timed out, terminated after {timeout} seconds",
            stderr=""
        ), execution_time

    except Exception as e:
        execution_time = time.time() - start_time
        if process:
            kill_process_tree(process.pid)
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=-1,
            stdout="",
            stderr=f"Process error: {str(e)}"
        ), execution_time

    finally:
        # Final cleanup - ensure process and all descendants are terminated
        if process and process.poll() is None:
            kill_process_tree(process.pid)


def bandit_tool(unzip_path: str):
    """
    Run Bandit static analysis tool
    
    Args:
        unzip_path: Path to unzipped package directory
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
    cmd = ["bandit", "-r", unzip_path]
    result, execution_time = run_with_timeout(cmd)
    flag = 1
    if result.returncode == -1:
        print(f"Bandit tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif ("No issues identified." in result.stdout) or (result.stdout == ""):
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def warehouse_tool(unzip_path: str):
    """
    Run PyPI Warehouse YARA tool
    
    Args:
        unzip_path: Path to unzipped package directory
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
    yara_rules = PyGuardConfig.YARA_SETUP_RULES
    if not yara_rules.exists():
        print(f"Warning: YARA rules file not found: {yara_rules}")
        return 3, f"YARA rules file not found: {yara_rules}", 0  # error
    
    cmd = ["yara", "-r", str(yara_rules), unzip_path]
    result, execution_time = run_with_timeout(cmd)
    flag = 1
    if result.returncode == -1:
        print(f"Warehouse tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif result.stdout.strip() == "":
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def ossgadget_tool(unzip_path: str):
    """
    Run OSSGadget tool
    
    Args:
        unzip_path: Path to unzipped package directory
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
    ossgadget_bin = PyGuardConfig.OSSGADGET_BINARY
    if not ossgadget_bin.exists():
        print(f"Warning: OSSGadget binary not found: {ossgadget_bin}")
        return 3, f"OSSGadget binary not found: {ossgadget_bin}", 0  # error
    
    cmd_backdoor = [str(ossgadget_bin), "detect-backdoor", unzip_path]
    result, execution_time = run_with_timeout(cmd_backdoor)
    flag = 1
    if result.returncode == -1:
        print(f"Ossgadget tool execution timeout ({execution_time} seconds)")
        flag = 2  # timeout
    elif result.returncode != 0 and result.stdout.strip() == "":
        # Crash before producing output (e.g. missing libicu FailFast). This used
        # to fall through to the empty-stdout==benign branch, silently recording
        # every crash as a clean scan for months.
        print(f"Ossgadget crashed (rc={result.returncode}): {result.stderr.strip()[:200]}")
        return 3, f"OSSGadget crashed (rc={result.returncode}): {result.stderr.strip()}", execution_time
    elif ("0 matches found." in result.stdout) or (result.stdout.strip() == ""):
        flag = 0
    report = result.stdout.strip()
    return flag, report, execution_time


def guarddog_tool(zip_filepath: str, package_manager: str = "pypi"):
    """
    Run Guarddog tool
    
    Args:
        zip_filepath: Path to compressed package file (.tar.gz, .whl, etc.)
        package_manager: Package manager type ("pypi" or "npm")
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
    # Validate package_manager
    if package_manager.lower() not in ["pypi", "npm"]:
        return 3, f"Unsupported package manager for guarddog: {package_manager}. Must be 'pypi' or 'npm'", 0.0
    
    cmd = ["guarddog", package_manager.lower(), "scan", zip_filepath, "--output-format", "json"]
    try:
        result, execution_time = run_with_timeout(cmd)
    finally:
        cleanup_guarddog_tmp()
    report = result.stdout.strip()
    if result.returncode == -1:
        print(f"Guarddog tool execution timeout ({execution_time} seconds)")
        return 2, report, execution_time
    try:
        data = json.loads(report)
        issues = data.get("issues") or 0
        score = (data.get("risk_score") or {}).get("score") or 0
        flag = 1 if (issues > 0 or score > 0) else 0
    except (ValueError, TypeError):
        # Non-JSON output: crashed run -> error; otherwise fall back to the
        # human-readable benign wording (both pre-3.x and 3.x variants).
        if result.returncode != 0 and not report:
            flag = 3
            report = (result.stderr or "guarddog produced no output").strip()
        elif ("0 potentially malicious indicators" in report
                or "0 risks detected" in report
                or report == ""):
            flag = 0
        else:
            flag = 1
    return flag, report, execution_time


def pyguard_tool(unzip_path: str, package_manager: str = "pypi"):
    """
    Run PyGuard package-level analysis tool (OpenAI/Azure backend via PackageAnalyzer)

    Args:
        unzip_path: Path to unzipped package directory
        package_manager: Package manager type ("pypi" or "npm")

    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
        report: JSON string of PackageAnalysisResult (legacy schema, Frontend-compatible)
    """
    # Validate package_manager
    if package_manager.lower() not in ["pypi", "npm"]:
        return 3, f"Unsupported package manager for pyguard: {package_manager}. Must be 'pypi' or 'npm'", 0.0

    print(f"PyGuard tool analyzing package: {unzip_path} (package_manager: {package_manager})")

    start_time = time.time()
    try:
        from core.package_analyzer import PackageAnalyzer
        from dataclasses import asdict

        analyzer = PackageAnalyzer()
        result = analyzer.analyze_package(
            package_path=unzip_path,
            package_manager=package_manager.lower(),
        )

        execution_time = time.time() - start_time
        flag = 1 if result.is_package_malicious else 0
        report = json.dumps(asdict(result), ensure_ascii=False, default=str)

        print(f"PyGuard tool detection completed: flag={flag}, time={execution_time:.2f}s")
        return flag, report, execution_time

    except Exception as e:
        import traceback
        execution_time = time.time() - start_time
        error_report = f"PyGuard analysis failed: {e}\n{traceback.format_exc()}"
        print(f"PyGuard tool detection error: {error_report[:500]}")
        return 3, error_report, execution_time