"""
Cascade detection tools - shared functions for both API and CLI detection
All detection tool implementations in one place to avoid code duplication
"""

import os
import time
import json
import subprocess
import sys
import signal
from pathlib import Path

from configs.config import PyGuardConfig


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
        # Kill entire process group to ensure cleanup
        if process:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except:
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
        ), execution_time
        
    except Exception as e:
        execution_time = time.time() - start_time
        # Cleanup on any error
        if process:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except:
                try:
                    process.kill()
                except:
                    pass
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=-1,
            stdout="",
            stderr=f"Process error: {str(e)}"
        ), execution_time
        
    finally:
        # Final cleanup - ensure process is terminated
        if process and process.poll() is None:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except:
                try:
                    process.kill()
                except:
                    pass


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
        
    cmd_backdoor = [str(ossgadget_bin), unzip_path]
    result, execution_time = run_with_timeout(cmd_backdoor)
        flag = 1
        if result.returncode == -1:
            print(f"Ossgadget tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif ("0 matches found." in result.stdout) or (result.stdout.strip() == ""):
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


def guarddog_tool(zip_filepath: str):
    """
    Run Guarddog tool
    
    Args:
        zip_filepath: Path to compressed package file (.tar.gz, .whl, etc.)
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
    cmd = ["guarddog", "pypi", "scan", zip_filepath]
    result, execution_time = run_with_timeout(cmd)
        flag = 1
        if result.returncode == -1:
            print(f"Guarddog tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif ("0 potentially malicious indicators" in result.stdout) or (result.stdout.strip() == ""):
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


def pyguard_tool(unzip_path: str):
    """
    Run PyGuard package-level analysis tool
    
    Args:
        unzip_path: Path to unzipped package directory
    
    Returns:
        (flag, report, execution_time)
        flag: 0=benign, 1=malicious, 2=timeout, 3=error
    """
        start_time = time.time()
        try:
        from core.package_analyzer import PackageAnalyzer
            
        print(f"PyGuard tool analyzing package: {unzip_path}")
            
            analyzer = PackageAnalyzer()
            result = analyzer.analyze_package(
            package_path=Path(unzip_path),
                package_manager="pypi",
                output_path=None
            )
            
            flag = 1 if result.is_package_malicious else 0
            
        # Convert complete PackageAnalysisResult to dict (保存完整数据)
        from dataclasses import asdict
        report_data = asdict(result)
        
        # The report now contains ALL information:
        # - package_purpose, package_features (包级别理解)
        # - All file_results (including benign files, 所有文件)
        # - All slice_analyses with complete details:
        #   - code_snippet (代码片段)
        #   - llm_reasoning (LLM推理，最重要！)
        #   - api_sequence, action_sequence, object_sequence, intention_sequence
        #   - matched_patterns, explanation, recommendation
            
            report = json.dumps(report_data, indent=2, ensure_ascii=False)
            execution_time = time.time() - start_time
            
            print(f"PyGuard tool detection completed: flag={flag}, "
              f"malicious_files={report_data['malicious_file_count']}, "
              f"total_files={report_data['total_files_analyzed']}, "
              f"time={execution_time:.2f}s")
            
            return flag, report, execution_time
            
        except Exception as e:
            import traceback
            execution_time = time.time() - start_time
        print(f"PyGuard tool execution exception: {str(e)}")
        return 3, f"PyGuard tool execution exception: {str(e)}\n{traceback.format_exc()}", execution_time  # error
