import os
import time
import json
import subprocess
import sys
from pathlib import Path


from ..configs.config import PyGuardConfig


class CascadeToos:
    def __init__(self):
        PyGuardConfig.ensure_tool_dirs()
        
        self.zip_filepath = ""
        self.unzip_path = ""
        self.filename = ""
        self.version = ""


    def run_with_timeout(self, cmd, timeout=None):
        """Run command, terminate process if it exceeds timeout"""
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


    def bandit_tool(self):
        cmd = ["bandit", "-r", self.unzip_path]
        result, execution_time = self.run_with_timeout(cmd)
        flag = 1
        if result.returncode == -1:
            print(f"Bandit tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif ("No issues identified." in result.stdout) or (result.stdout == ""):
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


    def warehouse_tool(self):
        yara_rules = PyGuardConfig.YARA_SETUP_RULES
        if not yara_rules.exists():
            print(f"Warning: YARA rules file not found: {yara_rules}")
            return 3, f"YARA rules file not found: {yara_rules}", 0  # error
        
        cmd = ["yara", "-r", str(yara_rules), self.unzip_path]
        result, execution_time = self.run_with_timeout(cmd)
        flag = 1
        if result.returncode == -1:
            print(f"Warehouse tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif result.stdout.strip() == "":
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


    def ossgadget_tool(self):
        ossgadget_bin = PyGuardConfig.OSSGADGET_BINARY
        if not ossgadget_bin.exists():
            print(f"Warning: OSSGadget binary not found: {ossgadget_bin}")
            return 3, f"OSSGadget binary not found: {ossgadget_bin}", 0  # error
        
        cmd_backdoor = [str(ossgadget_bin), self.unzip_path]
        result, execution_time = self.run_with_timeout(cmd_backdoor)
        flag = 1
        if result.returncode == -1:
            print(f"Ossgadget tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif ("0 matches found." in result.stdout) or (result.stdout.strip() == ""):
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


    def guarddog_tool(self):
        cmd = ["guarddog", "pypi", "scan", self.zip_filepath]
        result, execution_time = self.run_with_timeout(cmd)
        flag = 1
        if result.returncode == -1:
            print(f"Guarddog tool execution timeout ({execution_time} seconds)")
            flag = 2  # timeout
        elif ("0 potentially malicious indicators" in result.stdout) or (result.stdout.strip() == ""):
            flag = 0
        report = result.stdout.strip()
        return flag, report, execution_time


    def pyguard_tool(self):
        """PyGuard package-level analysis tool"""
        start_time = time.time()
        try:
            from ..core.package_analyzer import PackageAnalyzer
            
            print(f"PyGuard tool analyzing package: {self.unzip_path}")
            
            analyzer = PackageAnalyzer()
            result = analyzer.analyze_package(
                package_path=self.unzip_path,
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
            
            print(f"PyGuard tool detection completed: flag={flag}, "
                  f"malicious_files={result.malicious_file_count}/{result.total_files_analyzed}, "
                  f"risk_level={result.max_risk_level}")
            
            return flag, report, execution_time
            
        except Exception as e:
            print(f"PyGuard tool execution exception: {str(e)}")
            import traceback
            traceback.print_exc()
            execution_time = time.time() - start_time
            return 3, f"PyGuard tool execution exception: {str(e)}", execution_time  # error


    def detect_main(self, filename, version, fullpath, unzip_path, detect_tools=None):
        """
        Run detection tools on a package
        
        Args:
            filename: Package name
            version: Package version
            fullpath: Path to compressed package file
            unzip_path: Path to unzipped package directory
            detect_tools: List of tool names to run (default: all tools)
                         Available: ["bandit", "warehouse", "ossgadget", "guarddog", "pyguard"]
        
        Returns:
            dict: Detection results with structure:
                {
                    "detection_results": {tool_name: flag, ...},
                    "reports": {tool_name: report, ...},
                    "execution_times": {tool_name: time, ...},
                    "statistics": {
                        "malicious_count": int,
                        "benign_count": int,
                        "timeout_count": int,
                        "error_count": int,
                        "total_count": int
                    },
                    "detection_flag": str,  # "malicious", "benign", "timeout", "error"
                    "risk_score": int  # 0-100
                }
        """
        self.zip_filepath = fullpath
        self.unzip_path = unzip_path
        self.filename = filename
        self.version = version
        
        # Default to all tools if not specified
        if detect_tools is None:
            detect_tools = ["bandit", "warehouse", "ossgadget", "guarddog", "pyguard"]
        
        # Map tool names to functions
        tool_functions = {
            "bandit": self.bandit_tool,
            "warehouse": self.warehouse_tool,
            "ossgadget": self.ossgadget_tool,
            "guarddog": self.guarddog_tool,
            "pyguard": self.pyguard_tool
        }
        
        # Run requested detection tools
        detection_results = {}
        reports = {}
        execution_times = {}
        
        print(f"Running detection tools: {detect_tools}")
        for tool_name in detect_tools:
            if tool_name not in tool_functions:
                print(f"Warning: Unknown tool '{tool_name}', skipping")
                continue
            
            try:
                print(f"Running {tool_name} tool...")
                flag, report, exec_time = tool_functions[tool_name]()
                detection_results[tool_name] = flag
                reports[tool_name] = report
                execution_times[tool_name] = exec_time
                print(f"{tool_name} completed: flag={flag}, time={exec_time:.2f}s")
            except Exception as e:
                print(f"Error running {tool_name}: {e}")
                import traceback
                traceback.print_exc()
                detection_results[tool_name] = 3  # error
                reports[tool_name] = f"Error: {str(e)}"
                execution_times[tool_name] = 0.0
        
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
        
        print(f"Detection completed for {filename} {version}")
        print(f"Detection Results: {detection_results}")
        print(f"Detection Flag: {detection_flag}, Risk Score: {risk_score}")
        
        return {
            "detection_results": detection_results,
            "reports": reports,
            "execution_times": execution_times,
            "statistics": {
                "malicious_count": malicious_count,
                "benign_count": benign_count,
                "timeout_count": timeout_count,
                "error_count": error_count,
                "total_count": len(detection_results)
            },
            "detection_flag": detection_flag,
            "risk_score": risk_score
        }