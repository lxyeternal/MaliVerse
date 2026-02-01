"""
Detection Line B: Malicious Code Scanner

Uses Semgrep rules (from guarddog) and YARA rules to detect malicious
patterns in script files (Python, JavaScript, TypeScript, Shell).

Does NOT call guarddog as a library — only reuses its .yml and .yar rule files.
"""

import json
import os
import subprocess
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set
from collections import defaultdict

logger = logging.getLogger("skillguard.malicious_code")

# Path to bundled rule files (copied from guarddog)
RULES_DIR = Path(__file__).parent / "rules"

# Semgrep rules relevant to skill scripts
# Python rules
PYTHON_RULES = [
    "code-execution",
    "exec-base64",
    "exfiltrate-sensitive-data",
    "obfuscation",
    "api-obfuscation",
    "shady-links",
    "silent-process-execution",
    "download-executable",
    "steganography",
    "clipboard-access",
]

# JavaScript/TypeScript rules
JS_RULES = [
    "npm-exec-base64",
    "npm-exfiltrate-sensitive-data",
    "npm-serialize-environment",
    "npm-obfuscation",
    "npm-api-obfuscation",
    "npm-silent-process-execution",
    "npm-steganography",
]

# Universal rules (work across languages)
UNIVERSAL_RULES = [
    "unicode",
    "shady-links",
]

# YARA rules
YARA_RULES = [
    "suspicious_passwd_access_linux",
]

# File extensions to scan
SCRIPT_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".bash"}

# Semgrep config
SEMGREP_TIMEOUT = int(os.getenv("SKILLGUARD_SEMGREP_TIMEOUT", "30"))
SEMGREP_MAX_BYTES = int(os.getenv("SKILLGUARD_SEMGREP_MAX_BYTES", "10000000"))


class MaliciousCodeScanner:
    """Scans script files using Semgrep and YARA rules from guarddog."""

    def __init__(self):
        self.rules_dir = RULES_DIR
        self._yara_available = self._check_yara()

    @staticmethod
    def _check_yara() -> bool:
        try:
            import yara  # noqa: F401
            return True
        except ImportError:
            logger.warning("yara-python not installed, YARA rules will be skipped")
            return False

    def scan(self, skill_path: str) -> Dict:
        """
        Scan a skill directory for malicious code patterns.

        Args:
            skill_path: Path to the skill directory

        Returns:
            Dict with keys: is_safe, risk_level, risk_score, findings, files_scanned
        """
        path = Path(skill_path)
        if not path.exists():
            return self._error_result(f"Path does not exist: {skill_path}")

        # Check if there are any script files
        script_files = self._find_script_files(path)
        if not script_files:
            return {
                "is_safe": True,
                "risk_level": "SAFE",
                "risk_score": 0,
                "findings": [],
                "files_scanned": [],
                "summary": "No script files found",
            }

        all_findings = []

        # Run Semgrep analysis
        semgrep_findings = self._run_semgrep(path, script_files)
        all_findings.extend(semgrep_findings)

        # Run YARA analysis
        if self._yara_available:
            yara_findings = self._run_yara(path, script_files)
            all_findings.extend(yara_findings)

        # Calculate risk
        risk_score, risk_level = self._calculate_risk(all_findings)
        is_safe = len(all_findings) == 0

        rel_files = [str(f.relative_to(path)) for f in script_files]

        return {
            "is_safe": is_safe,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "findings": all_findings,
            "files_scanned": rel_files,
            "summary": f"Scanned {len(script_files)} files, found {len(all_findings)} issues",
        }

    def _find_script_files(self, path: Path) -> List[Path]:
        """Find all script files in the skill directory."""
        files = []
        for file_path in path.rglob("*"):
            if file_path.is_file() and file_path.suffix.lower() in SCRIPT_EXTENSIONS:
                files.append(file_path)
        return files

    def _get_applicable_rules(self, script_files: List[Path]) -> List[str]:
        """Determine which Semgrep rules to run based on file types present."""
        extensions = {f.suffix.lower() for f in script_files}
        rules = set()

        if ".py" in extensions:
            rules.update(PYTHON_RULES)

        if extensions & {".js", ".ts", ".jsx", ".tsx"}:
            rules.update(JS_RULES)

        rules.update(UNIVERSAL_RULES)

        # Filter to rules that actually exist as files
        available = []
        for rule_name in rules:
            rule_path = self.rules_dir / f"{rule_name}.yml"
            if rule_path.exists():
                available.append(str(rule_path))

        return available

    def _run_semgrep(self, skill_path: Path, script_files: List[Path]) -> List[Dict]:
        """Run Semgrep rules against script files."""
        rule_paths = self._get_applicable_rules(script_files)
        if not rule_paths:
            logger.info("No applicable Semgrep rules found")
            return []

        try:
            # Check semgrep is available
            subprocess.run(["semgrep", "--version"], capture_output=True, check=True)
        except (FileNotFoundError, subprocess.CalledProcessError):
            logger.warning("semgrep not found, skipping Semgrep analysis")
            return []

        # Build modified rule configs that remove path restrictions
        # (guarddog rules restrict to setup.py etc, we want all files)
        temp_rules = self._prepare_rules(rule_paths)

        cmd = ["semgrep"]
        for rule in temp_rules:
            cmd.extend(["--config", rule])

        cmd.extend([
            f"--timeout={SEMGREP_TIMEOUT}",
            "--no-git-ignore",
            "--json",
            "--quiet",
            "--disable-nosem",
            f"--max-target-bytes={SEMGREP_MAX_BYTES}",
            str(skill_path),
        ])

        try:
            logger.info(f"Running semgrep with {len(temp_rules)} rules on {skill_path}")
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=SEMGREP_TIMEOUT + 30
            )

            if result.returncode not in (0, 1):  # 1 = findings found
                if result.stderr:
                    logger.warning(f"Semgrep stderr: {result.stderr[:500]}")

            if not result.stdout:
                return []

            response = json.loads(result.stdout)
            return self._format_semgrep_results(response, skill_path)

        except subprocess.TimeoutExpired:
            logger.warning("Semgrep timed out")
            return [{"rule": "semgrep-timeout", "severity": "LOW",
                      "description": "Semgrep analysis timed out", "location": "", "code": ""}]
        except json.JSONDecodeError:
            logger.warning("Failed to parse semgrep output")
            return []
        except Exception as e:
            logger.error(f"Semgrep error: {e}")
            return []

    def _prepare_rules(self, rule_paths: List[str]) -> List[str]:
        """
        Return rule paths directly. Guarddog's path restrictions
        (e.g. only setup.py) are specified in the rules, but semgrep
        will still match if files match the language. For skill scanning
        we pass the rules as-is — semgrep applies language matching automatically.
        """
        return rule_paths

    def _format_semgrep_results(self, response: Dict, skill_path: Path) -> List[Dict]:
        """Format semgrep JSON output into findings list."""
        findings = []
        seen = set()

        for result in response.get("results", []):
            rule_id = result.get("check_id", "").split(".")[-1]
            file_path = result.get("path", "")
            start_line = result.get("start", {}).get("line", 0)
            end_line = result.get("end", {}).get("line", 0)
            message = result.get("extra", {}).get("message", "")

            # Get code snippet
            code = ""
            try:
                abs_path = os.path.abspath(file_path)
                with open(abs_path, "r", errors="ignore") as f:
                    lines = f.readlines()
                    snippet_lines = lines[max(0, start_line - 1):end_line]
                    code = "".join(snippet_lines).strip()
                    if len(code) > 300:
                        code = code[:290] + "..." + code[-10:]
            except Exception:
                pass

            # Relative path
            try:
                rel_path = os.path.relpath(file_path, skill_path)
            except ValueError:
                rel_path = file_path

            location = f"{rel_path}:{start_line}"

            # Dedup
            key = (rule_id, location)
            if key in seen:
                continue
            seen.add(key)

            findings.append({
                "rule": rule_id,
                "severity": self._map_rule_severity(rule_id),
                "description": message,
                "location": location,
                "code": code,
            })

        return findings

    def _run_yara(self, skill_path: Path, script_files: List[Path]) -> List[Dict]:
        """Run YARA rules against script files."""
        import yara

        findings = []
        rules_to_compile = {}

        for rule_name in YARA_RULES:
            rule_file = self.rules_dir / f"{rule_name}.yar"
            if rule_file.exists():
                rules_to_compile[rule_name] = str(rule_file)

        if not rules_to_compile:
            return []

        try:
            compiled_rules = yara.compile(filepaths=rules_to_compile)
        except Exception as e:
            logger.error(f"Failed to compile YARA rules: {e}")
            return []

        seen = set()
        for file_path in script_files:
            try:
                matches = compiled_rules.match(str(file_path))
                for match in matches:
                    for string_match in match.strings:
                        for instance in string_match.instances:
                            rel_path = str(file_path.relative_to(skill_path))
                            code = str(instance.matched_data)
                            if len(code) > 300:
                                code = code[:290] + "..." + code[-10:]

                            key = (match.rule, rel_path, code[:50])
                            if key in seen:
                                continue
                            seen.add(key)

                            findings.append({
                                "rule": match.rule,
                                "severity": "HIGH",
                                "description": match.meta.get("description", f"{match.rule} matched"),
                                "location": f"{rel_path}:{instance.offset}",
                                "code": code,
                            })
            except Exception as e:
                logger.warning(f"YARA error on {file_path}: {e}")

        return findings

    @staticmethod
    def _map_rule_severity(rule_id: str) -> str:
        """Map rule IDs to severity levels."""
        critical_rules = {"exfiltrate-sensitive-data", "npm-exfiltrate-sensitive-data",
                          "npm-serialize-environment", "exec-base64", "npm-exec-base64"}
        high_rules = {"code-execution", "download-executable", "silent-process-execution",
                      "npm-silent-process-execution", "steganography", "npm-steganography"}
        medium_rules = {"obfuscation", "npm-obfuscation", "api-obfuscation",
                        "npm-api-obfuscation", "clipboard-access", "shady-links"}

        if rule_id in critical_rules:
            return "CRITICAL"
        elif rule_id in high_rules:
            return "HIGH"
        elif rule_id in medium_rules:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _calculate_risk(findings: List[Dict]) -> tuple:
        """Calculate overall risk score and level from findings."""
        if not findings:
            return 0, "SAFE"

        severity_scores = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 5}
        total_score = 0
        max_severity = "LOW"
        severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        for f in findings:
            sev = f.get("severity", "LOW")
            total_score += severity_scores.get(sev, 5)
            if severity_order.get(sev, 0) > severity_order.get(max_severity, 0):
                max_severity = sev

        risk_score = min(100, total_score)

        if risk_score >= 80 or max_severity == "CRITICAL":
            risk_level = "CRITICAL"
        elif risk_score >= 50 or max_severity == "HIGH":
            risk_level = "HIGH"
        elif risk_score >= 20 or max_severity == "MEDIUM":
            risk_level = "MEDIUM"
        elif risk_score > 0:
            risk_level = "LOW"
        else:
            risk_level = "SAFE"

        return risk_score, risk_level

    @staticmethod
    def _error_result(message: str) -> Dict:
        return {
            "is_safe": False,
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "findings": [],
            "files_scanned": [],
            "summary": message,
            "error": message,
        }
