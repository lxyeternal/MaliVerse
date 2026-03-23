# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : semgrep_analyzer.py
@Author  : honywen
@Date    : 2026/3/19
@Software: Cursor
@Description: Semgrep-based code analysis using guarddog-derived rules.
              Covers taint-mode flows, API obfuscation, exfiltration,
              steganography, and other patterns that are hard to replicate
              with pure AST walking.
"""

import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set

logger = logging.getLogger("skillguard.semgrep_analyzer")

RULES_DIR = Path(__file__).parent / "rules"

SEMGREP_TIMEOUT = int(os.getenv("SKILLGUARD_SEMGREP_TIMEOUT", "60"))
SEMGREP_MAX_BYTES = int(os.getenv("SKILLGUARD_SEMGREP_MAX_BYTES", "10000000"))

# ── Rule sets per language ───────────────────────────────────────────
PYTHON_RULES = [
    "code-execution",
    "exec-base64",
    "exfiltrate-sensitive-data",
    "obfuscation",
    "api-obfuscation",
    "silent-process-execution",
    "download-executable",
    "steganography",
    "clipboard-access",
    "hardcoded-secrets",
    "shell-injection",
]

JS_RULES = [
    "npm-exec-base64",
    "npm-exfiltrate-sensitive-data",
    "npm-serialize-environment",
    "npm-obfuscation",
    "npm-api-obfuscation",
    "npm-silent-process-execution",
    "npm-steganography",
]

UNIVERSAL_RULES = [
    "unicode",
]

YARA_RULES = [
    "suspicious_passwd_access_linux",
]

# ── Semgrep rule → behavior mapping ─────────────────────────────────
# Maps semgrep rule IDs to (behavior_id, severity, chain_role)
# Taint rules → always_suspicious (proven source→sink)
# Pattern rules → context_dependent
# Indicator rules → indicator
_RULE_BEHAVIOR_MAP = {
    # Python taint rules
    "exec-base64":              ("base64_decode_exec",      "CRITICAL", "always_suspicious"),
    "exfiltrate-sensitive-data": ("data_exfiltration",      "CRITICAL", "always_suspicious"),
    "download-executable":      ("download_exec",           "CRITICAL", "always_suspicious"),
    "steganography":            ("steganography_exec",      "HIGH",     "always_suspicious"),

    # Python pattern rules
    "code-execution":           ("code_execution",          "HIGH",     "context_dependent"),
    "api-obfuscation":          ("api_obfuscation",         "HIGH",     "context_dependent"),
    "obfuscation":              ("code_obfuscation",        "HIGH",     "context_dependent"),
    "silent-process-execution": ("silent_process_exec",     "HIGH",     "context_dependent"),
    "clipboard-access":         ("clipboard_access",        "MEDIUM",   "context_dependent"),

    # JS taint rules
    "npm-exec-base64":              ("base64_decode_exec",      "CRITICAL", "always_suspicious"),
    "npm-exfiltrate-sensitive-data": ("data_exfiltration",      "CRITICAL", "always_suspicious"),
    "npm-steganography":            ("steganography_exec",      "HIGH",     "always_suspicious"),

    # JS pattern rules
    "npm-api-obfuscation":          ("api_obfuscation",         "HIGH",     "context_dependent"),
    "npm-obfuscation":              ("code_obfuscation",        "HIGH",     "context_dependent"),
    "npm-silent-process-execution": ("silent_process_exec",     "HIGH",     "context_dependent"),
    "npm-serialize-environment":    ("env_serialization",       "CRITICAL", "always_suspicious"),

    # Hardcoded secrets
    "hardcoded-secrets-generic-api-key":  ("hardcoded_secret",   "HIGH",     "context_dependent"),
    "hardcoded-secrets-aws-key":          ("hardcoded_secret",   "CRITICAL", "always_suspicious"),
    "hardcoded-secrets-high-entropy":     ("hardcoded_secret",   "HIGH",     "context_dependent"),
    "hardcoded-secrets-private-key-pem":  ("hardcoded_secret",   "CRITICAL", "always_suspicious"),
    "hardcoded-secrets-github-token":     ("hardcoded_secret",   "CRITICAL", "always_suspicious"),
    "hardcoded-secrets-generic-bearer":   ("hardcoded_secret",   "HIGH",     "context_dependent"),

    # Shell injection
    "shell-injection-shell-true":         ("shell_injection",    "HIGH",     "context_dependent"),
    "shell-injection-fstring-command":    ("shell_injection",    "HIGH",     "context_dependent"),
    "shell-injection-js-child-process":   ("shell_injection",    "HIGH",     "context_dependent"),

    # Universal
    "unicode":                  ("unicode_homoglyph",       "MEDIUM",   "indicator"),
}


def _check_semgrep() -> bool:
    """Check whether the semgrep CLI is available."""
    try:
        subprocess.run(
            ["semgrep", "--version"],
            capture_output=True, check=True, timeout=10,
        )
        return True
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def _get_applicable_rules(extensions: Set[str]) -> List[str]:
    """Select rule files based on which language extensions are present."""
    rules: Set[str] = set()

    if ".py" in extensions:
        rules.update(PYTHON_RULES)

    if extensions & {".js", ".ts", ".jsx", ".tsx"}:
        rules.update(JS_RULES)

    rules.update(UNIVERSAL_RULES)

    available = []
    for name in rules:
        path = RULES_DIR / f"{name}.yml"
        if path.exists():
            available.append(str(path))
    return available


def _run_semgrep(skill_path: str, rule_paths: List[str]) -> List[Dict]:
    """Invoke semgrep CLI and parse JSON output."""
    cmd = ["semgrep"]
    for rule in rule_paths:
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
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=SEMGREP_TIMEOUT + 30,
        )
        if result.returncode not in (0, 1):
            if result.stderr:
                logger.warning(f"Semgrep stderr: {result.stderr[:500]}")
        if not result.stdout:
            return []
        return json.loads(result.stdout).get("results", [])
    except subprocess.TimeoutExpired:
        logger.warning("Semgrep timed out")
        return []
    except json.JSONDecodeError:
        logger.warning("Failed to parse semgrep JSON output")
        return []
    except Exception as e:
        logger.error(f"Semgrep error: {e}")
        return []


def _run_yara(skill_path: str, script_files: List[str]) -> List[Dict]:
    """Run YARA rules against script files (optional)."""
    try:
        import yara
    except ImportError:
        logger.debug("yara-python not installed, skipping YARA rules")
        return []

    rules_to_compile = {}
    for rule_name in YARA_RULES:
        rule_file = RULES_DIR / f"{rule_name}.yar"
        if rule_file.exists():
            rules_to_compile[rule_name] = str(rule_file)

    if not rules_to_compile:
        return []

    try:
        compiled = yara.compile(filepaths=rules_to_compile)
    except Exception as e:
        logger.error(f"Failed to compile YARA rules: {e}")
        return []

    findings = []
    skill_dir = Path(skill_path)
    seen = set()

    for file_path_str in script_files:
        file_path = skill_dir / file_path_str
        try:
            matches = compiled.match(str(file_path))
            for match in matches:
                for string_match in match.strings:
                    for instance in string_match.instances:
                        code = str(instance.matched_data)
                        key = (match.rule, file_path_str, code[:50])
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append({
                            "rule": match.rule,
                            "file": file_path_str,
                            "line": 0,
                            "code": code[:300],
                            "message": match.meta.get(
                                "description", f"YARA: {match.rule}"),
                        })
        except Exception as e:
            logger.debug(f"YARA scan error on {file_path}: {e}")

    return findings


def _convert_semgrep_finding(finding: Dict, skill_path: str) -> Dict:
    """Convert a single semgrep JSON result into a SkillGuard behavior dict."""
    rule_id = finding.get("check_id", "").split(".")[-1]
    file_path = finding.get("path", "")
    start_line = finding.get("start", {}).get("line", 0)
    end_line = finding.get("end", {}).get("line", 0)
    message = finding.get("extra", {}).get("message", "")

    # Relative path
    try:
        rel_path = str(Path(file_path).relative_to(skill_path))
    except ValueError:
        rel_path = file_path

    # Code snippet
    code = ""
    try:
        with open(file_path, "r", errors="ignore") as f:
            lines = f.readlines()
            snippet = lines[max(0, start_line - 1):end_line]
            code = "".join(snippet).strip()
            if len(code) > 300:
                code = code[:290] + "..." + code[-10:]
    except Exception:
        pass

    # Map to behavior schema
    bid, severity, chain_role = _RULE_BEHAVIOR_MAP.get(
        rule_id, (rule_id, "MEDIUM", "context_dependent"))

    return {
        "id": bid,
        "severity": severity,
        "chain_role": chain_role,
        "description": message.strip().split("\n")[0][:200] if message else rule_id,
        "source": f"{rel_path}:{start_line}",
        "layer": "code",
        "evidence": code,
        "detector": "semgrep",
        "semgrep_rule": rule_id,
    }


def _convert_yara_finding(finding: Dict) -> Dict:
    """Convert a YARA finding into a SkillGuard behavior dict."""
    return {
        "id": f"yara_{finding['rule']}",
        "severity": "HIGH",
        "chain_role": "context_dependent",
        "description": finding.get("message", finding["rule"]),
        "source": f"{finding['file']}:{finding.get('line', 0)}",
        "layer": "code",
        "evidence": finding.get("code", "")[:300],
        "detector": "yara",
    }


def analyze_with_semgrep(
    skill_path: str,
    file_extensions: Set[str],
    files_scanned: List[str],
) -> List[Dict]:
    """
    Run Semgrep (and optionally YARA) analysis on a skill directory.

    Args:
        skill_path:       absolute path to the skill directory
        file_extensions:  set of file extensions found (e.g. {".py", ".js"})
        files_scanned:    list of relative file paths (used for YARA)

    Returns:
        List of behavior dicts in the standard SkillGuard schema.
    """
    if not _check_semgrep():
        logger.warning("semgrep CLI not available, skipping Semgrep analysis")
        return []

    rule_paths = _get_applicable_rules(file_extensions)
    if not rule_paths:
        logger.info("No applicable Semgrep rules for detected file types")
        return []

    logger.info(
        f"Running Semgrep with {len(rule_paths)} rules on {skill_path}")

    # Semgrep scan
    raw_findings = _run_semgrep(skill_path, rule_paths)
    behaviors = []
    seen_keys = set()

    for finding in raw_findings:
        behavior = _convert_semgrep_finding(finding, skill_path)
        key = (behavior["id"], behavior["source"])
        if key not in seen_keys:
            seen_keys.add(key)
            behaviors.append(behavior)

    # YARA scan
    yara_findings = _run_yara(skill_path, files_scanned)
    for finding in yara_findings:
        behavior = _convert_yara_finding(finding)
        key = (behavior["id"], behavior["source"])
        if key not in seen_keys:
            seen_keys.add(key)
            behaviors.append(behavior)

    logger.info(f"Semgrep+YARA: {len(behaviors)} behaviors detected")
    return behaviors
