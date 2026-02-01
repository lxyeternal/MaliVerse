"""
SkillGuard Scanner - Unified entry point for skill security analysis.

Combines two detection lines:
  A. Prompt Injection Scanner (LLM-based, for SKILL.md)
  B. Malicious Code Scanner (Semgrep + YARA, for scripts/)

Returns a unified result compatible with SkillGuard's detection framework.
"""

import json
import logging
from typing import Dict, Optional

from .prompt_injection_scanner import PromptInjectionScanner
from .malicious_code_scanner import MaliciousCodeScanner

logger = logging.getLogger("skillguard.scanner")


class SkillGuardScanner:
    """
    Unified skill security scanner.

    Runs both detection lines and merges results into a single report.
    """

    def __init__(self, llm_agent=None):
        """
        Args:
            llm_agent: LLMAgent instance for prompt injection detection.
                       If None, only malicious code scanning will run.
        """
        self.prompt_scanner = PromptInjectionScanner(llm_agent=llm_agent)
        self.code_scanner = MaliciousCodeScanner()

    def scan(self, skill_path: str) -> Dict:
        """
        Run full security scan on a skill directory.

        Args:
            skill_path: Path to the downloaded skill directory

        Returns:
            Dict with unified results:
            {
                "is_safe": bool,
                "risk_level": "SAFE"|"LOW"|"MEDIUM"|"HIGH"|"CRITICAL",
                "risk_score": 0-100,
                "prompt_injection": { ... },   # Line A results
                "malicious_code": { ... },     # Line B results
                "findings_count": int,
                "summary": str,
            }
        """
        logger.info(f"Starting SkillGuard scan on {skill_path}")

        # Line A: Prompt injection detection
        prompt_result = {"is_safe": True, "risk_level": "SAFE", "risk_score": 0,
                         "findings": [], "files_scanned": [], "summary": "Skipped (no LLM agent)"}
        if self.prompt_scanner.llm_agent is not None:
            try:
                prompt_result = self.prompt_scanner.scan(skill_path)
                logger.info(
                    f"Prompt scan: risk_level={prompt_result['risk_level']}, "
                    f"findings={len(prompt_result.get('findings', []))}"
                )
            except Exception as e:
                logger.error(f"Prompt injection scan failed: {e}")
                prompt_result = {
                    "is_safe": False, "risk_level": "CRITICAL", "risk_score": 100,
                    "findings": [], "files_scanned": [],
                    "summary": f"Scan error: {e}", "error": str(e),
                }

        # Line B: Malicious code detection
        try:
            code_result = self.code_scanner.scan(skill_path)
            logger.info(
                f"Code scan: risk_level={code_result['risk_level']}, "
                f"findings={len(code_result.get('findings', []))}"
            )
        except Exception as e:
            logger.error(f"Malicious code scan failed: {e}")
            code_result = {
                "is_safe": False, "risk_level": "CRITICAL", "risk_score": 100,
                "findings": [], "files_scanned": [],
                "summary": f"Scan error: {e}", "error": str(e),
            }

        # Merge results
        merged = self._merge_results(prompt_result, code_result)
        logger.info(
            f"SkillGuard scan complete: is_safe={merged['is_safe']}, "
            f"risk_level={merged['risk_level']}, findings={merged['findings_count']}"
        )
        return merged

    @staticmethod
    def _merge_results(prompt_result: Dict, code_result: Dict) -> Dict:
        """Merge results from both detection lines."""
        risk_order = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        prompt_level = prompt_result.get("risk_level", "SAFE")
        code_level = code_result.get("risk_level", "SAFE")

        # Worst risk level wins
        if risk_order.get(prompt_level, 0) >= risk_order.get(code_level, 0):
            overall_level = prompt_level
        else:
            overall_level = code_level

        # Max risk score
        overall_score = max(
            prompt_result.get("risk_score", 0),
            code_result.get("risk_score", 0),
        )

        # Either unsafe → overall unsafe
        is_safe = prompt_result.get("is_safe", True) and code_result.get("is_safe", True)

        prompt_findings = len(prompt_result.get("findings", []))
        code_findings = len(code_result.get("findings", []))
        total_findings = prompt_findings + code_findings

        summary_parts = []
        if prompt_findings > 0:
            summary_parts.append(f"prompt_injection: {prompt_findings} issues")
        if code_findings > 0:
            summary_parts.append(f"malicious_code: {code_findings} issues")
        if not summary_parts:
            summary_parts.append("No issues found")

        return {
            "is_safe": is_safe,
            "risk_level": overall_level,
            "risk_score": overall_score,
            "prompt_injection": prompt_result,
            "malicious_code": code_result,
            "findings_count": total_findings,
            "summary": "; ".join(summary_parts),
        }
