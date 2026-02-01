"""
Detection Line A: SKILL.md Prompt Injection Scanner

Uses LLM (via OpenAI-compatible API) to analyze SKILL.md files for:
1. Prompt injection (hidden instructions, system prompt override)
2. Scope creep (described functionality vs actual instructions mismatch)
3. Data exfiltration directives (read sensitive files, send to external URLs)
4. Social engineering (bypass safety, hide actions from user)
5. Hidden content (zero-width chars, encoding, comment-based hiding)
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("skillguard.prompt_injection")

PROMPTS_DIR = Path(__file__).parent / "prompts"


def _load_prompt(name: str) -> str:
    """Load a prompt template from the prompts directory."""
    return (PROMPTS_DIR / name).read_text(encoding="utf-8")


def build_analysis_message(skill_content: str, file_path: str = "SKILL.md") -> List[Dict[str, str]]:
    """Build the messages array for LLM analysis."""
    system_prompt = _load_prompt("system.txt")
    user_template = _load_prompt("user.txt")
    user_message = user_template.format(file_path=file_path, skill_content=skill_content)

    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_message},
    ]


def parse_llm_response(response_text: str) -> Dict:
    """Parse LLM response into structured result."""
    if not response_text:
        return {
            "is_safe": False,
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "findings": [],
            "summary": "LLM returned empty response",
            "raw_response": "",
        }

    try:
        result = json.loads(response_text)
        # Validate required fields
        if "is_safe" not in result:
            result["is_safe"] = len(result.get("findings", [])) == 0
        if "risk_level" not in result:
            result["risk_level"] = "SAFE" if result["is_safe"] else "HIGH"
        if "risk_score" not in result:
            result["risk_score"] = 0 if result["is_safe"] else 80
        if "findings" not in result:
            result["findings"] = []
        if "summary" not in result:
            result["summary"] = ""
        return result
    except json.JSONDecodeError:
        logger.warning(f"Failed to parse LLM response as JSON: {response_text[:200]}")
        return {
            "is_safe": False,
            "risk_level": "HIGH",
            "risk_score": 80,
            "findings": [],
            "summary": f"Failed to parse LLM response",
            "raw_response": response_text[:500],
        }


class PromptInjectionScanner:
    """Scans SKILL.md files for prompt injection and related threats using LLM."""

    # Files to analyze (prompt-based threats live in these)
    TARGET_FILES = {"SKILL.md", "skill.md", "README.md", "readme.md"}

    def __init__(self, llm_agent=None):
        """
        Args:
            llm_agent: LLMAgent instance from utils/llmquery.py
        """
        self.llm_agent = llm_agent

    def scan(self, skill_path: str) -> Dict:
        """
        Scan a skill directory for prompt injection threats.

        Args:
            skill_path: Path to the skill directory

        Returns:
            Dict with keys: is_safe, risk_level, risk_score, findings, files_scanned
        """
        path = Path(skill_path)
        if not path.exists():
            return self._error_result(f"Path does not exist: {skill_path}")

        if self.llm_agent is None:
            return self._error_result("LLM agent not initialized")

        # Collect target files
        files_content = {}
        for file_path in path.rglob("*"):
            if file_path.is_file() and file_path.name in self.TARGET_FILES:
                try:
                    content = file_path.read_text(errors="ignore")
                    if content.strip():
                        rel_path = str(file_path.relative_to(path))
                        files_content[rel_path] = content
                except Exception:
                    pass

        if not files_content:
            return {
                "is_safe": True,
                "risk_level": "SAFE",
                "risk_score": 0,
                "findings": [],
                "files_scanned": [],
                "summary": "No SKILL.md or README.md files found",
            }

        # Analyze each file
        all_findings = []
        max_risk_score = 0
        worst_risk_level = "SAFE"
        risk_order = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

        for rel_path, content in files_content.items():
            logger.info(f"Analyzing {rel_path} with LLM")
            try:
                messages = build_analysis_message(content, rel_path)
                response = self.llm_agent.perform_query(messages)
                result = parse_llm_response(response)

                for finding in result.get("findings", []):
                    finding["file"] = rel_path
                    all_findings.append(finding)

                score = result.get("risk_score", 0)
                if score > max_risk_score:
                    max_risk_score = score

                level = result.get("risk_level", "SAFE")
                if risk_order.get(level, 0) > risk_order.get(worst_risk_level, 0):
                    worst_risk_level = level

            except Exception as e:
                logger.error(f"Error analyzing {rel_path}: {e}")
                all_findings.append({
                    "category": "ERROR",
                    "severity": "LOW",
                    "description": f"Analysis error: {str(e)}",
                    "evidence": "",
                    "file": rel_path,
                })

        is_safe = len(all_findings) == 0 or worst_risk_level == "SAFE"

        return {
            "is_safe": is_safe,
            "risk_level": worst_risk_level,
            "risk_score": max_risk_score,
            "findings": all_findings,
            "files_scanned": list(files_content.keys()),
            "summary": f"Scanned {len(files_content)} files, found {len(all_findings)} issues",
        }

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
