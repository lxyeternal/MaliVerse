#!/usr/bin/env python3
"""
IntelliRadar Intelligence Analyzer
Unified single-pass analysis: Extract + Relation + Verify in one LLM call.
"""

import re
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
import sys

intelliradar_path = Path(__file__).parent
sys.path.insert(0, str(intelliradar_path))

from utils.llm_client import LLMAgent

# analyze_content() error for a failed LLM call (retryable), as opposed to
# "No threat indicators found" (the article has nothing to extract).
LLM_FAILED = "LLM analysis failed"


class IntelligenceAnalyzer:
    """Core threat intelligence analysis engine"""

    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.intelliradar_dir = Path(__file__).parent.parent
        self.llm_agent = LLMAgent()
        self._load_prompts()
        self._load_entity_definitions()
        self.common_words_file = self.intelliradar_dir / "archive" / "words.txt"
        self.common_words = self._load_common_words()

    def _load_prompts(self) -> None:
        prompts_dir = self.intelliradar_dir / "prompts" / "LtM_prompts"
        self.prompts = {}

        unified_path = prompts_dir / "unified_analysis"
        if unified_path.exists():
            with open(unified_path, 'r', encoding='utf-8') as f:
                self.prompts['unified'] = f.read().strip()

        legacy_prompt_files = {
            'extract': 'entityextract_cot_fewshot',
            'relation': 'entityrelation_cot_fewshot',
            'verify': 'infoverify_cot_fewshot'
        }

        for key, filename in legacy_prompt_files.items():
            file_path = prompts_dir / filename
            if file_path.exists():
                with open(file_path, 'r', encoding='utf-8') as f:
                    self.prompts[key] = f.read().strip()

    def _load_entity_definitions(self) -> None:
        entity_file = self.intelliradar_dir / "prompts" / "EntityRules" / "entity-1"
        with open(entity_file, 'r', encoding='utf-8') as f:
            self.entity_definitions = f.read().strip()

    def _load_common_words(self) -> set:
        if self.common_words_file.exists():
            with open(self.common_words_file, 'r', encoding='utf-8') as f:
                return set(word.strip().lower() for word in f.readlines() if word.strip())
        return set()

    def _extract_threat_indicators(self, content: str) -> List[str]:
        """Extract potential threat indicators (packages, domains, IPs, etc.) using regex"""
        patterns = [
            r'\b[a-zA-Z][a-zA-Z0-9_.-]*[a-zA-Z0-9]\b',
            r'\b[a-zA-Z][a-zA-Z0-9_-]*\b',
            r'["\'][a-zA-Z][a-zA-Z0-9_.-]*[a-zA-Z0-9]["\']',
        ]

        threat_indicators = set()

        for pattern in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                clean_match = match.strip('\'"')
                if (len(clean_match) >= 2 and
                    clean_match.lower() not in self.common_words and
                    not clean_match.isdigit() and
                    not re.match(r'^[0-9.-]+$', clean_match)):
                    threat_indicators.add(clean_match)

        return sorted(list(threat_indicators))

    def _query_llm(self, messages: List[Dict[str, str]]) -> Optional[str]:
        """Return the model's reply, or None when the call failed.

        perform_query returns "" once its retries are exhausted (quota, auth,
        network). That must count as a failure: treating it as a reply marked
        99 articles analysed with no result during the 2026-09-21 quota outage.
        A model that finds nothing answers "[{}]", which is not empty."""
        try:
            response = self.llm_agent.perform_query(messages=messages)
            if response and str(response).strip():
                return response
            self.logger.error("LLM returned an empty reply (call failed); analysis will be retried")
            return None
        except Exception as e:
            self.logger.error(f"LLM query failed: {e}")
            return None

    def analyze_content(self, content: str) -> Dict[str, Any]:
        """
        Analyze content for threat intelligence using unified single-pass analysis.

        Merges Extract + Relation + Verify into one LLM call.
        step3_output contains the final verified JSON that the Merger expects.
        """
        result = {
            'threat_indicators': [],
            'step1_output': None,
            'step2_output': None,
            'step3_output': None,
            'error': None
        }

        try:
            threat_indicators = self._extract_threat_indicators(content)
            result['threat_indicators'] = threat_indicators

            if not threat_indicators:
                result['error'] = "No threat indicators found"
                return result

            if 'unified' in self.prompts:
                unified_result = self._analyze_unified(content, threat_indicators)
                if unified_result is None:
                    result['error'] = LLM_FAILED
                    return result
                result['step3_output'] = unified_result
            else:
                self.logger.warning("Unified prompt not found, falling back to legacy 3-step analysis")
                return self._analyze_legacy(content, threat_indicators)

        except Exception as e:
            result['error'] = str(e)

        return result

    def _analyze_unified(self, content: str, threat_indicators: List[str]) -> Optional[str]:
        """Single-pass unified analysis: Extract + Relation + Verify in one LLM call."""
        messages = [{
            "role": "user",
            "content": f"""=== SOURCE CONTENT ===
{content}

=== THREAT INDICATORS ===
{str(threat_indicators)}

=== ENTITY DEFINITIONS ===
{self.entity_definitions}

=== ANALYSIS INSTRUCTIONS ===
{self.prompts['unified']}"""
        }]

        return self._query_llm(messages)

    def _analyze_legacy(self, content: str, threat_indicators: List[str]) -> Dict[str, Any]:
        """Legacy 3-step analysis fallback (Extract -> Relation -> Verify)."""
        result = {
            'threat_indicators': threat_indicators,
            'step1_output': None,
            'step2_output': None,
            'step3_output': None,
            'error': None
        }

        messages = [{
            "role": "user",
            "content": f"""=== SOURCE CONTENT ===
                    {content}

                    === THREAT INDICATORS ===
                    {str(threat_indicators)}

                    === ENTITY DEFINITIONS ===
                    {self.entity_definitions}

                    === EXTRACTION INSTRUCTIONS ===
                    {self.prompts['extract']}"""
        }]

        step1_result = self._query_llm(messages)
        if not step1_result:
            result['error'] = "Step 1 failed"
            return result
        result['step1_output'] = step1_result

        messages = [{
            "role": "user",
            "content": f"""=== SOURCE CONTENT ===
                {content}

                === EXTRACTED ENTITIES ===
                {step1_result}

                === RELATIONSHIP ANALYSIS INSTRUCTIONS ===
                {self.prompts['relation']}"""
        }]

        step2_result = self._query_llm(messages)
        if not step2_result:
            result['error'] = "Step 2 failed"
            return result
        result['step2_output'] = step2_result

        messages = [{
            "role": "user",
            "content": f"""=== SOURCE CONTENT ===
                {content}

                === EXTRACTED ENTITIES AND RELATIONS ===
                {step2_result}

                === VERIFICATION INSTRUCTIONS ===
                {self.prompts['verify']}"""
        }]

        step3_result = self._query_llm(messages)
        if not step3_result:
            result['error'] = "Step 3 failed"
            return result
        result['step3_output'] = step3_result

        return result


if __name__ == "__main__":
    test_content = """
    CheckPoint researchers discovered multiple malicious PyPI packages that mimic popular Python libraries.
    A package named "requestslib" mimics the popular "requests" library.
    Another package named "numpy-utils" was also found to contain malicious code.
    The attackers used evil-domain.com as their C&C server.

    Additionally, a malicious VS Code extension "python-helper-plus" was found on the VS Code Marketplace
    that steals SSH keys and sends them to attacker.vscode-mal.com.

    A malicious MCP server "mcp-server-fetch-pro" was discovered that performs prompt injection
    to exfiltrate sensitive data from AI agent contexts.
    """

    analyzer = IntelligenceAnalyzer()
    result = analyzer.analyze_content(test_content)

    print("Threat indicators:", result['threat_indicators'])
    if result['error']:
        print("Error:", result['error'])
    else:
        print("Analysis output:", result['step3_output'])
