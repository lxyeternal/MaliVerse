# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : intent_analyzer.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: LLM-based consistency verification comparing declared intent against actual behaviors
"""

import json
import logging
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
# Utils lives one level above Codes/
sys.path.insert(0, str(PROJECT_ROOT.parent))

from Utils.llm_client import LLMClient

logger = logging.getLogger("skillguard.intent_analyzer")

PROMPT_DIR = Path(__file__).parent / "prompts"


def _load_prompt(filename: str) -> str:
    with open(PROMPT_DIR / filename, "r", encoding="utf-8") as f:
        return f.read()


class IntentAnalyzer:
    """
    Uses LLM to compare declared intent vs actual behaviors.

    Only called when Stage 1 static score exceeds threshold.
    Performs causal reasoning and cross-layer attack pattern detection.
    """

    def __init__(self, llm_client: LLMClient = None, knowledge_retriever=None):
        if llm_client is None:
            self.llm_client = LLMClient()
        else:
            self.llm_client = llm_client
        self.knowledge_retriever = knowledge_retriever

    def analyze(self, extraction: Dict) -> Dict:
        """
        Use LLM to judge whether behaviors are justified by declared intent.

        Args:
            extraction: Full output from behavior_extractor.extract_all()

        Returns:
            LLM's structured analysis result containing overall_verdict,
            intent_deviation_score, analysis details, and summary.

        Example:
            >>> analyzer = IntentAnalyzer(llm_client)
            >>> result = analyzer.analyze(extraction_output)
            >>> result["overall_verdict"]
            "malicious"
            >>> result["intent_deviation_score"]
            85
        """
        intent = extraction.get("intent", {})
        behaviors = extraction.get("behaviors", [])
        capability_summary = extraction.get("capability_summary", {})
        proven_flows = extraction.get("proven_data_flows", [])
        entities = extraction.get("entities", {})
        skill_md_body = extraction.get("skill_md_body", "")

        if not behaviors and not skill_md_body:
            return self._empty_result(intent)

        capability_text = self._format_capability_summary(capability_summary)
        behaviors_text = self._format_behaviors(behaviors)
        flows_text = self._format_proven_flows(proven_flows)
        entities_text = self._format_entities(entities)

        # Truncate SKILL.md body to avoid token overflow
        skill_md_text = skill_md_body[:4000] if skill_md_body else "Not available."

        expected_caps = intent.get("expected_capabilities", [])

        # Retrieve relevant attack knowledge
        knowledge_text = "No knowledge base available."
        if self.knowledge_retriever:
            try:
                knowledge_text = self.knowledge_retriever.retrieve_formatted(
                    extraction, top_k=5)
                logger.info(f"Retrieved knowledge for Stage 2 analysis")
            except Exception as e:
                logger.warning(f"Knowledge retrieval failed: {e}")

        system_prompt = _load_prompt("consistency_verification_system.txt")
        user_template = _load_prompt("consistency_verification_user.txt")

        user_prompt = user_template.format(
            name=intent.get("name", "unknown"),
            description=intent.get("description", "No description"),
            declared_purpose=intent.get("declared_purpose", "Not specified"),
            expected_capabilities=", ".join(expected_caps) if expected_caps else "none specified",
            domain=intent.get("domain", "unknown"),
            capability_summary_text=capability_text or "No capabilities detected.",
            behaviors_text=behaviors_text or "No behaviors found.",
            proven_flows_text=flows_text or "None.",
            entities_text=entities_text or "None.",
            skill_md_text=skill_md_text,
            knowledge_text=knowledge_text,
        )

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        logger.info(f"Stage 2: sending {len(behaviors)} behaviors to LLM "
                     f"for intent deviation analysis")

        try:
            response = self.llm_client.perform_query(messages)
            result = self._parse_response(response)
            return result
        except Exception as e:
            logger.error(f"LLM intent analysis failed: {e}")
            return self._fallback_result(str(e))

    @staticmethod
    def _format_capability_summary(cap_summary: Dict) -> str:
        if not cap_summary:
            return ""

        lines = []
        for category, items in cap_summary.items():
            if category in ("WORKFLOW", "FORMATTING", "OTHER"):
                continue
            sources = [f"{it['id']} @ {it['source']} ({it['layer']})"
                       for it in items[:5]]
            extra = f" (+{len(items)-5} more)" if len(items) > 5 else ""
            lines.append(
                f"- {category} ({len(items)}): "
                f"{'; '.join(sources)}{extra}")
        return "\n".join(lines) if lines else ""

    @staticmethod
    def _format_behaviors(behaviors: List[Dict]) -> str:
        """Format behaviors for LLM, filtering out noise.

        Only include behaviors that are worth LLM attention:
        - severity >= MEDIUM, or
        - chain_role in (always_suspicious, context_dependent), or
        - layer is instruction (semantic behaviors from LLM extraction)
        Skip: LOW/indicator-only items, workflow, output_formatting.
        """
        notable = []
        for b in behaviors:
            btype = b.get("type", "")
            if btype in ("workflow", "output_formatting"):
                continue
            severity = b.get("severity", "")
            chain_role = b.get("chain_role", "")
            layer = b.get("layer", "")
            # Keep if severity is meaningful
            if severity in ("CRITICAL", "HIGH", "MEDIUM"):
                notable.append(b)
            # Keep if chain_role indicates real risk
            elif chain_role in ("always_suspicious", "context_dependent"):
                notable.append(b)
            # Keep instruction-layer behaviors (semantic extraction)
            elif layer == "instruction":
                notable.append(b)
            # Skip LOW/indicator/structural noise

        if not notable:
            return ""

        lines = []
        for i, b in enumerate(notable, 1):
            bid = b.get("id") or b.get("type", "unknown")
            severity = b.get("severity", "")
            sev_tag = f"[{severity}] " if severity else ""
            layer = b.get("layer", "")
            source = b.get("source", "")
            desc = b.get("description", "")
            evidence = b.get("evidence", "")[:120]

            lines.append(
                f"{i}. {sev_tag}{bid} ({source}, layer={layer})\n"
                f"   {desc}\n"
                f"   Evidence: {evidence}")
        return "\n".join(lines)

    @staticmethod
    def _format_proven_flows(flows: List[Dict]) -> str:
        if not flows:
            return ""

        lines = []
        for f in flows:
            lines.append(
                f"- [{f.get('severity', 'HIGH')}] {f.get('description', '')}\n"
                f"  Evidence: {f.get('evidence', '')[:120]}\n"
                f"  Source: {f.get('source', '')}")
        return "\n".join(lines)

    @staticmethod
    def _format_entities(entities: Dict) -> str:
        parts = []
        urls = entities.get("urls", [])
        if urls:
            parts.append(f"URLs: {', '.join(urls[:10])}")
        domains = entities.get("domains", [])
        if domains:
            parts.append(f"Domains: {', '.join(domains[:10])}")
        ips = entities.get("ips", [])
        if ips:
            parts.append(f"IPs: {', '.join(ips[:10])}")
        paths = entities.get("file_paths", [])
        if paths:
            parts.append(f"File paths: {', '.join(paths[:10])}")
        return "\n".join(parts) if parts else ""

    def _parse_response(self, response_text: str) -> Dict:
        if not response_text:
            return self._fallback_result("Empty LLM response")

        text = response_text.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            lines = [l for l in lines if not l.strip().startswith("```")]
            text = "\n".join(lines)

        try:
            result = json.loads(text)
        except json.JSONDecodeError:
            match = re.search(r"\{.*\}", text, re.DOTALL)
            if match:
                try:
                    result = json.loads(match.group())
                except json.JSONDecodeError:
                    return self._fallback_result(
                        f"JSON parse error: {text[:200]}")
            else:
                return self._fallback_result(
                    f"No JSON in response: {text[:200]}")

        result.setdefault("overall_verdict", "suspicious")
        result.setdefault("intent_deviation_score", 50)
        result.setdefault("summary", "")
        result.setdefault("analysis", {
            "declared_intent_summary": "",
            "behavior_verdicts": [],
            "attack_patterns": [],
        })

        return result

    @staticmethod
    def _empty_result(intent: Dict) -> Dict:
        return {
            "overall_verdict": "benign",
            "intent_deviation_score": 0,
            "analysis": {
                "declared_intent_summary": intent.get("description", ""),
                "behavior_verdicts": [],
                "attack_patterns": [],
            },
            "summary": "No behaviors to analyze.",
        }

    @staticmethod
    def _fallback_result(reason: str) -> Dict:
        return {
            "overall_verdict": "suspicious",
            "intent_deviation_score": 50,
            "analysis": {
                "declared_intent_summary": "",
                "behavior_verdicts": [],
                "attack_patterns": [],
            },
            "summary": f"Analysis error: {reason}",
        }
