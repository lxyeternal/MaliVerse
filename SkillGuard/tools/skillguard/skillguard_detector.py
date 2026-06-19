# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : skillguard_detector.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Main entry point for two-stage skill security detection pipeline
"""

import argparse
import json
import logging
import time
import sys
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT.parent))

from skillguard.behavior_extractor import extract_all
from skillguard.intent_analyzer import IntentAnalyzer
from utils.llm_client import LLMClient

logger = logging.getLogger("skillguard.detector")

SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 18,
    "MEDIUM": 8,
    "LOW": 3,
}


def compute_static_score(behaviors: List[Dict]) -> int:
    """
    Compute risk score from static analysis alone (Stage 1).

    Scoring logic:
      - always_suspicious: full severity weight
      - context_dependent: half weight
      - chain_node: 1/3 weight
      - indicator: 1/4 weight
    """
    score = 0

    for b in behaviors:
        severity = b.get("severity")
        chain_role = b.get("chain_role")
        if not severity or not chain_role:
            continue

        weight = SEVERITY_WEIGHTS.get(severity, 3)

        if chain_role == "always_suspicious":
            score += weight
        elif chain_role == "context_dependent":
            score += weight // 2
        elif chain_role == "chain_node":
            score += weight // 3
        elif chain_role == "indicator":
            score += weight // 4

    return min(100, score)


def compute_final_score(static_score: int, llm_result: Optional[Dict]) -> int:
    """
    Combine static score with LLM intent deviation analysis.

    LLM benign    -> reduce score (behaviors are justified)
    LLM malicious -> take higher score (double evidence)
    LLM suspicious -> average (uncertain)
    """
    if llm_result is None:
        return static_score

    llm_score = llm_result.get("intent_deviation_score", 50)
    verdict = llm_result.get("overall_verdict", "suspicious")

    if verdict == "benign":
        return max(0, min(static_score, llm_score))
    elif verdict == "malicious":
        return min(100, max(static_score, llm_score))
    else:
        return min(100, (static_score + llm_score) // 2)


def score_to_risk_level(score: int) -> str:
    if score >= 70:
        return "CRITICAL"
    elif score >= 45:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    elif score > 0:
        return "LOW"
    return "SAFE"


class SkillGuardDetector:
    """
    Two-stage skill security detector.

    Stage 1: Behavior extraction (AST + static preprocessing)
    Stage 2: LLM consistency verification (when LLM is available)
    """

    def __init__(self, llm_client: LLMClient = None, use_llm: bool = True):
        self.use_llm = use_llm
        self.llm_client = None
        self.intent_analyzer = None

        if use_llm:
            if llm_client is None:
                try:
                    llm_client = LLMClient()
                except Exception as e:
                    logger.warning(f"Failed to init LLMClient: {e}. "
                                   f"Running static-only.")
                    self.use_llm = False

            if self.use_llm:
                self.llm_client = llm_client
                # Init knowledge retriever
                knowledge_retriever = None
                try:
                    from skillguard.knowledge_retriever import KnowledgeRetriever
                    knowledge_retriever = KnowledgeRetriever(llm_client)
                except Exception as e:
                    logger.warning(f"Knowledge retriever init failed: {e}. "
                                   f"Stage 2 will run without knowledge base.")
                self.intent_analyzer = IntentAnalyzer(
                    llm_client, knowledge_retriever=knowledge_retriever)

    def detect(self, skill_path: str) -> Dict:
        """
        Run full detection pipeline on a skill directory.

        Args:
            skill_path: Path to skill project directory

        Returns:
            JSON-serializable result dict with risk assessment,
            behaviors, scores, and optional LLM analysis.

        Example:
            >>> detector = SkillGuardDetector(use_llm=False)
            >>> result = detector.detect("/path/to/skill")
            >>> result["risk_level"]
            "HIGH"
            >>> result["risk_score"]
            55
        """
        start_time = time.time()
        path = Path(skill_path)

        if not path.exists():
            return self._error_result(
                f"Path does not exist: {skill_path}",
                time.time() - start_time)

        # Stage 1: Behavior extraction
        logger.info(f"Stage 1: Extracting behaviors from {skill_path}")

        extraction = extract_all(
            skill_path,
            llm_client=self.llm_client if self.use_llm else None)

        if "error" in extraction:
            return self._error_result(
                extraction["error"], time.time() - start_time)

        intent = extraction["intent"]
        behaviors = extraction["behaviors"]
        proven_flows = extraction.get("proven_data_flows", [])
        capability_summary = extraction.get("capability_summary", {})

        static_score = compute_static_score(behaviors)

        logger.info(
            f"Stage 1 complete: {len(behaviors)} behaviors, "
            f"{len(proven_flows)} proven flows, "
            f"static_score={static_score}")

        # Stage 2: LLM consistency verification
        # Enter Stage 2 if there are behaviors OR skill_md_body
        # (pure-text social engineering can exist without code behaviors)
        llm_result = None
        has_content = behaviors or extraction.get("skill_md_body", "")

        if self.use_llm and has_content:
            logger.info(
                f"Stage 2: LLM consistency verification "
                f"({len(behaviors)} behaviors)")
            llm_result = self.intent_analyzer.analyze(extraction)
            logger.info(
                f"Stage 2 complete: verdict="
                f"{llm_result.get('overall_verdict')}, "
                f"deviation={llm_result.get('intent_deviation_score')}")
        elif self.use_llm:
            logger.info("Stage 2 skipped: no content to verify")
        else:
            logger.info("Stage 2 skipped: LLM disabled")

        # Final scoring
        final_score = compute_final_score(static_score, llm_result)
        risk_level = score_to_risk_level(final_score)
        is_safe = final_score == 0

        execution_time = round(time.time() - start_time, 3)

        summary = self._build_summary(
            intent, behaviors, proven_flows,
            static_score, llm_result, final_score, risk_level)

        return {
            "is_safe": is_safe,
            "risk_level": risk_level,
            "risk_score": final_score,
            "intent": {
                "name": intent.get("name", ""),
                "description": intent.get("description", ""),
                "declared_purpose": intent.get("declared_purpose", ""),
                "domain": intent.get("domain", ""),
            },
            "behaviors": behaviors,
            "capability_summary": capability_summary,
            "proven_data_flows": proven_flows,
            "entities": extraction.get("entities", {}),
            "structural_anomalies": extraction.get("structural_anomalies", []),
            "static_score": static_score,
            "llm_result": llm_result,
            "final_score": final_score,
            "summary": summary,
            "execution_time": execution_time,
            "files_scanned": extraction.get("files_scanned", []),
            "skill_md_found": extraction.get("skill_md_found", False),
        }

    @staticmethod
    def _build_summary(intent, behaviors, proven_flows,
                       static_score, llm_result, final_score, risk_level):
        parts = [f"Skill: {intent.get('name', 'unknown')}"]
        parts.append(f"Risk: {risk_level} (score={final_score})")

        sev_counts = {}
        for b in behaviors:
            sev = b.get("severity")
            if sev:
                sev_counts[sev] = sev_counts.get(sev, 0) + 1

        if sev_counts:
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            sev_str = ", ".join(
                f"{k}:{v}" for k, v in
                sorted(sev_counts.items(),
                       key=lambda x: order.index(x[0])
                       if x[0] in order else 99))
            parts.append(f"Behaviors: {sev_str}")

        if proven_flows:
            parts.append(f"Proven flows: {len(proven_flows)}")

        if llm_result:
            verdict = llm_result.get("overall_verdict", "unknown")
            parts.append(f"LLM: {verdict}")
            llm_summary = llm_result.get("summary", "")
            if llm_summary:
                parts.append(llm_summary[:120])

        return " | ".join(parts)

    @staticmethod
    def _error_result(message: str, execution_time: float) -> Dict:
        return {
            "is_safe": False,
            "risk_level": "CRITICAL",
            "risk_score": 100,
            "intent": {"name": "", "description": "",
                       "declared_purpose": "", "domain": ""},
            "behaviors": [],
            "capability_summary": {},
            "proven_data_flows": [],
            "entities": {},
            "structural_anomalies": [],
            "static_score": 0,
            "llm_result": None,
            "final_score": 100,
            "summary": f"Error: {message}",
            "execution_time": round(execution_time, 3),
            "files_scanned": [],
            "skill_md_found": False,
            "error": message,
        }


def print_report(result: Dict):
    """Pretty-print detection result to console."""
    print(f"\n{'=' * 70}")
    print(f"  SkillGuard Detection Report")
    print(f"{'=' * 70}")
    print(f"  Skill:          {result['intent']['name'] or 'unknown'}")
    print(f"  Risk Level:     {result['risk_level']}")
    print(f"  Risk Score:     {result['risk_score']}/100")
    print(f"  Static Score:   {result['static_score']}/100")
    print(f"  Is Safe:        {result['is_safe']}")
    print(f"  Execution Time: {result['execution_time']}s")
    print(f"  Files Scanned:  {', '.join(result.get('files_scanned', []))}")

    cap = result.get("capability_summary", {})
    if cap:
        print(f"\n  --- Capability Summary ---")
        for category, items in cap.items():
            if category in ("WORKFLOW", "FORMATTING", "OTHER"):
                continue
            print(f"    {category}: {len(items)}")

    behaviors = result.get("behaviors", [])
    if behaviors:
        print(f"\n  --- Behaviors ({len(behaviors)}) ---")
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            sev_behaviors = [b for b in behaviors
                            if b.get("severity") == severity]
            if sev_behaviors:
                print(f"\n  [{severity}]")
                for b in sev_behaviors:
                    bid = b.get("id") or b.get("type", "?")
                    role = b.get("chain_role", "")
                    role_tag = f" [{role}]" if role else ""
                    print(f"    {bid} ({b.get('source', '?')}){role_tag}")
                    print(f"      {b.get('description', '')}")
                    print(f"      Evidence: {b.get('evidence', '')[:100]}")

        instr = [b for b in behaviors
                 if b.get("layer") == "instruction" and not b.get("severity")]
        if instr:
            print(f"\n  [INSTRUCTION DIRECTIVES]")
            for b in instr:
                print(f"    {b.get('type', '?')} ({b.get('source', '?')})")
                print(f"      {b.get('description', '')}")

    flows = result.get("proven_data_flows", [])
    if flows:
        print(f"\n  --- Proven Data Flows ({len(flows)}) ---")
        for f in flows:
            print(f"    [{f.get('severity', '?')}] {f.get('description', '')}")
            print(f"      {f.get('evidence', '')[:100]}")

    entities = result.get("entities", {})
    if any(entities.get(k) for k in ("urls", "domains", "ips")):
        print(f"\n  --- Entities ---")
        if entities.get("urls"):
            print(f"    URLs: {', '.join(entities['urls'][:5])}")
        if entities.get("domains"):
            print(f"    Domains: {', '.join(entities['domains'])}")
        if entities.get("ips"):
            print(f"    IPs: {', '.join(entities['ips'])}")

    anomalies = result.get("structural_anomalies", [])
    if anomalies:
        print(f"\n  --- Structural Anomalies ({len(anomalies)}) ---")
        for a in anomalies:
            print(f"    [{a.get('type', '?')}] {a.get('description', '')}")

    llm = result.get("llm_result")
    if llm:
        print(f"\n  --- LLM Consistency Verification ---")
        print(f"    Verdict:     {llm.get('overall_verdict')}")
        print(f"    Deviation:   {llm.get('intent_deviation_score')}")
        print(f"    Summary:     {llm.get('summary', '')[:200]}")

        analysis = llm.get("analysis", {})
        verdicts = analysis.get("behavior_verdicts", [])
        if verdicts:
            print(f"\n    Behavior Verdicts:")
            for v in verdicts:
                icon = "X" if v.get("verdict") == "unjustified" else "O"
                print(f"      [{icon}] {v.get('behavior_id', '?')} "
                      f"-> {v.get('verdict', '?')} "
                      f"({v.get('severity', '?')})")
                reasoning = v.get("reasoning", "")
                if reasoning:
                    print(f"          {reasoning[:100]}")

        patterns = analysis.get("attack_patterns", [])
        if patterns:
            print(f"\n    Attack Patterns Identified:")
            for p in patterns:
                cross = " [CROSS-LAYER]" if p.get("cross_layer") else ""
                print(f"      [{p.get('severity', '?')}] "
                      f"{p.get('pattern_name', '?')}{cross}")
                print(f"        {p.get('description', '')}")
                involved = p.get("involved_behaviors", [])
                if involved:
                    print(f"        Involves: {', '.join(involved[:5])}")

    print(f"\n{'=' * 70}")
    print(f"  {result.get('summary', '')}")
    print(f"{'=' * 70}\n")


def main():
    parser = argparse.ArgumentParser(description="SkillGuard Detector")
    parser.add_argument("skill_path", help="Path to skill project directory")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable LLM (static-only mode)")
    parser.add_argument("-o", "--output", help="Save result to JSON file")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable verbose logging")
    args = parser.parse_args()

    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s")

    detector = SkillGuardDetector(use_llm=not args.no_llm)
    result = detector.detect(args.skill_path)

    print_report(result)

    if args.output:
        output_data = json.loads(
            json.dumps(result, default=str, ensure_ascii=False))
        Path(args.output).write_text(
            json.dumps(output_data, indent=2, ensure_ascii=False),
            encoding="utf-8")
        print(f"Result saved to: {args.output}")

    sys.exit(0 if result["is_safe"] else 1)


if __name__ == "__main__":
    main()
