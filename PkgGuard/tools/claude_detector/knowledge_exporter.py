"""
Knowledge Exporter: Convert PKL knowledge base to JSON files for Claude Agent's Long-term Memory

Exports:
  - pattern_catalog.json: All 304 patterns with text descriptions
  - representative_cases.json: 2-3 typical cases per pattern (benign + malware)
  - subsequence_index.json: pattern_to_pattern_ids mapping for pattern_match.py

Usage:
  python knowledge_exporter.py
"""

import json
import pickle
import sys
from pathlib import Path
from typing import Dict, List, Any

# Add PyGuard root to path
PYGUARD_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(PYGUARD_ROOT))

from rag.knowledge_builder import PatternKnowledge, CaseKnowledge, PromptManager

# Pickle compatibility
sys.modules['__main__'].PatternKnowledge = PatternKnowledge
sys.modules['__main__'].CaseKnowledge = CaseKnowledge
sys.modules['__main__'].PromptManager = PromptManager

KB_DIR = PYGUARD_ROOT / "rag" / "database" / "rag_knowledge_base"
OUTPUT_DIR = Path(__file__).parent / "knowledge"


def load_pkl_data():
    """Load all pickle files from the RAG knowledge base"""
    print(f"Loading knowledge base from {KB_DIR}")

    with open(KB_DIR / "pattern_knowledge.pkl", "rb") as f:
        pattern_knowledge: Dict[int, PatternKnowledge] = pickle.load(f)

    with open(KB_DIR / "case_knowledge.pkl", "rb") as f:
        case_knowledge: Dict[int, CaseKnowledge] = pickle.load(f)

    with open(KB_DIR / "embeddings_and_mappings.pkl", "rb") as f:
        data = pickle.load(f)
        pattern_to_cases = data["pattern_to_cases"]
        pattern_to_pattern_ids = data.get("pattern_to_pattern_ids", {})

    print(f"Loaded {len(pattern_knowledge)} patterns, {len(case_knowledge)} cases")
    print(f"Subsequence mappings: {len(pattern_to_pattern_ids)} unique subsequences")

    return pattern_knowledge, case_knowledge, pattern_to_cases, pattern_to_pattern_ids


def export_pattern_catalog(pattern_knowledge: Dict[int, PatternKnowledge]) -> None:
    """Export pattern_catalog.json: all patterns with text descriptions"""
    catalog = {}
    for pid, pk in pattern_knowledge.items():
        catalog[str(pid)] = {
            "pattern_id": pk.pattern_id,
            "pattern": pk.pattern,
            "pattern_type": pk.pattern_type,
            "support": pk.support,
            "semantic_summary": pk.semantic_summary,
            "security_assessment": pk.security_assessment,
            "typical_scenarios": pk.typical_scenarios,
            "benign_characteristics": pk.benign_characteristics,
            "malware_characteristics": pk.malware_characteristics,
            "distinction_rules": pk.distinction_rules,
            "context_indicators": pk.context_indicators,
        }

    output_path = OUTPUT_DIR / "pattern_catalog.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
    print(f"Exported pattern_catalog.json: {len(catalog)} patterns ({output_path.stat().st_size / 1024:.1f} KB)")


def export_representative_cases(
    pattern_knowledge: Dict[int, PatternKnowledge],
    case_knowledge: Dict[int, CaseKnowledge],
    pattern_to_cases: Dict[int, Dict[str, List[int]]],
) -> None:
    """Export representative_cases.json: 2-3 typical cases per pattern"""
    cases_by_pattern = {}

    for pid in pattern_knowledge:
        if pid not in pattern_to_cases:
            continue

        benign_ids = pattern_to_cases[pid].get("benign", [])
        malware_ids = pattern_to_cases[pid].get("malware", [])

        selected_cases = []

        # Pick up to 2 benign and 2 malware cases
        for cid in benign_ids[:2]:
            if cid in case_knowledge:
                ck = case_knowledge[cid]
                action_seq = [
                    api.get("id", "") for api in ck.case_action_sequence if api.get("id")
                ]
                selected_cases.append({
                    "case_id": ck.sequence_id,
                    "filename": ck.filename,
                    "label": ck.label,
                    "case_summary": ck.case_summary,
                    "key_behaviors": ck.key_behaviors,
                    "risk_indicators": ck.risk_indicators,
                    "action_sequence": action_seq,
                    "code_snippet": ck.code_context[:2000],
                })

        for cid in malware_ids[:2]:
            if cid in case_knowledge:
                ck = case_knowledge[cid]
                action_seq = [
                    api.get("id", "") for api in ck.case_action_sequence if api.get("id")
                ]
                selected_cases.append({
                    "case_id": ck.sequence_id,
                    "filename": ck.filename,
                    "label": ck.label,
                    "case_summary": ck.case_summary,
                    "key_behaviors": ck.key_behaviors,
                    "risk_indicators": ck.risk_indicators,
                    "action_sequence": action_seq,
                    "code_snippet": ck.code_context[:2000],
                })

        if selected_cases:
            cases_by_pattern[str(pid)] = selected_cases

    output_path = OUTPUT_DIR / "representative_cases.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(cases_by_pattern, f, indent=2, ensure_ascii=False)
    print(
        f"Exported representative_cases.json: {len(cases_by_pattern)} patterns with cases "
        f"({output_path.stat().st_size / 1024:.1f} KB)"
    )


def export_subsequence_index(
    pattern_to_pattern_ids: Dict,
) -> None:
    """Export subsequence_index.json: pattern subsequence -> pattern IDs mapping"""
    # Convert tuple keys to JSON-serializable string keys
    index = {}
    for subseq_tuple, pattern_ids in pattern_to_pattern_ids.items():
        key = json.dumps(list(subseq_tuple))  # e.g. '["READ_ENV_VAR", "HTTP_POST"]'
        index[key] = pattern_ids

    output_path = OUTPUT_DIR / "subsequence_index.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(index, f, indent=2, ensure_ascii=False)
    print(
        f"Exported subsequence_index.json: {len(index)} subsequences "
        f"({output_path.stat().st_size / 1024:.1f} KB)"
    )


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    pattern_knowledge, case_knowledge, pattern_to_cases, pattern_to_pattern_ids = load_pkl_data()

    export_pattern_catalog(pattern_knowledge)
    export_representative_cases(pattern_knowledge, case_knowledge, pattern_to_cases)
    export_subsequence_index(pattern_to_pattern_ids)

    print("\nAll knowledge files exported successfully.")
    print(f"Output directory: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
