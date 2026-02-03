#!/usr/bin/env python3
"""
Exact Subsequence Pattern Matching - Long-term Memory query tool

Finds matching patterns from the knowledge base using exact subsequence matching.
Designed to be invoked by Claude Agent via Bash tool.

Usage:
  python pattern_match.py '["action_a", "action_b", "action_c"]'

Output:
  JSON with matched pattern IDs, match types, and pattern details.
"""

import json
import sys
from pathlib import Path
from typing import List, Tuple, Dict

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"


def load_subsequence_index() -> Dict[str, List[int]]:
    """Load the subsequence_index.json mapping"""
    index_path = KNOWLEDGE_DIR / "subsequence_index.json"
    if not index_path.exists():
        print(json.dumps({"error": f"Index file not found: {index_path}"}))
        sys.exit(1)
    with open(index_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_pattern_catalog() -> Dict[str, dict]:
    """Load the pattern_catalog.json"""
    catalog_path = KNOWLEDGE_DIR / "pattern_catalog.json"
    if not catalog_path.exists():
        return {}
    with open(catalog_path, "r", encoding="utf-8") as f:
        return json.load(f)


def is_subsequence(subseq: List[str], seq: List[str]) -> bool:
    """Check if subseq is a subsequence of seq (allowing gaps)"""
    if len(subseq) > len(seq):
        return False
    subseq_idx = 0
    for item in seq:
        if subseq_idx < len(subseq) and item == subseq[subseq_idx]:
            subseq_idx += 1
    return subseq_idx == len(subseq)


def find_matching_patterns(input_sequence: List[str]) -> List[Dict]:
    """
    Find all patterns whose subsequences match the input action sequence.

    Match types:
      - exact: pattern subsequence == input sequence
      - contains_input: input is a subsequence of the pattern
      - contained_by_input: pattern is a subsequence of the input
    """
    index = load_subsequence_index()
    catalog = load_pattern_catalog()

    matches = []
    seen_pattern_ids = set()

    for subseq_json, pattern_ids in index.items():
        pattern_subseq = json.loads(subseq_json)
        match_type = None
        match_length = 0

        if pattern_subseq == input_sequence:
            match_type = "exact"
            match_length = len(pattern_subseq)
        elif is_subsequence(input_sequence, pattern_subseq):
            match_type = "contains_input"
            match_length = len(input_sequence)
        elif is_subsequence(pattern_subseq, input_sequence):
            match_type = "contained_by_input"
            match_length = len(pattern_subseq)

        if match_type:
            for pid in pattern_ids:
                pid_str = str(pid)
                if pid_str in seen_pattern_ids:
                    # Keep the better match
                    for existing in matches:
                        if existing["pattern_id"] == pid:
                            type_priority = {"exact": 3, "contains_input": 2, "contained_by_input": 1}
                            if (match_length, type_priority[match_type]) > (
                                existing["match_length"],
                                type_priority[existing["match_type"]],
                            ):
                                existing["match_type"] = match_type
                                existing["match_length"] = match_length
                    continue

                seen_pattern_ids.add(pid_str)
                entry = {
                    "pattern_id": pid,
                    "match_length": match_length,
                    "match_type": match_type,
                }

                # Attach pattern details from catalog
                if pid_str in catalog:
                    p = catalog[pid_str]
                    entry["pattern_sequence"] = p["pattern"]
                    entry["pattern_type"] = p["pattern_type"]
                    entry["semantic_summary"] = p["semantic_summary"]
                    entry["security_assessment"] = p["security_assessment"]
                    entry["benign_characteristics"] = p["benign_characteristics"]
                    entry["malware_characteristics"] = p["malware_characteristics"]
                    entry["distinction_rules"] = p["distinction_rules"]

                matches.append(entry)

    # Sort: longest match first, then by match type priority
    type_priority = {"exact": 3, "contains_input": 2, "contained_by_input": 1}
    matches.sort(key=lambda x: (x["match_length"], type_priority[x["match_type"]]), reverse=True)

    return matches


def main():
    if len(sys.argv) < 2:
        print(json.dumps({
            "error": "Usage: python pattern_match.py '[\"action_a\", \"action_b\"]'"
        }))
        sys.exit(1)

    try:
        input_sequence = json.loads(sys.argv[1])
        if not isinstance(input_sequence, list):
            raise ValueError("Input must be a JSON array of strings")
    except (json.JSONDecodeError, ValueError) as e:
        print(json.dumps({"error": f"Invalid input: {e}"}))
        sys.exit(1)

    matches = find_matching_patterns(input_sequence)

    result = {
        "input_sequence": input_sequence,
        "total_matches": len(matches),
        "matches": matches[:20],  # Return top 20 matches
    }

    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
