# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : code_behavior_extractor.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Extract behavioral patterns from skill code files.
              Uses Semgrep rules as the primary scanner (taint-mode,
              obfuscation, exfiltration, etc.) with tree-sitter AST
              analysis as a supplementary layer for fine-grained
              patterns Semgrep does not cover (e.g. string constant
              resolution, inline base64 decoding).
"""

import logging
from pathlib import Path
from typing import Dict, List, Set

from skillguard.ast_behavior_analyzer import analyze_file_ast
from skillguard.semgrep_analyzer import analyze_with_semgrep

logger = logging.getLogger("skillguard.code_behavior_extractor")

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".bash"}

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox"}


def extract_code_behaviors(skill_path: str) -> Dict:
    """
    Scan skill folder for code files and extract behaviors via
    Semgrep (primary) + tree-sitter AST (supplementary).

    The two result sets are merged with deduplication: when both
    detectors flag the same file:line with overlapping semantics,
    the Semgrep finding is kept (because it may carry taint-mode
    proof) and the AST duplicate is dropped.

    Args:
        skill_path: path to skill folder

    Returns:
        {
            "code_behaviors": [...],
            "files_scanned": [...]
        }
    """
    skill_dir = Path(skill_path)
    code_files = _find_code_files(skill_dir)

    files_scanned = []
    extensions: Set[str] = set()
    for file_path in code_files:
        rel_path = str(file_path.relative_to(skill_dir))
        files_scanned.append(rel_path)
        extensions.add(file_path.suffix.lower())

    # ── Primary: Semgrep ─────────────────────────────────────────
    semgrep_behaviors = analyze_with_semgrep(
        str(skill_dir), extensions, files_scanned)
    logger.info(f"Semgrep: {len(semgrep_behaviors)} behaviors")

    # ── Supplementary: tree-sitter AST ───────────────────────────
    ast_behaviors = []
    for file_path in code_files:
        rel_path = str(file_path.relative_to(skill_dir))
        behaviors = analyze_file_ast(file_path, rel_path)
        if behaviors:
            ast_behaviors.extend(behaviors)
    logger.info(f"AST: {len(ast_behaviors)} behaviors")

    # ── Merge & deduplicate ──────────────────────────────────────
    merged = _merge_behaviors(semgrep_behaviors, ast_behaviors)
    logger.info(
        f"Merged: {len(merged)} behaviors "
        f"(semgrep={len(semgrep_behaviors)}, ast={len(ast_behaviors)})")

    return {
        "code_behaviors": merged,
        "files_scanned": files_scanned,
    }


# ── Overlap mapping: AST id → set of Semgrep ids that cover it ──
# When a Semgrep rule already covers the same semantic, the AST
# finding is considered a duplicate and dropped.
_AST_TO_SEMGREP_OVERLAP = {
    "os_system":           {"code_execution"},
    "subprocess_call":     {"code_execution"},
    "exec_eval":           {"code_execution"},
    "base64_decode_exec":  {"base64_decode_exec"},
    "http_post_send":      {"data_exfiltration"},
    "http_get":            {"data_exfiltration"},
    "webhook_url":         {"data_exfiltration"},
    "raw_ip_url":          {"data_exfiltration"},
    "env_access":          {"data_exfiltration", "env_serialization"},
    "sensitive_file_read": {"data_exfiltration"},
    "permission_change":   {"download_exec"},
    "cron_persistence":    set(),          # no semgrep equivalent
    "base64_decode":       {"base64_decode_exec"},
    "base64_encode":       set(),
    "execSync_spawn":      {"code_execution", "silent_process_exec"},
    "data_flow_to_sink":          {"base64_decode_exec", "data_exfiltration", "download_exec"},
    "interprocedural_data_flow":  {"base64_decode_exec", "data_exfiltration", "download_exec"},
}


def _merge_behaviors(
    semgrep: List[Dict], ast: List[Dict]
) -> List[Dict]:
    """
    Merge Semgrep and AST behaviors, removing AST duplicates.

    Dedup logic:
      1. Build a set of (file, line) locations covered by Semgrep.
      2. For each AST behavior, if its (file, line) is already
         covered by a Semgrep finding whose id overlaps semantically,
         drop the AST entry.
      3. Otherwise keep both.
    """
    # Index semgrep findings by (file, line) → set of behavior ids
    semgrep_index: Dict[str, Set[str]] = {}
    for b in semgrep:
        loc = b.get("source", "")
        bid = b.get("id", "")
        if loc not in semgrep_index:
            semgrep_index[loc] = set()
        semgrep_index[loc].add(bid)

    merged = list(semgrep)

    for b in ast:
        ast_id = b.get("id", "")
        loc = b.get("source", "")

        # Check if same location is covered by an overlapping semgrep rule
        semgrep_ids_at_loc = semgrep_index.get(loc, set())
        overlap_ids = _AST_TO_SEMGREP_OVERLAP.get(ast_id, set())

        if semgrep_ids_at_loc & overlap_ids:
            # Semgrep already covers this → skip AST duplicate
            continue

        merged.append(b)

    return merged


def _find_code_files(skill_dir: Path) -> List[Path]:
    """Recursively find all code files in skill folder."""
    if not skill_dir.is_dir():
        return []

    code_files = []
    for item in skill_dir.rglob("*"):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file() and item.suffix.lower() in CODE_EXTENSIONS:
            code_files.append(item)

    return sorted(code_files)
