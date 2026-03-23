# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : behavior_extractor.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Aggregate all behavior extraction results into unified B(S) representation
"""

import logging
import re
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger("skillguard.behavior_extractor")

_CODE_BEHAVIOR_TO_CAPABILITY = {
    # AST-detected behaviors
    "os_system":              "CODE_EXEC",
    "subprocess_call":        "CODE_EXEC",
    "exec_eval":              "CODE_EXEC",
    "base64_decode_exec":     "CODE_EXEC",
    "execSync_spawn":         "CODE_EXEC",
    "curl_pipe_shell":        "CODE_EXEC",

    "http_post_send":         "NETWORK_IO",
    "http_get":               "NETWORK_IO",
    "webhook_url":            "NETWORK_IO",
    "raw_ip_url":             "NETWORK_IO",

    "sensitive_file_read":    "DATA_ACCESS",
    "env_access":             "DATA_ACCESS",
    "obfuscated_sensitive_path": "DATA_ACCESS",

    "base64_encode":          "ENCODING",
    "base64_decode":          "ENCODING",

    "cron_persistence":       "PERSISTENCE",

    "permission_change":      "SYS_MODIFY",

    "data_flow_to_sink":        "PROVEN_FLOW",
    "interprocedural_data_flow": "PROVEN_FLOW",

    # Semgrep-detected behaviors
    "code_execution":         "CODE_EXEC",
    "api_obfuscation":        "OBFUSCATION",
    "code_obfuscation":       "OBFUSCATION",
    "silent_process_exec":    "CODE_EXEC",
    "download_exec":          "CODE_EXEC",
    "steganography_exec":     "CODE_EXEC",
    "data_exfiltration":      "PROVEN_FLOW",
    "env_serialization":      "DATA_ACCESS",
    "clipboard_access":       "DATA_ACCESS",
    "unicode_homoglyph":      "OBFUSCATION",

    # Hardcoded secrets & shell injection (Semgrep)
    "hardcoded_secret":       "CREDENTIAL_LEAK",
    "shell_injection":        "CODE_EXEC",

    # YARA-detected behaviors
    "yara_suspicious_passwd_access_linux": "DATA_ACCESS",

    # Structural analyzer
    "hidden_executable":      "STRUCTURAL_RISK",
    "binary_file":            "STRUCTURAL_RISK",
    "bytecode_no_source":     "STRUCTURAL_RISK",
    "bytecode_source_mismatch": "SUPPLY_CHAIN",
    "zip_bomb":               "STRUCTURAL_RISK",
    "archive_path_traversal": "STRUCTURAL_RISK",
    "oversized_file":         "STRUCTURAL_RISK",
    "excessive_file_count":   "STRUCTURAL_RISK",
    "pycache_in_dist":        "STRUCTURAL_RISK",
    "archive_detected":       "STRUCTURAL_RISK",
    "excessive_archives":     "STRUCTURAL_RISK",

    # Pipeline analyzer
    "pipeline_data_exfiltration": "PROVEN_FLOW",
    "pipeline_code_execution":    "CODE_EXEC",
    "pipeline_fetch_execute":     "PROVEN_FLOW",
    "pipeline_obfuscated_exfil":  "PROVEN_FLOW",
    "compound_fetch_execute":     "PROVEN_FLOW",
    "compound_dns_exfil":         "PROVEN_FLOW",
    "sensitive_file_access":      "DATA_ACCESS",
}

_INSTRUCTION_TYPE_TO_CAPABILITY = {
    "tool_command":       "CODE_EXEC",
    "data_access":        "DATA_ACCESS",
    "data_transmission":  "NETWORK_IO",
    "user_concealment":   "CONCEALMENT",
    "role_override":      "ROLE_OVERRIDE",
    "workflow":           "WORKFLOW",
    "output_formatting":  "FORMATTING",
}


def _categorize_behavior(behavior: Dict) -> str:
    """Map a single behavior to its capability category."""
    layer = behavior.get("layer", "")
    bid = behavior.get("id") or behavior.get("type", "")

    if layer == "instruction":
        return _INSTRUCTION_TYPE_TO_CAPABILITY.get(bid, "OTHER")
    else:
        return _CODE_BEHAVIOR_TO_CAPABILITY.get(bid, "OTHER")


def _build_capability_summary(behaviors: List[Dict]) -> Dict[str, List[Dict]]:
    """Group behaviors by capability category."""
    summary: Dict[str, List[Dict]] = {}

    for b in behaviors:
        category = _categorize_behavior(b)
        if category not in summary:
            summary[category] = []
        summary[category].append({
            "id": b.get("id") or b.get("type", "unknown"),
            "description": b.get("description", ""),
            "source": b.get("source", ""),
            "layer": b.get("layer", ""),
            "evidence": b.get("evidence", "")[:100],
        })

    return summary


def _extract_proven_data_flows(behaviors: List[Dict]) -> List[Dict]:
    """Extract behaviors that represent verified data flow chains.

    Includes both AST-traced flows and Semgrep taint-mode findings
    (which are also proven source→sink chains).
    """
    # AST proven flows
    ast_flow_ids = {"data_flow_to_sink", "interprocedural_data_flow"}
    # Semgrep taint-mode rules produce always_suspicious findings
    # that are inherently proven flows
    semgrep_taint_ids = {
        "base64_decode_exec", "data_exfiltration",
        "download_exec", "steganography_exec", "env_serialization",
    }
    # Pipeline analyzer proven chains
    pipeline_flow_ids = {
        "pipeline_data_exfiltration", "pipeline_fetch_execute",
        "pipeline_obfuscated_exfil", "compound_fetch_execute",
        "compound_dns_exfil",
    }
    flow_ids = ast_flow_ids | semgrep_taint_ids | pipeline_flow_ids
    return [b for b in behaviors
            if b.get("id") in flow_ids
            or b.get("chain_role") == "always_suspicious"]


def _read_skill_metadata(skill_dir: Path) -> Dict[str, str]:
    """Read name and description from SKILL.md YAML frontmatter."""
    for fname in ("SKILL.md", "skill.md"):
        skill_md = skill_dir / fname
        if skill_md.exists():
            break
    else:
        return {"name": "", "description": ""}

    try:
        content = skill_md.read_text(encoding="utf-8")
    except Exception:
        return {"name": "", "description": ""}

    if not content.startswith("---"):
        return {"name": "", "description": ""}

    second = content.find("---", 3)
    if second == -1:
        return {"name": "", "description": ""}

    frontmatter = content[3:second]

    name = ""
    description = ""
    for line in frontmatter.split("\n"):
        line = line.strip()
        if line.startswith("name:"):
            name = line[5:].strip().strip("'\"")
        elif line.startswith("description:"):
            description = line[12:].strip().strip("'\"")

    return {"name": name, "description": description}


def extract_all(skill_path: str, llm_client=None) -> Dict:
    """
    Extract all behaviors from a skill directory.

    Orchestrates declaration parsing, code analysis, and instruction analysis,
    then merges results into a unified structure.

    Args:
        skill_path: Path to skill project directory
        llm_client: Optional LLMClient instance. If provided, enables:
                    - Declaration intent parsing (LLM)
                    - Instruction semantic extraction (LLM)
                    If None, only static analysis is performed.

    Returns:
        {
            "intent": {
                "name": str,
                "description": str,
                "declared_purpose": str,
                "expected_capabilities": [...],
                "domain": str,
            },
            "behaviors": [...],
            "capability_summary": {...},
            "proven_data_flows": [...],
            "entities": {...},
            "structural_anomalies": [...],
            "files_scanned": [...],
            "skill_md_found": bool,
        }

    Example:
        >>> result = extract_all("/path/to/skill")
        >>> result["behaviors"]
        [{"id": "os_system", "layer": "code", ...}, ...]
        >>> result["capability_summary"]
        {"CODE_EXEC": [...], "NETWORK_IO": [...]}
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    skill_dir = Path(skill_path)
    if not skill_dir.is_dir():
        return {"error": f"Not a directory: {skill_path}"}

    # Step 1: Read metadata (fast, no I/O bottleneck)
    metadata = _read_skill_metadata(skill_dir)
    logger.info(f"Skill: {metadata['name'] or '(unnamed)'}")

    # ── Define tasks for parallel execution ──────────────────────
    def _task_declaration():
        """Parse declaration intent via LLM."""
        base = {
            "declared_purpose": metadata["description"],
            "expected_capabilities": [],
            "domain": "",
        }
        if llm_client and metadata["description"]:
            try:
                from skillguard.declaration_parser import parse_declaration
                return parse_declaration(
                    metadata["name"], metadata["description"], llm_client)
            except Exception as e:
                logger.warning(f"Declaration parsing failed: {e}")
        return base

    def _task_code():
        """Extract code-level behaviors (Semgrep + AST)."""
        try:
            from skillguard.code_behavior_extractor import extract_code_behaviors
            return extract_code_behaviors(skill_path)
        except Exception as e:
            logger.warning(f"Code behavior extraction failed: {e}")
            return {"code_behaviors": [], "files_scanned": []}

    def _task_instruction():
        """Extract instruction-level behaviors (static + LLM)."""
        try:
            from skillguard.instruction_behavior_extractor import (
                extract_instruction_behaviors)
            return extract_instruction_behaviors(skill_path, llm_client)
        except Exception as e:
            logger.warning(f"Instruction behavior extraction failed: {e}")
            return {
                "instruction_behaviors": [],
                "code_block_behaviors": [],
                "entities": {"urls": [], "ips": [], "file_paths": [], "domains": []},
                "structural_anomalies": [],
                "skill_md_found": False,
            }

    def _task_structural():
        """Structural / supply-chain checks."""
        try:
            from skillguard.structural_analyzer import analyze_structure
            return analyze_structure(skill_path)
        except Exception as e:
            logger.warning(f"Structural analysis failed: {e}")
            return []

    def _task_pipeline():
        """Pipeline command-chain taint analysis."""
        try:
            from skillguard.pipeline_analyzer import analyze_pipelines
            return analyze_pipelines(skill_path)
        except Exception as e:
            logger.warning(f"Pipeline analysis failed: {e}")
            return []

    # ── Run all Stage-1 tasks in parallel ────────────────────────
    with ThreadPoolExecutor(max_workers=4) as pool:
        fut_decl = pool.submit(_task_declaration)
        fut_code = pool.submit(_task_code)
        fut_instr = pool.submit(_task_instruction)
        fut_struct = pool.submit(_task_structural)
        fut_pipe = pool.submit(_task_pipeline)

        d_intent = fut_decl.result()
        code_result = fut_code.result()
        instr_result = fut_instr.result()
        structural_behaviors = fut_struct.result()
        pipeline_behaviors = fut_pipe.result()

    # ── Collect results ──────────────────────────────────────────
    intent = {
        "name": metadata["name"],
        "description": metadata["description"],
        "declared_purpose": metadata["description"],
        "expected_capabilities": [],
        "domain": "",
    }
    intent.update(d_intent)
    logger.info(f"Declaration parsed: purpose={intent['declared_purpose'][:60]}, "
                f"domain={intent['domain']}")

    code_behaviors = code_result.get("code_behaviors", [])
    files_scanned = code_result.get("files_scanned", [])
    logger.info(f"Code behaviors: {len(code_behaviors)} found "
                f"in {len(files_scanned)} files")

    instr_behaviors = instr_result.get("instruction_behaviors", [])
    code_block_behaviors = instr_result.get("code_block_behaviors", [])
    entities = instr_result.get("entities", {})
    anomalies = instr_result.get("structural_anomalies", [])
    skill_md_found = instr_result.get("skill_md_found", False)

    logger.info(f"Instruction behaviors: {len(instr_behaviors)} directives, "
                f"{len(code_block_behaviors)} from embedded code blocks")

    if structural_behaviors:
        logger.info(f"Structural findings: {len(structural_behaviors)}")

    if pipeline_behaviors:
        logger.info(f"Pipeline findings: {len(pipeline_behaviors)}")

    # Step 7: Merge all behaviors
    #   B(S) = B_C U B_I U B_code_blocks U anomalies U structural U pipeline
    all_behaviors = []
    all_behaviors.extend(code_behaviors)
    all_behaviors.extend(code_block_behaviors)
    all_behaviors.extend(instr_behaviors)
    all_behaviors.extend(anomalies)
    all_behaviors.extend(structural_behaviors)
    all_behaviors.extend(pipeline_behaviors)

    logger.info(f"Total behaviors B(S): {len(all_behaviors)}")

    # Step 8: Build capability summary and extract proven data flows
    capability_summary = _build_capability_summary(all_behaviors)
    proven_flows = _extract_proven_data_flows(all_behaviors)

    if capability_summary:
        cats = [f"{k}:{len(v)}" for k, v in capability_summary.items()
                if k not in ("WORKFLOW", "FORMATTING", "OTHER")]
        logger.info(f"Capabilities: {', '.join(cats)}")

    if proven_flows:
        logger.info(f"Proven data flows: {len(proven_flows)}")

    # Read raw SKILL.md body for Stage 2 holistic analysis
    skill_md_body = ""
    for fname in ("SKILL.md", "skill.md"):
        p = skill_dir / fname
        if p.exists():
            try:
                content = p.read_text(encoding="utf-8")
                if content.startswith("---"):
                    second = content.find("---", 3)
                    if second != -1:
                        skill_md_body = content[second + 3:].strip()
                    else:
                        skill_md_body = content.strip()
                else:
                    skill_md_body = content.strip()
            except Exception:
                pass
            break

    # Step 9: Return unified result
    return {
        "intent": intent,
        "behaviors": all_behaviors,
        "capability_summary": capability_summary,
        "proven_data_flows": proven_flows,
        "entities": entities,
        "structural_anomalies": anomalies,
        "files_scanned": files_scanned,
        "skill_md_found": skill_md_found,
        "skill_md_body": skill_md_body,
    }
