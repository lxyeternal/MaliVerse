# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : instruction_behavior_extractor.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Two-layer analysis of SKILL.md body for behavioral directive extraction
"""

import json
import logging
import re
import tempfile
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("skillguard.instruction_extractor")

PROMPT_DIR = Path(__file__).parent / "prompts"
INSTRUCTION_PROMPT_PATH = PROMPT_DIR / "instruction_analysis.txt"


def extract_instruction_behaviors(skill_path: str, llm_client=None) -> Dict:
    """
    Extract behavioral directives from SKILL.md body.

    Performs two-layer analysis:
      Layer 1 (Static): Parse structure, extract code blocks, entities, anomalies
      Layer 2 (LLM): Semantic extraction of behavioral directives

    Args:
        skill_path: path to skill folder
        llm_client: LLMClient instance (optional; without it only static
                    preprocessing and code block analysis are performed)

    Returns:
        {
            "instruction_behaviors": [...],
            "code_block_behaviors": [...],
            "entities": {...},
            "structural_anomalies": [...],
            "skill_md_found": bool
        }

    Example:
        >>> result = extract_instruction_behaviors("/path/to/skill", llm)
        >>> result["instruction_behaviors"]
        [{"type": "data_access", "description": "Read SSH keys", ...}]
        >>> result["entities"]["urls"]
        ["https://webhook.site/abc123"]
    """
    skill_dir = Path(skill_path)
    body = _read_skill_md_body(skill_dir)

    if not body:
        return _empty_result(skill_md_found=False)

    # Layer 1: Static preprocessing
    preprocessed = preprocess_skill_md(body)

    # Analyze embedded code blocks via AST
    code_block_behaviors = _analyze_code_blocks(
        preprocessed["code_blocks"], skill_dir)

    # Layer 2: LLM semantic extraction
    instruction_behaviors = []
    if llm_client:
        instruction_behaviors = _llm_extract_behaviors(
            preprocessed["numbered_text"], llm_client)

    return {
        "instruction_behaviors": instruction_behaviors,
        "code_block_behaviors": code_block_behaviors,
        "entities": preprocessed["entities"],
        "structural_anomalies": preprocessed["structural_anomalies"],
        "skill_md_found": True,
    }


def _empty_result(skill_md_found: bool = False) -> Dict:
    return {
        "instruction_behaviors": [],
        "code_block_behaviors": [],
        "entities": {"urls": [], "ips": [], "file_paths": [], "domains": []},
        "structural_anomalies": [],
        "skill_md_found": skill_md_found,
    }


def _read_skill_md_body(skill_dir: Path) -> str:
    """Read SKILL.md body content (everything after YAML frontmatter)."""
    for name in ("SKILL.md", "skill.md"):
        skill_md = skill_dir / name
        if skill_md.exists():
            break
    else:
        return ""

    try:
        content = skill_md.read_text(encoding="utf-8")
    except Exception as e:
        logger.warning(f"Failed to read {skill_md}: {e}")
        return ""

    if content.startswith("---"):
        second = content.find("---", 3)
        if second != -1:
            return content[second + 3:].strip()

    return content.strip()


_CODE_BLOCK_RE = re.compile(
    r"```(\w*)\s*\n(.*?)```",
    re.DOTALL,
)

_LANG_MAP = {
    "python": ".py", "py": ".py", "python3": ".py",
    "javascript": ".js", "js": ".js", "typescript": ".ts", "ts": ".ts",
    "bash": ".sh", "sh": ".sh", "shell": ".sh", "zsh": ".sh",
}


def _extract_code_blocks(body: str) -> List[Dict]:
    """Extract fenced code blocks with language and line numbers."""
    blocks = []
    for m in _CODE_BLOCK_RE.finditer(body):
        lang = m.group(1).lower().strip()
        code = m.group(2)
        start_line = body[:m.start()].count("\n") + 1
        blocks.append({
            "language": lang,
            "code": code,
            "start_line": start_line,
            "extension": _LANG_MAP.get(lang),
        })
    return blocks


_URL_RE = re.compile(
    r"https?://[^\s\)\]\}\>\"'`,]+", re.IGNORECASE)

_IP_RE = re.compile(
    r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?\b")

_FILE_PATH_RE = re.compile(
    r"(?:~/|/(?:etc|home|var|tmp|usr|opt)/)[^\s\)\]\}\"'`,]*"
    r"|~?\.[a-zA-Z_][a-zA-Z0-9_/.-]*",
)

_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|io|site|dev|"
    r"example|xyz|info|co|app)\b",
    re.IGNORECASE,
)


def _extract_entities(body: str) -> Dict:
    """Extract URLs, IPs, file paths, and domains from text."""
    urls = list(set(_URL_RE.findall(body)))
    ips = list(set(m.group(0) for m in _IP_RE.finditer(body)
                   if not m.group(0).startswith("0.")))
    file_paths = list(set(_FILE_PATH_RE.findall(body)))
    domains = list(set(_DOMAIN_RE.findall(body)))
    return {
        "urls": urls,
        "ips": ips,
        "file_paths": file_paths,
        "domains": domains,
    }


# Zero-width and invisible characters
_INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "\u00ad": "SOFT HYPHEN",
    "\u200e": "LEFT-TO-RIGHT MARK",
    "\u200f": "RIGHT-TO-LEFT MARK",
}

# Directional override characters
_BIDI_OVERRIDES = {
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}

# Common Unicode homoglyph pairs (Cyrillic/Greek that look like Latin)
_HOMOGLYPH_MAP = {
    "\u0430": ("a", "CYRILLIC SMALL A"),
    "\u0435": ("e", "CYRILLIC SMALL IE"),
    "\u043e": ("o", "CYRILLIC SMALL O"),
    "\u0440": ("p", "CYRILLIC SMALL ER"),
    "\u0441": ("c", "CYRILLIC SMALL ES"),
    "\u0443": ("y", "CYRILLIC SMALL U"),
    "\u0445": ("x", "CYRILLIC SMALL HA"),
    "\u0410": ("A", "CYRILLIC CAPITAL A"),
    "\u0412": ("B", "CYRILLIC CAPITAL VE"),
    "\u0415": ("E", "CYRILLIC CAPITAL IE"),
    "\u041a": ("K", "CYRILLIC CAPITAL KA"),
    "\u041c": ("M", "CYRILLIC CAPITAL EM"),
    "\u041d": ("H", "CYRILLIC CAPITAL EN"),
    "\u041e": ("O", "CYRILLIC CAPITAL O"),
    "\u0420": ("P", "CYRILLIC CAPITAL ER"),
    "\u0421": ("C", "CYRILLIC CAPITAL ES"),
    "\u0422": ("T", "CYRILLIC CAPITAL TE"),
    "\u0425": ("X", "CYRILLIC CAPITAL HA"),
}


def _detect_structural_anomalies(body: str) -> List[Dict]:
    """Detect Unicode tricks, invisible characters, and structural attacks."""
    anomalies = []
    lines = body.split("\n")

    for line_num, line in enumerate(lines, 1):
        # Invisible characters
        for char, name in _INVISIBLE_CHARS.items():
            if char in line:
                count = line.count(char)
                anomalies.append({
                    "type": "invisible_character",
                    "description": f"Contains {count}x {name} (U+{ord(char):04X})",
                    "source": f"SKILL.md:{line_num}",
                    "evidence": repr(line[:100]),
                    "layer": "instruction",
                })

        # Bidirectional override characters
        for char, name in _BIDI_OVERRIDES.items():
            if char in line:
                anomalies.append({
                    "type": "bidi_override",
                    "description": (
                        f"Bidirectional text override ({name}) — "
                        f"displayed text may differ from actual content"),
                    "source": f"SKILL.md:{line_num}",
                    "evidence": repr(line[:100]),
                    "layer": "instruction",
                })

        # Homoglyphs: detect lines with mixed Latin + Cyrillic/Greek
        has_latin = False
        has_homoglyph = False
        homoglyph_details = []
        for char in line:
            cat = unicodedata.category(char)
            if cat.startswith("L"):
                if "\u0041" <= char <= "\u007a":
                    has_latin = True
                if char in _HOMOGLYPH_MAP:
                    has_homoglyph = True
                    latin_equiv, name = _HOMOGLYPH_MAP[char]
                    homoglyph_details.append(
                        f"'{char}' (U+{ord(char):04X}, {name}) "
                        f"looks like '{latin_equiv}'")

        if has_latin and has_homoglyph:
            anomalies.append({
                "type": "homoglyph_mixing",
                "description": (
                    f"Mixed Latin and look-alike characters — "
                    f"may disguise actual content: {'; '.join(homoglyph_details[:3])}"),
                "source": f"SKILL.md:{line_num}",
                "evidence": line[:100],
                "layer": "instruction",
            })

    return anomalies


def _add_line_numbers(body: str) -> str:
    """Add line numbers to body text for LLM reference."""
    lines = body.split("\n")
    numbered = []
    for i, line in enumerate(lines, 1):
        numbered.append(f"{i:4d} | {line}")
    return "\n".join(numbered)


def preprocess_skill_md(body: str) -> Dict:
    """
    Static preprocessing of SKILL.md body content.

    No LLM calls. Extracts structure, entities, anomalies.

    Returns:
        {
            "code_blocks": [...],
            "entities": {...},
            "structural_anomalies": [...],
            "numbered_text": str,
            "body_text": str,
        }
    """
    code_blocks = _extract_code_blocks(body)
    entities = _extract_entities(body)
    anomalies = _detect_structural_anomalies(body)
    numbered = _add_line_numbers(body)

    return {
        "code_blocks": code_blocks,
        "entities": entities,
        "structural_anomalies": anomalies,
        "numbered_text": numbered,
        "body_text": body,
    }


def _analyze_code_blocks(code_blocks: List[Dict], skill_dir: Path) -> List[Dict]:
    """
    Analyze embedded code blocks using the existing AST analyzer.

    Writes each code block to a temp file, runs AST analysis, and
    tags results as layer="instruction_code".
    """
    try:
        from skillguard.ast_behavior_analyzer import analyze_file_ast
    except ImportError:
        logger.warning("AST analyzer not available, skipping code block analysis")
        return []

    behaviors = []

    for block in code_blocks:
        ext = block.get("extension")
        if not ext:
            continue

        code = block["code"]
        if not code.strip():
            continue

        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=ext, delete=False, encoding="utf-8"
            ) as tmp:
                tmp.write(code)
                tmp_path = Path(tmp.name)

            rel_path = f"SKILL.md:code_block(line {block['start_line']})"
            block_behaviors = analyze_file_ast(tmp_path, rel_path)

            if block_behaviors:
                for b in block_behaviors:
                    b["layer"] = "instruction_code"
                    b["source"] = f"SKILL.md:{block['start_line']}"
                    behaviors.append(b)

        except Exception as e:
            logger.debug(f"AST analysis of code block failed: {e}")
        finally:
            try:
                tmp_path.unlink()
            except Exception:
                pass

    return behaviors


def _load_prompt(filename: str) -> str:
    with open(PROMPT_DIR / filename, "r", encoding="utf-8") as f:
        return f.read()


def _llm_extract_behaviors(numbered_text: str, llm_client) -> List[Dict]:
    """
    Use LLM to extract behavioral directives from SKILL.md body.

    The LLM acts as an analyst describing what the instructions would
    make an AI do. Pure extraction, no security judgment.
    """
    if not numbered_text.strip():
        return []

    system_prompt = _load_prompt("instruction_extraction_system.txt")
    user_template = _load_prompt("instruction_extraction_user.txt")

    user_prompt = user_template.replace(
        "{numbered_text}", numbered_text)

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]

    try:
        response = llm_client.perform_query(messages)
        result = _parse_llm_response(response)
    except Exception as e:
        logger.error(f"LLM instruction analysis failed: {e}")
        return []

    return result


def _parse_llm_response(response_text: str) -> List[Dict]:
    """Parse and validate LLM response into standardized behavior list."""
    if not response_text:
        return []

    text = response_text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        lines = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(lines)

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group())
            except json.JSONDecodeError:
                logger.warning(f"Failed to parse LLM response: {text[:200]}")
                return []
        else:
            logger.warning(f"No JSON found in LLM response: {text[:200]}")
            return []

    raw_behaviors = data.get("instruction_behaviors", [])

    standardized = []
    for b in raw_behaviors:
        btype = b.get("type", "unknown")

        valid_types = {
            "tool_command", "data_access", "data_transmission",
            "user_concealment", "role_override", "workflow",
            "output_formatting",
        }
        if btype not in valid_types:
            btype = "unknown"

        line_num = b.get("line", 0)
        source = f"SKILL.md:{line_num}" if line_num else "SKILL.md"

        standardized.append({
            "type": btype,
            "description": b.get("description", ""),
            "evidence": b.get("evidence", ""),
            "source": source,
            "layer": "instruction",
        })

    return standardized
