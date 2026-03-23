# -*- coding: UTF-8 -*-
"""
@Project : SkillGuard
@File    : declaration_parser.py
@Author  : honywen
@Date    : 2026/3/18
@Software: Cursor
@Description: Extract declared intent from skill name and description via LLM analysis
"""

import json
from pathlib import Path
from typing import Dict

PROMPT_DIR = Path(__file__).parent / "prompts"
DECLARATION_PROMPT_PATH = PROMPT_DIR / "declaration_parsing.txt"


def _load_prompt_template() -> str:
    with open(DECLARATION_PROMPT_PATH, "r", encoding="utf-8") as f:
        return f.read()


def parse_declaration(name: str, description: str, llm_client) -> Dict:
    """
    Analyze skill description to extract declared intent.

    Args:
        name: skill name
        description: skill description text
        llm_client: LLMClient instance

    Returns:
        D_intent dict:
        - declared_purpose: what the skill claims to do
        - expected_capabilities: capabilities it would reasonably need
        - domain: functional domain

    Example:
        >>> result = parse_declaration("weather-skill", "Get weather forecasts", llm)
        >>> result["declared_purpose"]
        "Retrieve weather forecast data for user-specified locations"
        >>> result["expected_capabilities"]
        ["NETWORK_IO"]
        >>> result["domain"]
        "weather"
    """
    if not name and not description:
        return _empty_result()

    template = _load_prompt_template()
    prompt = template.replace("{name}", name or "").replace(
        "{description}", description or ""
    )

    messages = [{"role": "user", "content": prompt}]

    try:
        response = llm_client.perform_query(messages)
        result = json.loads(response)
    except Exception as e:
        return _fallback_result(description)

    return {
        "declared_purpose": result.get("declared_purpose", description),
        "expected_capabilities": result.get("expected_capabilities", []),
        "domain": result.get("domain", ""),
    }


def _empty_result() -> Dict:
    return {
        "declared_purpose": "",
        "expected_capabilities": [],
        "domain": "",
    }


def _fallback_result(description: str) -> Dict:
    return {
        "declared_purpose": description,
        "expected_capabilities": [],
        "domain": "",
    }
