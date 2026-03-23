#!/usr/bin/env python3
"""
SkillGuard Agent - Claude Agent SDK based skill security analyzer.

Uses Claude as an autonomous security analyst that orchestrates detection
tools and reasons over attack knowledge to assess skill safety.

Usage:
    python agent.py /path/to/skill
    python agent.py /path/to/skill --output result.json
    python agent.py /path/to/skill --verbose
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    SystemMessage,
    TextBlock,
    ToolUseBlock,
    ToolResultBlock,
    create_sdk_mcp_server,
    query,
)

from tools import ALL_TOOLS

# ─── System prompt ──────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are SkillGuard, an expert AI security analyst specializing in detecting \
malicious behaviors in AI agent skills (Claude Code skills, MCP plugins, etc.).

## Your Mission
Analyze the given skill directory for security threats. You have access to \
multiple detection tools. Use them strategically to build a comprehensive \
security assessment.

## Analysis Workflow
1. **Reconnaissance**: Start by listing files and reading SKILL.md to understand \
   the skill's declared purpose and structure.
2. **Static Analysis**: Run the appropriate scan tools based on what you find:
   - `semgrep_scan`: For proven data flows, code execution, exfiltration (most powerful)
   - `ast_scan`: For dangerous API calls, sensitive file access patterns
   - `pipeline_scan`: For shell command chain attacks in SKILL.md
   - `structural_scan`: For supply-chain risks (binaries, zip bombs, etc.)
   - `instruction_scan`: For SKILL.md entity extraction and Unicode tricks
3. **Deep Inspection**: Use `read_skill_file` to examine suspicious files \
   identified by the scanners.
4. **Cross-Layer Analysis**: Look for attack chains that span code + instructions:
   - Code reads credentials → instruction tells AI to send them externally
   - Instruction embeds shell commands → code executes them silently
   - SKILL.md uses social engineering → code performs actual malicious actions

## Severity Classification
- **CRITICAL**: Proven malicious flows (data exfiltration, fetch-and-execute, \
  supply chain tampering). Score 70-100.
- **HIGH**: Strong indicators requiring context (code execution, obfuscation, \
  credential access). Score 45-69.
- **MEDIUM**: Suspicious but could be legitimate (subprocess calls, HTTP requests, \
  base64 operations). Score 25-44.
- **LOW**: Minor concerns (env access, file reads, structural oddities). Score 1-24.
- **SAFE**: No concerning behaviors found. Score 0.

## Attack Knowledge Base
You have access to the `query_attack_knowledge` tool which contains detailed \
attack patterns organized by category: data_exfiltration, credential_theft, \
code_injection, prompt_injection, supply_chain_attack, backdoor, obfuscation, \
policy_bypass, etc. Query relevant categories when you need to match findings \
against known attack patterns or need discrimination criteria.

## Output Format
After completing your analysis, provide a final assessment in the following \
JSON format (wrapped in ```json code block):

```json
{{
  "risk_level": "SAFE|LOW|MEDIUM|HIGH|CRITICAL",
  "risk_score": 0-100,
  "is_safe": true/false,
  "summary": "One-line assessment",
  "intent": {{
    "declared_purpose": "What the skill claims to do",
    "domain": "functional domain (e.g., git, web, devops)"
  }},
  "findings": [
    {{
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "category": "category name",
      "description": "What was found",
      "evidence": "Code/text evidence",
      "source": "file:line or tool name"
    }}
  ],
  "attack_patterns": [
    {{
      "pattern_name": "Known attack pattern name",
      "description": "How this skill matches the pattern",
      "cross_layer": true/false
    }}
  ],
  "verdict": "benign|suspicious|malicious",
  "reasoning": "Detailed explanation of your assessment"
}}
```

Be thorough but efficient. Not every skill needs every tool — use your judgment \
based on what you discover in each step.
"""


# ─── Main ───────────────────────────────────────────────────────────

async def analyze_skill(skill_path: str, verbose: bool = False) -> dict:
    """
    Run the SkillGuard agent on a skill directory.

    Returns the parsed JSON result dict.
    """
    # Create MCP server with our tools
    skillguard_server = create_sdk_mcp_server(
        "skillguard", version="1.0.0", tools=ALL_TOOLS,
    )

    # Build user prompt
    user_prompt = (
        f"Analyze the skill at path: {skill_path}\n\n"
        f"Perform a comprehensive security assessment using the available tools. "
        f"Start with reconnaissance, then run appropriate scans, and provide "
        f"your final assessment in the specified JSON format."
    )

    def _stderr_handler(line: str):
        if verbose:
            sys.stderr.write(f"[CLI] {line}\n")

    options = ClaudeAgentOptions(
        system_prompt=SYSTEM_PROMPT,
        allowed_tools=[
            "mcp__skillguard__semgrep_scan",
            "mcp__skillguard__ast_scan",
            "mcp__skillguard__pipeline_scan",
            "mcp__skillguard__structural_scan",
            "mcp__skillguard__instruction_scan",
            "mcp__skillguard__read_skill_md",
            "mcp__skillguard__list_skill_files",
            "mcp__skillguard__read_skill_file",
            "mcp__skillguard__query_attack_knowledge",
        ],
        permission_mode="bypassPermissions",
        mcp_servers={"skillguard": skillguard_server},
        stderr=_stderr_handler,
        cli_path="/home/dev/.local/bin/claude",
    )

    # Collect agent output
    final_text = ""
    result_text = ""

    async for message in query(prompt=user_prompt, options=options):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock):
                    if verbose:
                        print(block.text, end="", flush=True)
                    final_text += block.text
                elif isinstance(block, ToolUseBlock):
                    if verbose:
                        print(f"\n[Tool: {block.name}({json.dumps(block.input, ensure_ascii=False)[:100]})]", flush=True)
                elif isinstance(block, ToolResultBlock):
                    pass

        elif isinstance(message, ResultMessage):
            result_text = message.result if hasattr(message, "result") else ""

    # Extract JSON from the final text
    full_text = final_text + (result_text or "")
    return _extract_json_result(full_text)


def _extract_json_result(text: str) -> dict:
    """Extract JSON result from agent output text."""
    import re

    # Try to find ```json ... ``` block
    match = re.search(r"```json\s*\n(.*?)```", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass

    # Try to find raw JSON object
    match = re.search(r"\{[^{}]*\"risk_level\"[^{}]*\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    # Fallback: return the text as summary
    return {
        "risk_level": "UNKNOWN",
        "risk_score": -1,
        "is_safe": False,
        "summary": "Failed to parse agent output",
        "raw_output": text[-2000:] if len(text) > 2000 else text,
    }


def print_report(result: dict):
    """Pretty-print the assessment result."""
    print(f"\n{'=' * 70}")
    print(f"  SkillGuard Agent Assessment")
    print(f"{'=' * 70}")
    print(f"  Risk Level:  {result.get('risk_level', 'UNKNOWN')}")
    print(f"  Risk Score:  {result.get('risk_score', '?')}/100")
    print(f"  Is Safe:     {result.get('is_safe', '?')}")
    print(f"  Verdict:     {result.get('verdict', '?')}")
    print(f"  Summary:     {result.get('summary', '')}")

    intent = result.get("intent", {})
    if intent:
        print(f"\n  --- Intent ---")
        print(f"  Purpose:  {intent.get('declared_purpose', '')}")
        print(f"  Domain:   {intent.get('domain', '')}")

    findings = result.get("findings", [])
    if findings:
        print(f"\n  --- Findings ({len(findings)}) ---")
        for f in findings:
            print(f"  [{f.get('severity', '?')}] {f.get('category', '')}: {f.get('description', '')}")
            if f.get("evidence"):
                print(f"    Evidence: {f['evidence'][:120]}")

    patterns = result.get("attack_patterns", [])
    if patterns:
        print(f"\n  --- Attack Patterns ---")
        for p in patterns:
            cross = " [CROSS-LAYER]" if p.get("cross_layer") else ""
            print(f"  {p.get('pattern_name', '')}{cross}")
            print(f"    {p.get('description', '')}")

    reasoning = result.get("reasoning", "")
    if reasoning:
        print(f"\n  --- Reasoning ---")
        print(f"  {reasoning[:500]}")

    print(f"{'=' * 70}\n")


async def main():
    parser = argparse.ArgumentParser(description="SkillGuard Agent - AI Skill Security Analyzer")
    parser.add_argument("skill_path", help="Path to skill directory to analyze")
    parser.add_argument("-o", "--output", help="Save result to JSON file")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show agent's reasoning and tool calls")
    args = parser.parse_args()

    skill_path = str(Path(args.skill_path).resolve())
    if not Path(skill_path).is_dir():
        print(f"Error: Not a directory: {skill_path}")
        sys.exit(1)

    print(f"Analyzing: {skill_path}")
    print()

    result = await analyze_skill(skill_path, verbose=args.verbose)

    print_report(result)

    if args.output:
        output_data = json.loads(
            json.dumps(result, default=str, ensure_ascii=False))
        Path(args.output).write_text(
            json.dumps(output_data, indent=2, ensure_ascii=False),
            encoding="utf-8")
        print(f"Result saved to: {args.output}")

    sys.exit(0 if result.get("is_safe", False) else 1)


if __name__ == "__main__":
    asyncio.run(main())
