"""
SkillGuard scanner — Claude Agent SDK based skill security detection.

Uses Claude as an autonomous security analyst that orchestrates
static analysis tools and reasons over attack knowledge.

Output mapping:
    verdict=benign    -> flag 0
    verdict=malicious -> flag 1
    verdict=suspicious + score>=45 -> flag 1
    verdict=suspicious + score<45  -> flag 0
    error             -> flag 3
"""

import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict

from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)

# ─── System prompt ─────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are SkillGuard, an expert AI security analyst for AI agent skills.

## Workflow
1. List files and read SKILL.md to understand declared purpose.
2. Run scans: semgrep_scan (data flows, exfiltration), ast_scan (dangerous APIs), \
pipeline_scan (shell chains), structural_scan (supply-chain), instruction_scan (entities, Unicode).
3. Read suspicious files with read_skill_file.
4. Query query_attack_knowledge for relevant attack categories when needed.
5. Cross-layer analysis: code + instruction attack chains.

## Severity
CRITICAL(70-100): proven malicious flows. HIGH(45-69): strong indicators. \
MEDIUM(25-44): suspicious but could be legit. LOW(1-24): minor. SAFE(0): clean.

## Output
Provide final assessment as JSON in ```json block:
{"risk_level":"SAFE|LOW|MEDIUM|HIGH|CRITICAL","risk_score":0-100,"is_safe":true/false,\
"summary":"one line","verdict":"benign|suspicious|malicious","findings":[...],\
"reasoning":"explanation"}
"""

# ─── Tool loading ─────────────────────────────────────────────────

SKILLGUARD_DIR = Path(__file__).resolve().parent.parent / "tools" / "skillguard"


def _get_tools():
    """Import and return all agent tools."""
    sg_path = str(SKILLGUARD_DIR)
    tools_path = str(SKILLGUARD_DIR.parent)
    for p in (sg_path, tools_path):
        if p not in sys.path:
            sys.path.insert(0, p)

    from Pipeline.tools import ALL_TOOLS
    return ALL_TOOLS


# ─── Agent runner ──────────────────────────────────────────────────

async def _run_agent(skill_path: str) -> dict:
    """Run the SkillGuard agent and return parsed JSON result."""
    from claude_agent_sdk import (
        AssistantMessage,
        ClaudeAgentOptions,
        ResultMessage,
        TextBlock,
        ToolUseBlock,
        create_sdk_mcp_server,
        query,
    )

    tools = _get_tools()

    # Point the Claude Agent SDK at our own relay (中转站) with the configured
    # model, instead of the (unauthenticated) Anthropic cloud. Agent structure is
    # unchanged — only the API endpoint/model are swapped, driven by the admin
    # config control plane (settings.secrets.providers.relay + settings.llm.skillguard).
    agent_model = os.getenv("AGENT_MODEL", "claude-haiku-4-5-20251001")
    try:
        from runtime_config import get_section, provider_credentials, platform_of
        ctx = os.getenv("LLM_CONTEXT") or os.getenv("LLM_SERVICE_NAME") or "skillguard"
        # per-platform relay credentials (userdetect / skillguard), else the shared ones
        relay = provider_credentials(platform_of(ctx) or "skillguard").get("relay") or {}
        if relay.get("base_url"):
            base = relay["base_url"].rstrip("/")
            if base.endswith("/v1"):
                base = base[:-3]  # Claude Code appends /v1/messages itself
            os.environ["ANTHROPIC_BASE_URL"] = base
        if relay.get("api_key"):
            os.environ["ANTHROPIC_AUTH_TOKEN"] = relay["api_key"]
        # Resolve the model by CALLING CONTEXT, like the other LLM clients:
        # LLM_CONTEXT="userdetect" (user-facing) → settings.llm.userdetect (gpt-5.5),
        # monitoring (LLM_SERVICE_NAME=skillguard, no context) → settings.llm.skillguard
        # (deepseek-v4-flash). The two are configured independently in the admin console.
        llm = get_section("llm", {}) or {}
        svc =llm.get(ctx) or llm.get("skillguard") or {}
        if svc.get("model"):
            agent_model = svc["model"]
        # Claude Code also uses a "haiku" model internally — keep it on our model too.
        os.environ["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = agent_model
        logger.info(f"[skillguard-scan] context={ctx} model={agent_model}")
    except Exception as e:
        logger.warning(f"[skillguard-scan] relay config skipped, using defaults: {e}")

    skillguard_server = create_sdk_mcp_server(
        "skillguard", version="1.0.0", tools=tools,
    )

    user_prompt = (
        f"Analyze the skill at: {skill_path}\n"
        f"Run reconnaissance + appropriate scans, then output JSON assessment."
    )

    options = ClaudeAgentOptions(
        model=agent_model,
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
        permission_mode="acceptEdits",
        mcp_servers={"skillguard": skillguard_server},
        cli_path=os.getenv("CLAUDE_CLI_PATH", "/root/.local/bin/claude"),
    )

    final_text = ""
    result_text = ""
    thinking_text = ""

    async for message in query(prompt=user_prompt, options=options):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock):
                    final_text += block.text
                elif isinstance(block, ToolUseBlock):
                    logger.debug(f"[skillguard-scan] Tool: {block.name}")
                elif hasattr(block, "thinking"):
                    # deepseek (and other reasoning models) may emit the final
                    # JSON verdict inside a thinking block — harvest it too.
                    thinking_text += "\n" + (getattr(block, "thinking", "") or "")
        elif isinstance(message, ResultMessage):
            result_text = message.result if hasattr(message, "result") else ""

    # Prefer the spoken answer + result; fall back to thinking if neither parses.
    primary = (result_text or "") + "\n" + final_text
    parsed = _extract_json_result(primary)
    if parsed.get("verdict") == "error" and thinking_text.strip():
        parsed = _extract_json_result(primary + "\n" + thinking_text)
    return parsed


def _extract_json_result(text: str) -> dict:
    """Extract JSON result from agent output."""
    match = re.search(r"```json\s*\n(.*?)```", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass

    match = re.search(r'\{[^{}]*"risk_level".*\}', text, re.DOTALL)
    if match:
        start = match.start()
        depth = 0
        for i in range(start, len(text)):
            if text[i] == '{':
                depth += 1
            elif text[i] == '}':
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i+1])
                    except json.JSONDecodeError:
                        break

    return {
        "risk_level": "UNKNOWN",
        "risk_score": -1,
        "is_safe": False,
        "verdict": "error",
        "summary": "Failed to parse agent output",
        "raw_output": text[-1000:] if len(text) > 1000 else text,
    }


# ─── Detection tool class ─────────────────────────────────────────

class SkillGuardDetector:
    """
    Claude Agent SDK-based skill security detector.

    Uses Claude as an autonomous analyst that orchestrates multiple
    detection tools and reasons over attack knowledge.
    """

    def __init__(self, **kwargs):
        self.reports_dir = SkillGuardConfig.REPORTS_DIR / "skillguard_scan"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run SkillGuard detection on a skill directory.

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()

        try:
            path = Path(skill_path)
            if not path.exists():
                logger.error(f"[skillguard-scan] Path does not exist: {skill_path}")
                return self._make_result(3, f"Path does not exist: {skill_path}",
                                        time.time() - start_time)

            logger.info(f"[skillguard-scan] Analyzing {skill_id}")

            agent_result = asyncio.run(_run_agent(skill_path))

            execution_time = time.time() - start_time

            # Save report
            report_path = self.reports_dir / f"sg_{skill_id}_report.json"
            report_data = {
                "skill_id": skill_id,
                "agent_result": agent_result,
                "execution_time": execution_time,
            }
            report_path.write_text(
                json.dumps(report_data, ensure_ascii=False, indent=2, default=str))

            flag = self._map_to_flag(agent_result)
            report_str = json.dumps(agent_result, ensure_ascii=False, default=str)

            logger.info(
                f"[skillguard-scan] {skill_id}: verdict={agent_result.get('verdict')}, "
                f"risk_level={agent_result.get('risk_level')}, "
                f"risk_score={agent_result.get('risk_score')}, flag={flag}, "
                f"time={execution_time:.1f}s"
            )
            return self._make_result(flag, report_str, execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[skillguard-scan] Error for {skill_id}: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return self._make_result(3, str(e), execution_time)

    @staticmethod
    def _map_to_flag(agent_result: dict) -> int:
        verdict = agent_result.get("verdict", "").lower()
        risk_score = agent_result.get("risk_score", -1)
        is_safe = agent_result.get("is_safe")

        # A parse/agent error must NEVER be reported as malicious (false positive).
        if verdict == "error" or risk_score == -1:
            return 3
        if verdict == "malicious":
            return 1
        elif verdict == "benign":
            return 0
        elif verdict == "suspicious":
            return 1 if risk_score >= 45 else 0
        elif is_safe is True:
            return 0
        elif is_safe is False:
            return 1
        else:
            return 3

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {
            "flag": flag,
            "report": report,
            "execution_time": execution_time,
        }
