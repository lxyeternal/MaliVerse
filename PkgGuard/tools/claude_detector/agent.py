"""
Claude Agent-based Package Detector

Entry point that invokes Claude Code Agent SDK to analyze packages using
the pyguard-detector skill with Working Memory + Long-term Memory architecture.

Flow:
  1. file_filter.py pre-scans all files (pure Python, ~0.1s)
  2. Claude Agent only reads the filtered file list
  3. Agent runs pattern matching + case comparison from Long-term Memory
  4. Agent outputs structured JSON verdict

Returns results in the same (flag, report, execution_time) format as other cascade tools.
Output format matches the legacy PackageAnalyzer report structure for Frontend compatibility.
"""

import asyncio
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

PYGUARD_ROOT = Path(__file__).parent.parent.parent  # PyGuard/
TOOL_DIR = Path(__file__).parent  # tools/claude_detector/


class ClaudeDetectorAgent:
    """Wraps claude_agent_sdk.query() to perform malicious package detection"""

    def __init__(self):
        self.pyguard_root = PYGUARD_ROOT
        self.knowledge_dir = TOOL_DIR / "knowledge"
        self.pattern_match_script = TOOL_DIR / "pattern_match.py"
        self.action_classification = TOOL_DIR / "action_categories" / "action_classification.json"

    def _pre_filter(self, package_path: str, package_manager: str) -> dict:
        """Run file_filter.py locally to get prioritized file list."""
        from tools.claude_detector.file_filter import filter_package
        return filter_package(package_path, package_manager)

    async def analyze_package(self, package_path: str, package_manager: str) -> dict:
        """
        Run the Claude Agent to analyze a package for malware.

        Args:
            package_path: Path to the unzipped package directory
            package_manager: "pypi" or "npm"

        Returns:
            Parsed JSON result dict with is_malicious, confidence, risk_level, etc.
        """
        # Step 1: Fast pre-filter (pure Python, no LLM)
        filter_result = self._pre_filter(package_path, package_manager)
        logger.info(
            f"Pre-filter: {filter_result['total_files']} total, "
            f"{filter_result['skipped_count']} skipped, "
            f"{filter_result['analyze_count']} to analyze"
        )

        # Step 2: Launch Claude Agent with filtered file list in prompt
        from claude_agent_sdk import query, ClaudeAgentOptions

        def _stderr_handler(line: str):
            if "EINVAL" in line or "watch" in line.lower():
                return
            logger.debug(f"[claude-cli] {line}")

        options = ClaudeAgentOptions(
            cwd=str(self.pyguard_root),
            setting_sources=["project"],
            allowed_tools=["Read", "Bash", "Glob", "Grep"],
            stderr=_stderr_handler,
            model="haiku",
        )

        prompt = self._build_prompt(package_path, package_manager, filter_result)

        result_text = ""
        async for message in query(prompt=prompt, options=options):
            if hasattr(message, "result"):
                result_text = message.result
            elif hasattr(message, "text"):
                result_text = message.text

        result = self._parse_result(result_text)

        # Inject pre-filter stats and must_analyze list into result
        result["pre_filter"] = {
            "total_files": filter_result["total_files"],
            "skipped": filter_result["skipped_count"],
            "analyzed": filter_result["analyze_count"],
        }
        # Pass must_analyze file list for legacy format priority tagging
        result["_must_analyze_files"] = filter_result.get("must_analyze", [])

        return result

    def _build_prompt(self, package_path: str, package_manager: str,
                      filter_result: dict) -> str:
        """Build the analysis prompt with pre-filtered file list."""

        # Format readme files
        readme_section = "No README or description files found."
        if filter_result["readme_files"]:
            readme_paths = "\n".join(
                f"  - {package_path}/{f}" for f in filter_result["readme_files"]
            )
            readme_section = f"Read these to understand declared purpose:\n{readme_paths}"

        # Format must-analyze files
        must_analyze_section = ""
        if filter_result["must_analyze"]:
            must_analyze_section = "**Entry-point files (must analyze):**\n" + "\n".join(
                f"  - {package_path}/{f}" for f in filter_result["must_analyze"]
            )

        # Format suspicious files with reasons
        suspicious_section = ""
        if filter_result["suspicious"]:
            lines = []
            for s in filter_result["suspicious"]:
                reasons_str = ", ".join(s["reasons"])
                lines.append(f"  - {package_path}/{s['file']}  (score={s['score']}, triggers: {reasons_str})")
            suspicious_section = "**Suspicious files (pre-filter flagged):**\n" + "\n".join(lines)

        # Format clean code files (not flagged, for reference)
        clean_section = ""
        if filter_result["clean_code_files"]:
            clean_files = [c["file"] for c in filter_result["clean_code_files"]]
            clean_section = (
                f"\n**Clean code files (score < 2, skipped by pre-filter):** "
                f"{', '.join(clean_files)}\n"
                f"These were scanned for suspicious patterns and found clean. "
                f"Only read them if cross-file analysis reveals they are referenced "
                f"by suspicious code."
            )

        # Format full analyze list
        analyze_list_str = "\n".join(
            f"  {i+1}. {package_path}/{f}" for i, f in enumerate(filter_result["analyze_list"])
        )

        # Stats summary
        stats = (
            f"Pre-filter scanned {filter_result['total_files']} files: "
            f"{filter_result['skipped_count']} skipped (non-code/empty/metadata), "
            f"{len(filter_result['must_analyze'])} entry-points, "
            f"{len(filter_result['suspicious'])} flagged suspicious, "
            f"{len(filter_result['clean_code_files'])} clean code files."
        )

        return f"""You are a malicious software package detection expert. Analyze the following package
and determine if it is malware.

**Package Information:**
- Package path: {package_path}
- Package manager: {package_manager}
- Knowledge directory: {self.knowledge_dir}
- Pattern match script: {self.pattern_match_script}
- Action classification file: {self.action_classification}

**Pre-filter Results:**
{stats}

---

## Phase 1: Understand Package Purpose
{readme_section}

Read the README/description files above (if any) to understand what this package
claims to do. Remember the declared purpose — you will compare actual behavior against it.

## Phase 2: Analyze Flagged Files

A fast pre-filter has already scanned all files in this package using keyword matching,
regex patterns, obfuscation heuristics, and entropy analysis. Below are the files
that need your deep analysis.

{must_analyze_section}

{suspicious_section}
{clean_section}

**Files to analyze (in order):**
{analyze_list_str}

For each file in the list above:
1. Read the complete source code
2. Identify functional regions and their behaviors
3. Extract an action sequence using categories from {self.action_classification}
   (use action IDs like: spawn_process_shell, encode_bytes_to_base64, download_file_url, etc.)
4. Flag suspicious behaviors and note the pre-filter trigger reasons
5. Compare file behavior against declared package purpose — flag deviations
6. If a file imports/references other files not in the list, Read those too

## Phase 3: Long-term Memory Query
1. Collect all action sequences extracted from Phase 2
2. Run the pattern matcher via Bash:
   python3 {self.pattern_match_script} '<JSON array of action IDs>'
3. Read the matched pattern details from the output
4. If patterns matched, read representative cases from {self.knowledge_dir}/representative_cases.json
   for the matched pattern IDs to compare with known benign/malware examples

## Phase 4: Final Verdict
Based on all analysis, output ONLY a single JSON object (no markdown, no explanation outside JSON).

The JSON must follow this EXACT structure with per-file analysis results:

{{
  "is_malicious": true or false,
  "confidence": 0.0 to 1.0,
  "risk_level": "benign" or "low" or "medium" or "high",
  "package_purpose": "What the package claims to do (from README/description, or null if none)",
  "package_features": "Key features declared by the package (or null if none)",
  "reasoning": "Overall reasoning covering: file analysis findings, pattern matches, purpose deviation",
  "recommendation": "Disposal recommendation",
  "matched_patterns": ["list of matched pattern IDs from pattern_match.py, or empty"],
  "file_analyses": [
    {{
      "file": "relative/path/to/file.py",
      "is_malicious": true or false,
      "confidence": 0.0 to 1.0,
      "risk_level": "benign" or "low" or "medium" or "high",
      "action_sequence": ["list of action IDs extracted from this file, e.g. spawn_process_shell, encode_bytes_to_base64"],
      "api_sequence": ["list of specific API calls found, e.g. os.system(), requests.post(), base64.b64decode()"],
      "object_sequence": ["list of data objects involved, e.g. environment_variables, ssh_keys, browser_cookies"],
      "intention_sequence": ["list of inferred intentions, e.g. data_exfiltration, credential_theft, remote_code_execution"],
      "code_snippet": "The most suspicious code section from this file (include enough context, 5-30 lines). If benign, include the main functional code.",
      "llm_reasoning": "Detailed analysis of this specific file: what the code does, why it is or isn't suspicious, how it relates to the package purpose",
      "explanation": "Brief summary of the file's behavior",
      "recommendation": "What to do about this file"
    }}
  ]
}}

IMPORTANT RULES:
- Include a file_analyses entry for EVERY file you analyzed (both malicious and benign files)
- action_sequence, api_sequence, object_sequence, intention_sequence must be arrays (use empty array [] if none)
- code_snippet must contain actual code from the file (not descriptions)
- llm_reasoning should be the most detailed field — explain your analysis thoroughly
- Your final output must be ONLY the JSON object above. No other text."""

    def _parse_result(self, text: str) -> dict:
        """Extract JSON result from agent output text"""
        if not text:
            return self._error_result("Empty response from Claude Agent")

        # First try: look for ```json ... ``` block
        json_block = re.search(r"```json\s*\n?(.*?)\n?```", text, re.DOTALL)
        if json_block:
            try:
                return json.loads(json_block.group(1))
            except json.JSONDecodeError:
                pass

        # Second try: find { ... } block (outermost braces)
        brace_depth = 0
        start_idx = None
        for i, ch in enumerate(text):
            if ch == "{":
                if brace_depth == 0:
                    start_idx = i
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth == 0 and start_idx is not None:
                    try:
                        return json.loads(text[start_idx : i + 1])
                    except json.JSONDecodeError:
                        start_idx = None
                        continue

        # Third try: parse entire text as JSON
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        return self._error_result(f"Failed to parse JSON from agent output (length={len(text)})")

    @staticmethod
    def _error_result(message: str) -> dict:
        return {
            "is_malicious": False,
            "confidence": 0.0,
            "risk_level": "unknown",
            "reasoning": message,
            "suspicious_files": [],
            "matched_patterns": [],
            "file_analyses": [],
            "recommendation": "Manual review required",
            "error": True,
        }


def _transform_to_legacy_format(agent_result: dict, package_path: str,
                                 package_manager: str, execution_time: float,
                                 filter_result: dict) -> dict:
    """
    Transform the Claude Agent output into the legacy PackageAnalyzer report format
    that the Frontend expects.

    Legacy format structure:
      - Top-level: is_package_malicious, max_risk_level, malicious_file_count,
        total_files_analyzed, total_analysis_time, package_purpose, package_features,
        file_results[]
      - file_results[]: file_path, file_type, priority, is_malicious, max_confidence,
        max_risk_level, malicious_slice_count, slice_count, analysis_time, slice_analyses[]
      - slice_analyses[]: slice_id, risk_level, confidence, llm_reasoning, code_snippet,
        explanation, recommendation, api_sequence[], action_sequence[], object_sequence[],
        matched_patterns[], intention_sequence[]
    """
    is_malicious = agent_result.get("is_malicious", False)
    file_analyses = agent_result.get("file_analyses", [])
    overall_risk = agent_result.get("risk_level", "benign")
    overall_matched = agent_result.get("matched_patterns", [])

    # Build file_results from file_analyses
    file_results = []
    malicious_file_count = 0

    for fa in file_analyses:
        file_path = fa.get("file", "unknown")
        file_is_malicious = fa.get("is_malicious", False)
        file_confidence = fa.get("confidence", 0.0)
        file_risk = fa.get("risk_level", "benign")

        if file_is_malicious:
            malicious_file_count += 1

        # Determine file type and priority
        ext = os.path.splitext(file_path)[1] or ".py"
        is_entry = file_path in filter_result.get("must_analyze", [])
        priority = "high" if is_entry or file_is_malicious else "normal"

        # Build a single slice_analysis from this file's data
        slice_id = f"slice_{file_path.replace('/', '_').replace('.', '_')}_0"
        code_snippet = fa.get("code_snippet", "")
        llm_reasoning = fa.get("llm_reasoning", "")
        explanation = fa.get("explanation", "")
        recommendation = fa.get("recommendation", "")

        # Sequences - ensure they are lists
        api_sequence = fa.get("api_sequence", [])
        action_sequence = fa.get("action_sequence", [])
        object_sequence = fa.get("object_sequence", [])
        intention_sequence = fa.get("intention_sequence", [])

        # For matched_patterns in slice, use the overall matched patterns
        # (the old format stored them per-slice as nested lists)
        slice_matched = [[p] for p in overall_matched] if overall_matched else []

        slice_analysis = {
            "slice_id": slice_id,
            "slice_purpose": "",
            "code_snippet": code_snippet,
            "api_sequence": api_sequence if isinstance(api_sequence, list) else [],
            "action_sequence": action_sequence if isinstance(action_sequence, list) else [],
            "object_sequence": object_sequence if isinstance(object_sequence, list) else [],
            "intention_sequence": intention_sequence if isinstance(intention_sequence, list) else [],
            "is_malicious": file_is_malicious,
            "confidence": file_confidence,
            "risk_level": file_risk,
            "matched_patterns": slice_matched,
            "llm_reasoning": llm_reasoning,
            "explanation": explanation,
            "recommendation": recommendation,
        }

        file_result = {
            "file_path": file_path,
            "file_type": ext,
            "priority": priority,
            "slices": [{
                "code": code_snippet,
                "behavior_description": explanation,
                "slice_id": slice_id,
                "file_path": file_path,
            }],
            "slice_count": 1,
            "slice_analyses": [slice_analysis],
            "is_malicious": file_is_malicious,
            "max_confidence": file_confidence,
            "max_risk_level": file_risk,
            "malicious_slice_count": 1 if file_is_malicious else 0,
            "analysis_time": execution_time / max(len(file_analyses), 1),
            "error": None,
        }

        file_results.append(file_result)

    # If agent returned no file_analyses but has findings, create a synthetic entry
    if not file_results and is_malicious:
        reasoning = agent_result.get("reasoning", "")
        file_results.append({
            "file_path": "package (overall)",
            "file_type": ".py",
            "priority": "high",
            "slices": [{"code": "", "behavior_description": reasoning,
                        "slice_id": "slice_overall_0", "file_path": "package"}],
            "slice_count": 1,
            "slice_analyses": [{
                "slice_id": "slice_overall_0",
                "slice_purpose": "",
                "code_snippet": "",
                "api_sequence": [],
                "action_sequence": [],
                "object_sequence": [],
                "intention_sequence": [],
                "is_malicious": True,
                "confidence": agent_result.get("confidence", 0.0),
                "risk_level": overall_risk,
                "matched_patterns": [[p] for p in overall_matched] if overall_matched else [],
                "llm_reasoning": reasoning,
                "explanation": agent_result.get("recommendation", ""),
                "recommendation": agent_result.get("recommendation", ""),
            }],
            "is_malicious": True,
            "max_confidence": agent_result.get("confidence", 0.0),
            "max_risk_level": overall_risk,
            "malicious_slice_count": 1,
            "analysis_time": execution_time,
            "error": None,
        })
        malicious_file_count = 1

    total_analyzed = len(file_results)
    high_priority = sum(1 for f in file_results if f["priority"] == "high")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")

    # Build benign shorthand if not malicious (old format used a minimal structure)
    if not is_malicious and not any(f["is_malicious"] for f in file_results):
        return {
            "package_path": package_path,
            "package_manager": package_manager,
            "analysis_timestamp": timestamp,
            "total_files_found": filter_result.get("total_files", total_analyzed),
            "total_files_analyzed": total_analyzed,
            "high_priority_files": high_priority,
            "file_results": file_results,
            "is_package_malicious": False,
            "is_malicious": False,
            "malicious_file_count": 0,
            "max_risk_level": "benign",
            "total_analysis_time": round(execution_time, 2),
            "package_purpose": agent_result.get("package_purpose"),
            "package_features": agent_result.get("package_features"),
            "configuration": {
                "max_files": None,
                "package_manager": package_manager,
            },
            "malicious_files": [],
            "pre_filter": agent_result.get("pre_filter", {}),
        }

    # Full malicious report
    malicious_files = [f["file_path"] for f in file_results if f["is_malicious"]]

    return {
        "package_path": package_path,
        "package_manager": package_manager,
        "analysis_timestamp": timestamp,
        "total_files_found": filter_result.get("total_files", total_analyzed),
        "total_files_analyzed": total_analyzed,
        "high_priority_files": high_priority,
        "file_results": file_results,
        "is_package_malicious": is_malicious,
        "is_malicious": is_malicious,
        "malicious_file_count": malicious_file_count,
        "max_risk_level": overall_risk,
        "total_analysis_time": round(execution_time, 2),
        "package_purpose": agent_result.get("package_purpose"),
        "package_features": agent_result.get("package_features"),
        "configuration": {
            "max_files": None,
            "package_manager": package_manager,
        },
        "malicious_files": malicious_files,
        "pre_filter": agent_result.get("pre_filter", {}),
    }


def run_analysis(package_path: str, package_manager: str = "pypi") -> tuple:
    """
    Synchronous entry point for cascade_tools.py.

    Args:
        package_path: Path to unzipped package directory
        package_manager: "pypi" or "npm"

    Returns:
        (flag, report, execution_time) matching other cascade tools:
          flag: 0=benign, 1=malicious, 3=error
          report: JSON string in legacy PackageAnalyzer format
          execution_time: seconds
    """
    agent = ClaudeDetectorAgent()
    start_time = time.time()

    try:
        result = asyncio.run(agent.analyze_package(package_path, package_manager))
        execution_time = time.time() - start_time

        if result.get("error"):
            flag = 3
            report = json.dumps(result, indent=2, ensure_ascii=False)
        else:
            flag = 1 if result.get("is_malicious", False) else 0
            # Get filter_result from the pre_filter data stored in result
            filter_result = {
                "total_files": result.get("pre_filter", {}).get("total_files", 0),
                "must_analyze": result.get("_must_analyze_files", []),
            }
            legacy = _transform_to_legacy_format(
                result, package_path, package_manager, execution_time, filter_result
            )
            report = json.dumps(legacy, indent=2, ensure_ascii=False)

        return flag, report, execution_time

    except Exception as e:
        import traceback
        execution_time = time.time() - start_time
        error_result = ClaudeDetectorAgent._error_result(
            f"Claude detector error: {e}\n{traceback.format_exc()}"
        )
        return 3, json.dumps(error_result, indent=2, ensure_ascii=False), execution_time
