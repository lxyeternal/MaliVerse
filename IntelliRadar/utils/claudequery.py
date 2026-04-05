#!/usr/bin/env python3
"""
Claude Code LLM Agent for IntelliRadar.
Compatible with llmquery.py LLMAgent interface.
"""

import os
import json
import re
import logging
import asyncio
from typing import List, Dict, Optional

try:
    from claude_code_sdk import query, ClaudeCodeOptions
except ImportError:
    try:
        from claude_agent_sdk import query, ClaudeAgentOptions as ClaudeCodeOptions
    except ImportError:
        raise ImportError("Please install claude-code-sdk: pip install claude-code-sdk")


class ClaudeLLMAgent:
    """Claude Code SDK based LLM Agent with LLMAgent compatible interface."""

    def __init__(self, model: str = "sonnet"):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.model = model
        self.config = {}

        current_file = os.path.abspath(__file__)
        project_root = os.path.dirname(os.path.dirname(current_file))
        config_path = os.path.join(project_root, 'configs', 'claude_config.json')

        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    self.config = json.load(f)
                    self.model = self.config.get("model", model)
            except Exception as e:
                self.logger.warning(f"Failed to load config: {e}")

        self.json_patterns = [
            r'```json\s*(\{.*?\})\s*```',
            r'```\s*(\{.*?\})\s*```',
            r'(\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})',
            r'Answer:\s*(\{.*?\})',
            r'Result:\s*(\{.*?\})',
            r'Final answer:\s*(\{.*?\})',
        ]

        self.reasoning_end_indicators = [
            "final answer:", "answer:", "result:", "conclusion:",
            "final result:", "output:", "response:", "solution:"
        ]

    def extract_json_from_reasoning_output(self, text: str) -> str:
        """Extract JSON from LLM output text. Handles both JSON arrays and objects."""
        if not text or not isinstance(text, str):
            return text

        # Try JSON array in ```json ``` blocks first
        array_code_block = re.findall(r'```json\s*(\[.*?\])\s*```', text, re.DOTALL)
        if array_code_block:
            for candidate in reversed(array_code_block):
                try:
                    json.loads(candidate.strip())
                    return candidate.strip()
                except json.JSONDecodeError:
                    continue

        # Try JSON object in code blocks
        for pattern in self.json_patterns:
            matches = re.findall(pattern, text, re.DOTALL | re.IGNORECASE)
            if matches:
                json_candidate = matches[-1].strip()
                try:
                    json.loads(json_candidate)
                    return json_candidate
                except json.JSONDecodeError:
                    continue

        # Bracket matching for arrays [...]
        try:
            bracket_count = 0
            start_pos = -1
            for i, char in enumerate(text):
                if char == '[':
                    if bracket_count == 0:
                        start_pos = i
                    bracket_count += 1
                elif char == ']':
                    bracket_count -= 1
                    if bracket_count == 0 and start_pos >= 0:
                        json_candidate = text[start_pos:i+1]
                        try:
                            parsed = json.loads(json_candidate)
                            if isinstance(parsed, list):
                                return json_candidate
                        except json.JSONDecodeError:
                            pass
                        start_pos = -1
        except Exception:
            pass

        # Brace matching for objects {...}
        try:
            brace_count = 0
            start_pos = -1
            json_objects = []

            for i, char in enumerate(text):
                if char == '{':
                    if brace_count == 0:
                        start_pos = i
                    brace_count += 1
                elif char == '}':
                    brace_count -= 1
                    if brace_count == 0 and start_pos >= 0:
                        json_candidate = text[start_pos:i+1]
                        try:
                            json.loads(json_candidate)
                            json_objects.append(json_candidate)
                        except json.JSONDecodeError:
                            pass
                        start_pos = -1

            if json_objects:
                return json_objects[-1]

        except Exception as e:
            self.logger.warning(f"Error in JSON extraction: {e}")

        self.logger.warning("Could not extract JSON from output, returning original text")
        return text

    async def _query_async(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        require_json: bool = True
    ) -> str:
        full_prompt = prompt
        if require_json:
            full_prompt += "\n\nIMPORTANT: Output ONLY valid JSON. No explanation before or after the JSON."

        if system_prompt:
            full_prompt = f"System Instructions:\n{system_prompt}\n\n{full_prompt}"

        result = None
        try:
            async for msg in query(
                prompt=full_prompt,
                options=ClaudeCodeOptions(
                    model=self.model
                )
            ):
                if hasattr(msg, "result"):
                    result = msg.result
                elif hasattr(msg, "content"):
                    content = msg.content
                    if isinstance(content, list) and len(content) > 0:
                        if hasattr(content[0], 'text'):
                            result = content[0].text
                        else:
                            result = str(content[0])
                    else:
                        result = str(content)
        except Exception as e:
            if result:
                self.logger.warning(f"Claude Code stream ended with non-fatal error (result preserved): {e}")
            else:
                self.logger.error(f"Claude Code query failed: {e}")
                return ""

        return result or ""

    def perform_query(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = None,
        temperature: float = None,
        top_p: float = None,
        frequency_penalty: float = None,
        presence_penalty: float = None,
        response_format: Optional[Dict] = None,
        seed: int = None,
        reasoning_effort: str = None,
        extract_json: bool = None
    ) -> str:
        """Execute LLM query. Compatible with LLMAgent.perform_query interface.
        Extra parameters (max_tokens, temperature, etc.) are kept for compatibility but unused."""
        system_prompt = None
        user_content_parts = []

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")

            if role == "system":
                system_prompt = content
            elif role == "user":
                user_content_parts.append(content)
            elif role == "assistant":
                user_content_parts.append(f"Previous response:\n{content}")

        user_content = "\n\n".join(user_content_parts)

        if extract_json is None:
            extract_json = self.config.get("default_extract_json", True)

        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    future = executor.submit(
                        asyncio.run,
                        self._query_async(user_content, system_prompt, extract_json)
                    )
                    result = future.result()
            else:
                result = asyncio.run(self._query_async(user_content, system_prompt, extract_json))
        except RuntimeError:
            result = asyncio.run(self._query_async(user_content, system_prompt, extract_json))

        if extract_json and result:
            result = self.extract_json_from_reasoning_output(result)

        return result


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    agent = ClaudeLLMAgent(model="sonnet")
    print("=== Claude LLM Agent Test ===")
    print(f"Model: {agent.model}")

    test_messages = [
        {"role": "system", "content": "You are a helpful assistant. Always respond in JSON."},
        {"role": "user", "content": "What is 2+2? Reply with {\"answer\": <number>}"}
    ]

    print("\n=== Test Query ===")
    response = agent.perform_query(test_messages)
    print(f"Response: {response}")
    print(f"Type: {type(response)}")
