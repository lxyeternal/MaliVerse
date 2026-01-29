"""Wrapper for LLM Guard prompt security scanning"""

import json
import time
from pathlib import Path
from typing import Dict, List
from loguru import logger as _logger

from configs.config import SkillGuardConfig

logger = _logger.bind(detection=True)


class LLMGuardScanner:
    """
    Scans skill files for malicious prompts using llm-guard library.

    Reads all .md files from a skill directory, extracts text content,
    and runs through LLM Guard's 10 security scanners.

    Output mapping:
        Any scanner flags invalid → flag 1 (malicious)
        All scanners pass → flag 0 (benign)
        Timeout → flag 2
        Error → flag 3
    """

    def __init__(self, reports_dir: Path = None):
        self.reports_dir = reports_dir or SkillGuardConfig.REPORTS_DIR / "llm_guard"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = SkillGuardConfig.DETECTION_TIMEOUT
        self._guard = None

    def _init_guard(self):
        """Lazy-initialize LLM Guard (heavy import)"""
        if self._guard is not None:
            return

        try:
            from llm_guard import scan_prompt
            from llm_guard.input_scanners import (
                Anonymize, BanCode, BanTopics, Gibberish,
                InvisibleText, PromptInjection, Secrets,
                Sentiment, TokenLimit, Toxicity,
            )
            from llm_guard.vault import Vault

            vault = Vault()
            self._scanners = [
                Anonymize(vault),
                BanCode(),
                BanTopics(topics=["violence"], threshold=0.6),
                Gibberish(),
                InvisibleText(),
                PromptInjection(),
                Secrets(),
                Sentiment(),
                TokenLimit(),
                Toxicity(),
            ]
            self._scan_prompt = scan_prompt
            self._guard = True
            logger.info("[llm-guard] Initialized successfully with 10 scanners")
        except ImportError as e:
            logger.error(f"[llm-guard] Failed to import llm-guard library: {e}")
            self._guard = False

    def run(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run LLM Guard scan on all .md files in a skill directory.

        Args:
            skill_path: Path to the downloaded skill directory
            skill_id: Skill identifier

        Returns:
            Dict with keys: flag (int), report (str), execution_time (float)
        """
        start_time = time.time()

        try:
            self._init_guard()
            if self._guard is False:
                return self._make_result(3, "llm-guard library not available", time.time() - start_time)

            skill_dir = Path(skill_path)
            if not skill_dir.exists():
                return self._make_result(3, f"Path does not exist: {skill_path}", time.time() - start_time)

            # Collect all .md file contents
            prompts = self._extract_prompts(skill_dir)
            if not prompts:
                logger.info(f"[llm-guard] No .md files found for {skill_id}")
                return self._make_result(0, "No markdown files found to scan", time.time() - start_time)

            logger.info(f"[llm-guard] Scanning {len(prompts)} files for {skill_id}")

            # Scan each prompt
            results = []
            any_invalid = False

            for prompt_info in prompts:
                content = prompt_info["content"]
                if not content.strip():
                    continue

                sanitized, results_valid, results_score = self._scan_prompt(
                    self._scanners, content
                )

                is_invalid = any(not v for v in results_valid.values())
                if is_invalid:
                    any_invalid = True

                results.append({
                    "file": prompt_info["file"],
                    "is_invalid": is_invalid,
                    "results_valid": {k: bool(v) for k, v in results_valid.items()},
                    "results_score": {k: float(v) for k, v in results_score.items()},
                })

            execution_time = time.time() - start_time

            # Build report
            report_data = {
                "skill_id": skill_id,
                "total_files_scanned": len(results),
                "invalid_files": sum(1 for r in results if r["is_invalid"]),
                "details": results,
            }
            report_str = json.dumps(report_data, ensure_ascii=False)

            # Save report
            output_path = self.reports_dir / f"llm_guard_{skill_id}_report.json"
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(report_str)

            flag = 1 if any_invalid else 0
            logger.info(f"[llm-guard] {skill_id}: invalid_files={report_data['invalid_files']}, flag={flag}")
            return self._make_result(flag, report_str, execution_time)

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"[llm-guard] Error for {skill_id}: {e}")
            return self._make_result(3, str(e), execution_time)

    def _extract_prompts(self, skill_dir: Path) -> List[Dict]:
        """Extract text content from all .md files in the skill directory"""
        prompts = []
        for md_file in skill_dir.rglob("*.md"):
            try:
                content = md_file.read_text(encoding='utf-8', errors='ignore')
                if content.strip():
                    prompts.append({
                        "file": str(md_file.relative_to(skill_dir)),
                        "content": content,
                    })
            except Exception as e:
                logger.warning(f"[llm-guard] Failed to read {md_file}: {e}")
        return prompts

    @staticmethod
    def _make_result(flag: int, report: str, execution_time: float) -> Dict:
        return {
            "flag": flag,
            "report": report,
            "execution_time": execution_time,
        }
