"""Detection orchestrator - runs all tools and aggregates results"""

from typing import Dict
from loguru import logger

from configs.config import SkillGuardConfig
from .skill_security_scan import SkillSecurityScanner
from .cisco_skill_scanner import CiscoSkillScanner
from .skillguard_scan import SkillGuardDetector
from .clawdex import ClawdexScanner

logger = logger.bind(detection=True)


class DetectionTools:
    """
    Orchestrates detection by running all enabled tools on a skill directory,
    then aggregates results into a unified format.

    Result codes: 0=clean, 1=malicious, 2=timeout, 3=error
    """

    def __init__(self):
        self.security_scanner = None
        self.cisco_scanner = None
        self.skillguard_detector = None
        self.clawdex_scanner = None

        if SkillGuardConfig.ENABLE_SECURITY_SCAN:
            self.security_scanner = SkillSecurityScanner()
            logger.info("skill-security-scan: enabled")

        if SkillGuardConfig.ENABLE_CISCO_SKILL_SCANNER:
            self.cisco_scanner = CiscoSkillScanner()
            logger.info("cisco-skill-scanner: enabled")

        if SkillGuardConfig.ENABLE_SKILLGUARD_SCAN:
            self.skillguard_detector = SkillGuardDetector()
            logger.info("skillguard-scan: enabled")

        if SkillGuardConfig.ENABLE_CLAWDEX:
            self.clawdex_scanner = ClawdexScanner()
            logger.info("clawdex: enabled")

    def detect(self, skill_path: str, skill_id: str) -> Dict:
        """
        Run all enabled detection tools on a skill.

        Args:
            skill_path: Path to downloaded skill directory
            skill_id: Skill identifier

        Returns:
            Dict with:
                detection_flag: "malicious" | "benign" | "timeout" | "error"
                risk_score: 0-100
                detection_results: {tool_name: flag_int}
                execution_times: {tool_name: float_seconds}
                details: {tool_name: {flag, report, execution_time}}
        """
        tool_results = {}

        if self.security_scanner:
            logger.info(f"Running skill-security-scan on {skill_id}")
            result = self.security_scanner.run(skill_path, skill_id)
            tool_results["skill_security_scan"] = result

        if self.cisco_scanner:
            logger.info(f"Running cisco-skill-scanner on {skill_id}")
            result = self.cisco_scanner.run(skill_path, skill_id)
            tool_results["cisco_skill_scanner"] = result

        if self.skillguard_detector:
            logger.info(f"Running skillguard-scan on {skill_id}")
            result = self.skillguard_detector.run(skill_path, skill_id)
            tool_results["skillguard_scan"] = result

        if self.clawdex_scanner:
            logger.info(f"Running clawdex on {skill_id}")
            result = self.clawdex_scanner.run(skill_path, skill_id)
            tool_results["clawdex"] = result

        return self._aggregate(tool_results)

    def _aggregate(self, tool_results: Dict) -> Dict:
        """Aggregate results from all tools into unified format"""
        if not tool_results:
            return {
                "detection_flag": "error",
                "risk_score": 0,
                "detection_results": {},
                "execution_times": {},
                "details": {},
                "malicious_tool_count": 0,
                "benign_tool_count": 0,
                "timeout_tool_count": 0,
                "error_tool_count": 0,
                "total_tool_count": 0,
            }

        detection_results = {}
        execution_times = {}
        details = {}

        malicious_count = 0
        benign_count = 0
        timeout_count = 0
        error_count = 0

        for tool_name, result in tool_results.items():
            flag = result["flag"]
            detection_results[tool_name] = flag
            execution_times[tool_name] = result["execution_time"]
            details[tool_name] = result

            if flag == 1:
                malicious_count += 1
            elif flag == 0:
                benign_count += 1
            elif flag == 2:
                timeout_count += 1
            else:
                error_count += 1

        total = len(tool_results)

        # Determine overall flag (same logic as PyGuard)
        if malicious_count > 0:
            detection_flag = "malicious"
        elif error_count > 0:
            detection_flag = "error"
        elif timeout_count > 0:
            detection_flag = "timeout"
        else:
            detection_flag = "benign"

        risk_score = int((malicious_count / total) * 100) if total > 0 else 0

        return {
            "detection_flag": detection_flag,
            "risk_score": risk_score,
            "detection_results": detection_results,
            "execution_times": execution_times,
            "details": details,
            "malicious_tool_count": malicious_count,
            "benign_tool_count": benign_count,
            "timeout_tool_count": timeout_count,
            "error_tool_count": error_count,
            "total_tool_count": total,
        }
