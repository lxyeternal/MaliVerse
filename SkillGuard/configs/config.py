"""SkillGuard Detection Service Configuration"""
import os
from pathlib import Path


class SkillGuardConfig:
    """Configuration for SkillGuard Detection API Service"""

    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'

    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        SKILLGUARD_ROOT = PROJECT_ROOT / "skillguard"
        PACKAGES_DIR = SKILLGUARD_ROOT / "packages"
        LOGS_DIR = SKILLGUARD_ROOT / "logs"
    else:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        SKILLGUARD_ROOT = PROJECT_ROOT / "SkillGuard"
        PACKAGES_DIR = PROJECT_ROOT / "Packages" / "SkillGuard"
        LOGS_DIR = PROJECT_ROOT / "Logs" / "SkillGuard"

    # Detection configuration
    # How long one tool may RUN on a worker before the worker is killed (flag 2).
    DETECTION_TIMEOUT = int(os.getenv("DETECTION_TIMEOUT", "600"))
    # How long a tool may wait for a free worker before /detect answers 503 (no verdict).
    DETECTION_QUEUE_TIMEOUT = int(os.getenv("DETECTION_QUEUE_TIMEOUT", "600"))
    ENABLE_SECURITY_SCAN = os.getenv("ENABLE_SECURITY_SCAN", "true").lower() == "true"

    # SkillGuard Scan (LLM prompt injection + Semgrep/YARA code scan)
    ENABLE_SKILLGUARD_SCAN = os.getenv("ENABLE_SKILLGUARD_SCAN", "true").lower() == "true"

    # Cisco AI Defense skill-scanner, static analyzers only (no LLM)
    ENABLE_CISCO_SKILL_SCANNER = os.getenv("ENABLE_CISCO_SKILL_SCANNER", "true").lower() == "true"

    # Clawdex API configuration
    ENABLE_CLAWDEX = os.getenv("ENABLE_CLAWDEX", "false").lower() == "true"
    CLAWDEX_API_URL = os.getenv("CLAWDEX_API_URL", "https://clawdex.koi.security")
    CLAWDEX_TIMEOUT = int(os.getenv("CLAWDEX_TIMEOUT", "30"))
    SCAN_EXTENSIONS = {'.md', '.txt', '.py', '.js', '.ts', '.json', '.yaml', '.yml', '.sh'}
    SCAN_FILENAMES = {'SKILL.md', 'README', 'Dockerfile'}

    # API server configuration
    MAX_WORKERS = int(os.getenv("MAX_WORKERS", "10"))
    # Recycle each pool worker after this many tasks to cap per-worker memory growth.
    MAX_TASKS_PER_CHILD = int(os.getenv("MAX_TASKS_PER_CHILD", "50"))
    # A worker that grows past this while scanning is killed (flag 3). A warm worker
    # sits at ~0.9 GB; a runaway scan reached 14 GB in 5 minutes. 0 = no limit.
    WORKER_MAX_RSS_MB = int(os.getenv("WORKER_MAX_RSS_MB", "4096"))
    API_PORT = int(os.getenv("API_PORT", "8004"))

    # Report storage
    REPORTS_DIR = LOGS_DIR / "reports"

    @classmethod
    def ensure_dirs(cls):
        """Ensure all required directories exist"""
        dirs = [
            cls.PACKAGES_DIR,
            cls.LOGS_DIR,
            cls.REPORTS_DIR,
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)
