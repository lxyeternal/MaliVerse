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
    DETECTION_TIMEOUT = int(os.getenv("DETECTION_TIMEOUT", "600"))
    ENABLE_SECURITY_SCAN = os.getenv("ENABLE_SECURITY_SCAN", "true").lower() == "true"

    # SkillGuard Scan (LLM prompt injection + Semgrep/YARA code scan)
    ENABLE_SKILLGUARD_SCAN = os.getenv("ENABLE_SKILLGUARD_SCAN", "true").lower() == "true"

    # LLM Guard (GPU server) configuration
    ENABLE_LLM_GUARD = os.getenv("ENABLE_LLM_GUARD", "true").lower() == "true"
    GPU_SCANNER_URL = os.getenv("GPU_SCANNER_URL", "http://100.103.66.1:8000")
    GPU_SCANNER_TIMEOUT = int(os.getenv("GPU_SCANNER_TIMEOUT", "60"))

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
