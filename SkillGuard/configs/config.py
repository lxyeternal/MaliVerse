"""SkillGuard Service Configuration"""
import os
from pathlib import Path


class SkillGuardConfig:
    """Configuration for SkillGuard Service"""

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

    # MongoDB configuration
    MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
    DATABASE_NAME = os.getenv("MONGO_DATABASE", "intelliradar")

    # SkillsMP API configuration
    SKILLSMP_API_URL = os.getenv(
        "SKILLSMP_API_URL",
        "https://skillsmp.com/api/skills"
    )
    API_PAGE_LIMIT = int(os.getenv("API_PAGE_LIMIT", "50"))
    API_REQUEST_TIMEOUT = int(os.getenv("API_REQUEST_TIMEOUT", "30"))

    # Scan configuration
    SCAN_INTERVAL = int(os.getenv("SKILLGUARD_SCAN_INTERVAL", "600"))
    MAX_PAGES = int(os.getenv("MAX_PAGES", "100"))
    API_PAGE_INTERVAL = int(os.getenv("API_PAGE_INTERVAL", "30"))

    # GitHub download configuration (multiple tokens for auto-rotation)
    GITHUB_TOKENS = [
        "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",
        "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",
        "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",
    ]
    GITHUB_TOKEN = GITHUB_TOKENS[0]  # backward compatibility
    GITHUB_DOWNLOAD_TIMEOUT = int(os.getenv("GITHUB_DOWNLOAD_TIMEOUT", "30"))

    # Detection configuration
    DETECTION_TIMEOUT = int(os.getenv("DETECTION_TIMEOUT", "600"))
    ENABLE_SECURITY_SCAN = os.getenv("ENABLE_SECURITY_SCAN", "true").lower() == "true"

    # SkillGuard Scan (LLM prompt injection + Semgrep/YARA code scan)
    ENABLE_SKILLGUARD_SCAN = os.getenv("ENABLE_SKILLGUARD_SCAN", "true").lower() == "true"

    # LLM Guard (GPU server) configuration
    ENABLE_LLM_GUARD = os.getenv("ENABLE_LLM_GUARD", "true").lower() == "true"
    GPU_SCANNER_URL = os.getenv("GPU_SCANNER_URL", "http://100.72.237.121:8000")
    GPU_SCANNER_TIMEOUT = int(os.getenv("GPU_SCANNER_TIMEOUT", "60"))
    SCAN_EXTENSIONS = {'.md', '.txt', '.py', '.js', '.ts', '.json', '.yaml', '.yml', '.sh'}
    SCAN_FILENAMES = {'SKILL.md', 'README', 'Dockerfile'}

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
