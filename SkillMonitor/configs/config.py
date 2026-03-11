"""SkillMonitor Service Configuration"""
import os
from pathlib import Path


class SkillMonitorConfig:
    """Configuration for SkillMonitor Service (collection + download + DB)"""

    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'

    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        SKILLMONITOR_ROOT = PROJECT_ROOT / "skillmonitor"
        PACKAGES_DIR = SKILLMONITOR_ROOT / "packages"
        LOGS_DIR = SKILLMONITOR_ROOT / "logs"
    else:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        SKILLMONITOR_ROOT = PROJECT_ROOT / "SkillMonitor"
        PACKAGES_DIR = PROJECT_ROOT / "Packages" / "SkillMonitor"
        LOGS_DIR = PROJECT_ROOT / "Logs" / "SkillMonitor"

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

    # Parallel download configuration
    DOWNLOAD_WORKERS = int(os.getenv("DOWNLOAD_WORKERS", "4"))

    # Parallel detection configuration
    DETECTION_WORKERS = int(os.getenv("DETECTION_WORKERS", "3"))

    # SkillGuard API configuration (detection service)
    SKILLGUARD_API_URL = os.getenv("SKILLGUARD_API_URL", "http://skillguard:8004")

    # Detection tools to use (comma-separated, or empty for all enabled tools on server)
    # Available: skill_security_scan, llm_guard, skillguard_scan, clawdex
    DETECT_TOOLS = [
        t.strip() for t in os.getenv(
            "DETECT_TOOLS", "skill_security_scan,llm_guard"
        ).split(",") if t.strip()
    ] or None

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
