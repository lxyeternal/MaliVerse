"""UserDetect Service Configuration"""
import os
from pathlib import Path


class UserDetectConfig:
    """Configuration for UserDetect Service"""
    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'

    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        USERDETECT_ROOT = PROJECT_ROOT / "userdetect"
        PACKAGES_DIR = USERDETECT_ROOT / "packages"
        LOGS_DIR = USERDETECT_ROOT / "logs"
    else:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        USERDETECT_ROOT = PROJECT_ROOT / "UserDetect"
        PACKAGES_DIR = PROJECT_ROOT / "Packages" / "UserDetect"
        LOGS_DIR = PROJECT_ROOT / "Logs" / "UserDetect"

    # MongoDB configuration
    MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
    DATABASE_NAME = os.getenv("MONGO_DATABASE", "intelliradar")

    # Package storage paths (namespaced per ecosystem)
    PYPI_PACKAGES_DIR = PACKAGES_DIR / "pypi"
    PYPI_UPLOADS_DIR = PYPI_PACKAGES_DIR / "uploads"
    PYPI_UNZIP_DIR = PYPI_PACKAGES_DIR / "unzip"

    NPM_PACKAGES_DIR = PACKAGES_DIR / "npm"
    NPM_UPLOADS_DIR = NPM_PACKAGES_DIR / "uploads"
    NPM_UNZIP_DIR = NPM_PACKAGES_DIR / "unzip"

    SKILL_PACKAGES_DIR = PACKAGES_DIR / "skill"
    SKILL_UPLOADS_DIR = SKILL_PACKAGES_DIR / "uploads"
    SKILL_UNZIP_DIR = SKILL_PACKAGES_DIR / "unzip"

    # File upload configuration
    MAX_FILE_SIZE = int(os.getenv("MAX_FILE_SIZE", 50 * 1024 * 1024))  # 50MB
    ALLOWED_EXTENSIONS = {'.tar.gz', '.tgz', '.zip', '.whl', '.py'}

    # PkgGuard API configuration
    PYGUARD_API_URL = os.getenv("PKGGUARD_API_URL", "http://pkgguard:8001")
    PYGUARD_TIMEOUT = int(os.getenv("PKGGUARD_TIMEOUT", 900))  # 15 minutes

    # SkillGuard API configuration
    SKILLGUARD_API_URL = os.getenv("SKILLGUARD_API_URL", "http://skillguard:8004")
    SKILLGUARD_TIMEOUT = int(os.getenv("SKILLGUARD_TIMEOUT", 1800))  # 30 minutes

    # Detection tools per package manager
    PYPI_DETECT_TOOLS = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]
    NPM_DETECT_TOOLS = ["pyguard", "ossgadget", "guarddog"]
    SKILL_DETECT_TOOLS = ["skillguard_scan", "skill_security_scan", "llm_guard", "clawdex"]

    # API configuration
    API_HOST = os.getenv("API_HOST", "0.0.0.0")
    API_PORT = int(os.getenv("API_PORT", "8003"))

    @classmethod
    def ensure_dirs(cls):
        """Ensure all required directories exist"""
        dirs = [
            cls.PACKAGES_DIR,
            cls.PYPI_PACKAGES_DIR,
            cls.PYPI_UPLOADS_DIR,
            cls.PYPI_UNZIP_DIR,
            cls.NPM_PACKAGES_DIR,
            cls.NPM_UPLOADS_DIR,
            cls.NPM_UNZIP_DIR,
            cls.SKILL_PACKAGES_DIR,
            cls.SKILL_UPLOADS_DIR,
            cls.SKILL_UNZIP_DIR,
            cls.LOGS_DIR
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)

    @classmethod
    def get_uploads_dir(cls, package_manager: str) -> Path:
        """Get uploads directory for package manager"""
        pm = package_manager.lower()
        if pm == "npm":
            return cls.NPM_UPLOADS_DIR
        elif pm == "skill":
            return cls.SKILL_UPLOADS_DIR
        return cls.PYPI_UPLOADS_DIR

    @classmethod
    def get_unzip_dir(cls, package_manager: str) -> Path:
        """Get unzip directory for package manager"""
        pm = package_manager.lower()
        if pm == "npm":
            return cls.NPM_UNZIP_DIR
        elif pm == "skill":
            return cls.SKILL_UNZIP_DIR
        return cls.PYPI_UNZIP_DIR

    @classmethod
    def get_detect_tools(cls, package_manager: str) -> list:
        """Get detection tools for package manager"""
        pm = package_manager.lower()
        if pm == "npm":
            return cls.NPM_DETECT_TOOLS
        elif pm == "skill":
            return cls.SKILL_DETECT_TOOLS
        return cls.PYPI_DETECT_TOOLS
