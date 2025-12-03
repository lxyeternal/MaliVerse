"""UserDetect Service Configuration"""
import os
from pathlib import Path


class UserDetectConfig:
    """Configuration for UserDetect Service"""
    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'

    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        USERDETECT_ROOT = PROJECT_ROOT / "UserDetect"
        PACKAGES_DIR = Path("/app/userdetect/packages")
        LOGS_DIR = Path("/app/userdetect/logs")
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

    # File upload configuration
    MAX_FILE_SIZE = int(os.getenv("MAX_FILE_SIZE", 50 * 1024 * 1024))  # 50MB
    ALLOWED_EXTENSIONS = {'.tar.gz', '.tgz', '.zip', '.whl', '.py'}

    # PyGuard API configuration
    PYGUARD_API_URL = os.getenv("PYGUARD_API_URL", "http://pyguard:8001")
    PYGUARD_TIMEOUT = int(os.getenv("PYGUARD_TIMEOUT", 900))  # 15 minutes

    # Detection tools per package manager
    PYPI_DETECT_TOOLS = ["pyguard", "bandit4mal", "pypiwarehouse", "ossgadget", "guarddog"]
    NPM_DETECT_TOOLS = ["pyguard", "ossgadget", "guarddog"]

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
            cls.LOGS_DIR
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)

    @classmethod
    def get_uploads_dir(cls, package_manager: str) -> Path:
        """Get uploads directory for package manager"""
        if package_manager.lower() == "npm":
            return cls.NPM_UPLOADS_DIR
        return cls.PYPI_UPLOADS_DIR

    @classmethod
    def get_unzip_dir(cls, package_manager: str) -> Path:
        """Get unzip directory for package manager"""
        if package_manager.lower() == "npm":
            return cls.NPM_UNZIP_DIR
        return cls.PYPI_UNZIP_DIR

    @classmethod
    def get_detect_tools(cls, package_manager: str) -> list:
        """Get detection tools for package manager"""
        if package_manager.lower() == "npm":
            return cls.NPM_DETECT_TOOLS
        return cls.PYPI_DETECT_TOOLS
