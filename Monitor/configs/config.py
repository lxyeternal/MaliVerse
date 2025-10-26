"""Monitor Service Configuration"""
import os
from pathlib import Path


class MonitorConfig:
    """Configuration for Monitor Service"""
    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'
    
    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        MONITOR_ROOT = PROJECT_ROOT / "Monitor"
        PACKAGES_DIR = Path("/app/monitor/packages")
        LOGS_DIR = Path("/app/monitor/logs")
    else:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        MONITOR_ROOT = PROJECT_ROOT / "Monitor"
        PACKAGES_DIR = PROJECT_ROOT / "packages" / "monitor"
        LOGS_DIR = MONITOR_ROOT / "logs"
    
    # MongoDB configuration
    MONGODB_HOST = os.getenv("MONGODB_HOST", "100.114.174.8")
    MONGODB_PORT = int(os.getenv("MONGODB_PORT", 27017))
    DATABASE_NAME = os.getenv("MONGO_DATABASE", "intelliradar")
    
    # Package storage paths
    MONITOR_RELEASE_DIR = PACKAGES_DIR / "releasepkgs"
    MONITOR_UPDATE_DIR = PACKAGES_DIR / "updatepkgs"
    MONITOR_UNZIP_DIR = PACKAGES_DIR / "unzip"
    
    # RSS feed configuration
    PYPI_RSS_RELEASES_URL = "https://pypi.org/rss/packages.xml"
    PYPI_RSS_UPDATES_URL = "https://pypi.org/rss/updates.xml"
    
    # Monitoring configuration
    MAX_PACKAGES_PER_CYCLE = int(os.getenv("MAX_PACKAGES_PER_CYCLE", 50))
    DOWNLOAD_TIMEOUT = int(os.getenv("DOWNLOAD_TIMEOUT", 300))
    
    # PyGuard API configuration
    PYGUARD_API_URL = os.getenv("PYGUARD_API_URL", "http://pyguard:8001")
    
    # WebDriver configuration
    DRIVERS_DIR = MONITOR_ROOT / "drivers"
    CHROMEDRIVER_PATH = DRIVERS_DIR / "linux" / "chromedriver"
    
    @classmethod
    def ensure_monitor_dirs(cls):
        """Ensure all required directories exist"""
        dirs = [
            cls.PACKAGES_DIR,
            cls.MONITOR_RELEASE_DIR,
            cls.MONITOR_UPDATE_DIR,
            cls.MONITOR_UNZIP_DIR,
            cls.LOGS_DIR
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)
