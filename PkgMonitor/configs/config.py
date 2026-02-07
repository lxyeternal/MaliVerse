"""Monitor Service Configuration"""
import os
from pathlib import Path


class MonitorConfig:
    """Configuration for Monitor Service"""
    # Environment detection
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'
    
    if IS_DOCKER:
        PROJECT_ROOT = Path("/app")
        MONITOR_ROOT = PROJECT_ROOT / "pkgmonitor"
        PACKAGES_DIR = Path("/app/pkgmonitor/packages")
        LOGS_DIR = Path("/app/pkgmonitor/logs")
    else:
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        MONITOR_ROOT = PROJECT_ROOT / "PkgMonitor"
        PACKAGES_DIR = PROJECT_ROOT / "Packages" / "PkgMonitor"
        LOGS_DIR = PROJECT_ROOT / "Logs" / "PkgMonitor"
    
    # MongoDB configuration
    MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
    DATABASE_NAME = os.getenv("MONGO_DATABASE", "intelliradar")
    
    # Package storage paths (namespaced per ecosystem)
    PYPI_PACKAGES_DIR = PACKAGES_DIR / "pypi"
    PYPI_RELEASE_DIR = PYPI_PACKAGES_DIR / "releasepkgs"
    PYPI_UPDATE_DIR = PYPI_PACKAGES_DIR / "updatepkgs"
    PYPI_UNZIP_DIR = PYPI_PACKAGES_DIR / "unzip"

    NPM_PACKAGES_DIR = PACKAGES_DIR / "npm"
    NPM_UPDATE_DIR = NPM_PACKAGES_DIR / "updatepkgs"
    NPM_UNZIP_DIR = NPM_PACKAGES_DIR / "unzip"

    # RSS feed configuration
    PYPI_RSS_RELEASES_URL = "https://pypi.org/rss/packages.xml"
    PYPI_RSS_UPDATES_URL = "https://pypi.org/rss/updates.xml"
    
    # Monitoring configuration
    MAX_PACKAGES_PER_CYCLE = int(os.getenv("MAX_PACKAGES_PER_CYCLE", 50))
    DOWNLOAD_TIMEOUT = int(os.getenv("DOWNLOAD_TIMEOUT", 300))
    PARALLEL_WORKERS = int(os.getenv("PARALLEL_WORKERS", 1))  # Number of parallel workers for package processing
    
    # PkgGuard API configuration
    PKGGUARD_API_URL = os.getenv("PKGGUARD_API_URL", "http://pkgguard:8001")
    
    # WebDriver configuration
    DRIVERS_DIR = MONITOR_ROOT / "drivers"
    CHROMEDRIVER_PATH = DRIVERS_DIR / "linux" / "chromedriver"
    
    @classmethod
    def ensure_monitor_dirs(cls):
        """Ensure all required directories exist"""
        dirs = [
            cls.PACKAGES_DIR,
            cls.PYPI_PACKAGES_DIR,
            cls.PYPI_RELEASE_DIR,
            cls.PYPI_UPDATE_DIR,
            cls.PYPI_UNZIP_DIR,
            cls.NPM_PACKAGES_DIR,
            cls.NPM_UPDATE_DIR,
            cls.NPM_UNZIP_DIR,
            cls.LOGS_DIR
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)
