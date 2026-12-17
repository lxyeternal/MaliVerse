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
    # skillsmp.com caps `limit` at 48 (returns 400 INVALID_LIMIT above that);
    # was 50, which 400'd every request and silently stalled the incremental scan.
    API_PAGE_LIMIT = int(os.getenv("API_PAGE_LIMIT", "48"))
    API_REQUEST_TIMEOUT = int(os.getenv("API_REQUEST_TIMEOUT", "30"))

    # Official search API (https://skillsmp.com/docs/api). The internal /api/skills
    # feed above has answered with a Cloudflare WAF block since 2026-12-02; the site
    # now serves third parties through this endpoint only. `q` is mandatory (no
    # wildcard), 50 results per request, 1,000 per query; anonymous callers get 50
    # requests/day, an API key (settings.secrets.skillsmp.api_key or the env var)
    # raises that to the plan's quota. SKILLSMP_FEED=legacy restores the old feed.
    SKILLSMP_FEED = os.getenv("SKILLSMP_FEED", "official")
    SKILLSMP_SEARCH_URL = os.getenv("SKILLSMP_SEARCH_URL", "https://skillsmp.com/api/v1/skills/search")
    SKILLSMP_API_KEY = os.getenv("SKILLSMP_API_KEY", "")
    # 12 cycles/day x 4 = 48 of the 50 anonymous requests
    SKILLSMP_REQUESTS_PER_CYCLE = int(os.getenv("SKILLSMP_REQUESTS_PER_CYCLE", "4"))
    SKILLSMP_REQUESTS_PER_CYCLE_KEYED = int(os.getenv("SKILLSMP_REQUESTS_PER_CYCLE_KEYED", "13"))
    SKILLSMP_SEARCH_TERMS = [t.strip() for t in os.getenv(
        "SKILLSMP_SEARCH_TERMS",
        "skill,use,agent,code,data,api,file,test,workflow,git,review,web,create,generate,analyze,automation"
    ).split(",") if t.strip()]

    # FlareSolverr proxy — solves skillsmp.com's Cloudflare "Just a moment" JS
    # challenge (curl_cffi/cloudscraper alone get 403). We solve once to obtain a
    # cf_clearance cookie + matching UA, then fetch the API directly with curl_cffi.
    FLARESOLVERR_URL = os.getenv("FLARESOLVERR_URL", "http://flaresolverr:8191/v1")
    SKILLSMP_SITE_URL = os.getenv("SKILLSMP_SITE_URL", "https://skillsmp.com/")

    # Scan configuration
    SCAN_INTERVAL = int(os.getenv("SKILLGUARD_SCAN_INTERVAL", "7200"))
    MAX_PAGES = int(os.getenv("MAX_PAGES", "100"))
    API_PAGE_INTERVAL = int(os.getenv("API_PAGE_INTERVAL", "5"))

    # ClawHub registry (clawhub.ai REST API v1)
    # Replaces the deprecated github.com/openclaw/skills (later openclaw/clawhub)
    # git repo, which ClawHub stopped publishing to. The catalog now lives behind
    # a hosted REST API:
    #   GET /skills?limit=&cursor=     paginated catalog (sorted updatedAt desc)
    #   GET /packages/{slug}           package detail (ownerHandle, latestVersion)
    #   GET /packages/{slug}/download  307 -> ZIP archive of the skill's files
    CLAWHUB_API_BASE = os.getenv("CLAWHUB_API_BASE", "https://clawhub.ai/api/v1")
    CLAWHUB_PAGE_LIMIT = int(os.getenv("CLAWHUB_PAGE_LIMIT", "200"))
    CLAWHUB_REQUEST_TIMEOUT = int(os.getenv("CLAWHUB_REQUEST_TIMEOUT", "30"))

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
    DETECTION_WORKERS = int(os.getenv("DETECTION_WORKERS", "8"))

    # Archive (archive.py): identical files are stored once (hard links into
    # packages/.blobs) and a verdict is reused when the same content shows up again
    # under another version / author / platform. settings.skill_archive overrides.
    ARCHIVE_LINK_FILES = os.getenv("ARCHIVE_LINK_FILES", "true").lower() == "true"
    ARCHIVE_REUSE_VERDICT = os.getenv("ARCHIVE_REUSE_VERDICT", "true").lower() == "true"
    ARCHIVE_VERDICT_EPOCH = int(os.getenv("ARCHIVE_VERDICT_EPOCH", "1"))

    # Tencent SkillHub (crawler/skillhub_collector.py). No incremental feed exists,
    # so the catalogue is swept page by page and repeated SWEEP_INTERVAL after a
    # sweep finishes.
    SKILLHUB_API_BASE = os.getenv("SKILLHUB_API_BASE", "https://api.skillhub.tencent.com")
    SKILLHUB_PAGE_SIZE = int(os.getenv("SKILLHUB_PAGE_SIZE", "100"))
    SKILLHUB_PAGES_PER_STEP = int(os.getenv("SKILLHUB_PAGES_PER_STEP", "10"))
    SKILLHUB_REQUEST_TIMEOUT = int(os.getenv("SKILLHUB_REQUEST_TIMEOUT", "60"))
    SKILLHUB_DOWNLOAD_TIMEOUT = int(os.getenv("SKILLHUB_DOWNLOAD_TIMEOUT", "120"))
    SKILLHUB_SWEEP_INTERVAL = int(os.getenv("SKILLHUB_SWEEP_INTERVAL", "21600"))     # 6 h

    # skills.sh (crawler/skillssh_collector.py): sitemap -> one tarball per repo.
    SKILLSSH_SITEMAP_URL = os.getenv("SKILLSSH_SITEMAP_URL", "https://www.skills.sh/sitemap.xml")
    SKILLSSH_SWEEP_INTERVAL = int(os.getenv("SKILLSSH_SWEEP_INTERVAL", "86400"))     # 24 h

    # Limits for ZIP archives from registries (untrusted input)
    ZIP_MAX_DOWNLOAD_BYTES = int(os.getenv("ZIP_MAX_DOWNLOAD_BYTES", str(50 * 1024 * 1024)))
    ZIP_MAX_BYTES = int(os.getenv("ZIP_MAX_BYTES", str(100 * 1024 * 1024)))
    ZIP_MAX_FILES = int(os.getenv("ZIP_MAX_FILES", "2000"))

    # Catalogue sweeps (SkillHub, skills.sh) pause while the packages volume has
    # less free space than this. settings.skill_archive.min_free_gb overrides.
    COLLECT_MIN_FREE_GB = int(os.getenv("COLLECT_MIN_FREE_GB", "100"))

    # SkillGuard API configuration (detection service)
    SKILLGUARD_API_URL = os.getenv("SKILLGUARD_API_URL", "http://skillguard:8004")

    # Detection tools to use (comma-separated, or empty for all enabled tools on server)
    # Available: cisco_skill_scanner, skill_security_scan, skillguard_scan, clawdex
    DETECT_TOOLS = [
        t.strip() for t in os.getenv(
            "DETECT_TOOLS", "cisco_skill_scanner"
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
