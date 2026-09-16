import feedparser
import requests
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

from configs.config import MonitorConfig
from database import get_db_manager, PyGuardTaskLogger
from crawler.utils import download_pkg, depresspkg, cleanup_package_files
from crawler.cascade_tools import CascadeToos



def _fetch_feed(url, timeout=(10, 30)):
    """feedparser.parse(url) fetches via urllib with NO timeout — a stalled connection hangs
    the discovery thread forever. Fetch with requests (explicit timeout) and parse the bytes."""
    import requests as _requests
    import feedparser as _feedparser
    resp = _requests.get(url, timeout=timeout, headers={"User-Agent": "MaliVerse-PkgMonitor/1.0"})
    resp.raise_for_status()
    return _feedparser.parse(resp.content)

class NPMCollector:
    def __init__(self, rss_url: str = "https://registry.npmjs.org/-/rss", data_dir: Optional[str] = None,
                 task_logger: Optional[PyGuardTaskLogger] = None):
        self.rss_url = rss_url
        self.registry_url = "https://registry.npmjs.org"
        self.extension_tgz = ".tgz"
        
        if data_dir is None:
            MonitorConfig.ensure_monitor_dirs()
            self.download_dir = MonitorConfig.NPM_UPDATE_DIR
            self.unzip_dir = MonitorConfig.NPM_UNZIP_DIR
        else:
            self.data_dir = Path(data_dir)
            self.download_dir = self.data_dir / "updatepkgs"
            self.unzip_dir = self.data_dir / "unzip"
        
        self.sascadetoos = CascadeToos()
        self.processed_packages = set()
        self.processed_lock = Lock()  # Lock for thread-safe access to processed_packages
        self.task_logger = task_logger
        self.current_task_id = None
        self.parallel_workers = MonitorConfig.PARALLEL_WORKERS
    
    def fetch_data(self):
        try:
            feed = _fetch_feed(self.rss_url)
            if feed.bozo == 0:
                return feed
            print("[NPM] Failed to parse RSS feed")
            return None
        except Exception as e:
            print(f"[NPM] Error fetching RSS: {e}")
            return None
    
    def detectpkg(self, fullpath: str, pkgname: str, version: str, package_metadata: Optional[Dict] = None):
        unzip_path = depresspkg(fullpath, pkgname, version, str(self.unzip_dir))
        self.sascadetoos.detect_main("update", pkgname, version, fullpath, unzip_path, package_metadata)
    
    def get_package_info(self, package_name: str) -> Optional[Dict]:
        try:
            encoded_name = requests.utils.quote(package_name, safe='/')
            response = requests.get(f"{self.registry_url}/{encoded_name}", timeout=15)
            if response.status_code == 200:
                return response.json()
            print(f"[NPM] Failed to fetch registry data for {package_name}: HTTP {response.status_code}")
            return None
        except Exception as e:
            print(f"[NPM] Error getting info for {package_name}: {e}")
            return None
    
    @staticmethod
    def _author_name(value) -> str:
        """npm's 'author' field is either an object {name, email, url} or a plain
        string like "Name <email>" — assuming object crashed on string authors
        (common in bulk-published malware packages, which then went unscanned)."""
        if isinstance(value, dict):
            return value.get("name", "") or ""
        return str(value or "").strip()

    def _select_tarball(self, package_name: str, package_info: Dict) -> Optional[Dict]:
        dist_tags = package_info.get("dist-tags", {})
        versions = package_info.get("versions", {})
        latest_version = dist_tags.get("latest")

        if not latest_version or latest_version not in versions:
            return None

        version_data = versions.get(latest_version, {})
        tarball_url = (version_data.get("dist") or {}).get("tarball")
        if not tarball_url:
            return None
        
        filename = tarball_url.split("/")[-1] or self._build_filename(package_name, latest_version)
        
        return {
            "version": latest_version,
            "filename": filename,
            "url": tarball_url,
            "author": self._author_name(version_data.get("author")) or self._author_name(package_info.get("author")),
            "description": version_data.get("description") or package_info.get("description", "")
        }
    
    def _build_filename(self, package_name: str, version: str) -> str:
        safe_name = package_name.replace("/", "-").replace("@", "")
        return f"{safe_name}-{version}{self.extension_tgz}"
    
    def _process_single_package(self, item):
        """Process a single package (extracted for parallel execution)"""
        db = get_db_manager()
        package_name = (item.get("title") or "").strip()
        
        if not package_name:
            return
        
        # Thread-safe check and mark
        with self.processed_lock:
            if package_name in self.processed_packages:
                return
            # Don't add here yet - wait until we have version info
        
        try:
            description = item.get("description", "")
            author = item.get("author", "") or item.get("dc_creator", "")
            publish_time = item.get("published", "") or item.get("updated", "")
            
            print(f"[NPM] Processing package: {package_name}")
            
            package_info = self.get_package_info(package_name)
            if not package_info:
                if self.task_logger and self.current_task_id:
                    self.task_logger.add_package_result(
                        self.current_task_id,
                        package_name=package_name,
                        version="unknown",
                        status="failed",
                        error="Failed to fetch package info from registry"
                    )
                return
            
            tarball_info = self._select_tarball(package_name, package_info)
            if not tarball_info:
                print(f"[NPM] No downloadable versions discovered for {package_name}")
                if self.task_logger and self.current_task_id:
                    self.task_logger.add_package_result(
                        self.current_task_id,
                        package_name=package_name,
                        version="unknown",
                        status="failed",
                        error="No downloadable versions discovered"
                    )
                    self.task_logger.add_error(
                        self.current_task_id,
                        error_type="download",
                        message="No downloadable versions discovered",
                        package_name=package_name
                    )
                return
            
            version = tarball_info["version"]
            process_key = f"{package_name}@{version}"
            
            # Thread-safe check for version-specific key
            with self.processed_lock:
                if process_key in self.processed_packages:
                    return
                self.processed_packages.add(process_key)
            
            download_link = tarball_info["url"]
            selected_filename = tarball_info["filename"]
            
            try:
                existing_record = db.get_package_record(package_name, version, "npm")
                if existing_record:
                    print(f"[NPM] Package {package_name} {version} already analyzed, skipping...")
                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_package_result(
                            self.current_task_id,
                            package_name=package_name,
                            version=version,
                            status="skipped",
                            download_link=download_link,
                            error="Already analyzed in database"
                        )
                    return
                
                download_time = datetime.now().isoformat()
                
                save_path = download_pkg(
                    str(self.download_dir),
                    package_name,
                    version,
                    selected_filename,
                    download_link
                )
                print(f"[NPM] Downloaded to: {save_path}")
                
                package_metadata = {
                    "download_link": download_link,
                    "author": author or tarball_info.get("author", ""),
                    "description": description or tarball_info.get("description", ""),
                    "publish_time": publish_time,
                    "download_time": download_time,
                    "package_manager": "npm",
                    "registry_link": item.get("link")
                }
                
                pkg_start_time = datetime.now()
                
                self.detectpkg(save_path, package_name, version, package_metadata)
                print(f"[NPM] Detection completed: {package_name}@{version}")
                
                pkg_end_time = datetime.now()
                pkg_duration = (pkg_end_time - pkg_start_time).total_seconds()

                detection_record = db.get_package_record(package_name, version, "npm")

                # Reclaim disk BEFORE task logging so a logging failure can
                # never leave package files behind.
                cleanup_package_files(
                    detection_record,
                    str(self.download_dir),
                    str(self.unzip_dir),
                    package_name,
                    version,
                )

                if self.task_logger and self.current_task_id:
                    detection_results = detection_record.get("detection_results", {}) if detection_record else {}

                    self.task_logger.add_package_result(
                        self.current_task_id,
                        package_name=package_name,
                        version=version,
                        status="success",
                        download_link=download_link,
                        detection_results=detection_results,
                        start_time=pkg_start_time,
                        end_time=pkg_end_time,
                        duration=pkg_duration
                    )

            except Exception as e:
                print(f"[NPM] Error processing {package_name}@{version}: {e}")
                if self.task_logger and self.current_task_id:
                    self.task_logger.add_package_result(
                        self.current_task_id,
                        package_name=package_name,
                        version=version,
                        status="failed",
                        download_link=download_link,
                        error=str(e)
                    )
                    self.task_logger.add_error(
                        self.current_task_id,
                        error_type="detection",
                        message=str(e),
                        package_name=package_name
                    )
        
        except Exception as e:
            print(f"[NPM] Error processing package {package_name}: {e}")
            if self.task_logger and self.current_task_id:
                self.task_logger.add_package_result(
                    self.current_task_id,
                    package_name=package_name,
                    version="unknown",
                    status="failed",
                    error=str(e)
                )
                self.task_logger.add_error(
                    self.current_task_id,
                    error_type="system",
                    message=str(e),
                    package_name=package_name
                )

    def parse_data(self, feed):
        try:
            db = get_db_manager()
            items = feed.entries if feed else []
            
            if self.task_logger:
                self.current_task_id = self.task_logger.create_task(
                    trigger_source="cron"
                )
                self.task_logger.update_total_packages(self.current_task_id, len(items))
            
            # Filter out already processed packages first (thread-safe)
            items_to_process = []
            for item in items:
                package_name = (item.get("title") or "").strip()
                if not package_name:
                    continue
                with self.processed_lock:
                    if package_name not in self.processed_packages:
                        items_to_process.append(item)
            
            print(f"[NPM] Processing {len(items_to_process)} packages with {self.parallel_workers} parallel workers...")
            
            # Process packages in parallel
            with ThreadPoolExecutor(max_workers=self.parallel_workers) as executor:
                futures = {executor.submit(self._process_single_package, item): item for item in items_to_process}
                
                # Wait for all tasks to complete and handle any exceptions
                for future in as_completed(futures):
                    item = futures[future]
                    try:
                        future.result()  # This will raise any exception that occurred
                    except Exception as e:
                        package_name = (item.get("title") or "").strip() if item else "unknown"
                        print(f"[NPM] Unexpected error processing {package_name}: {e}")
                        if self.task_logger and self.current_task_id:
                            self.task_logger.add_error(
                                self.current_task_id,
                                error_type="system",
                                message=str(e),
                                package_name=package_name
                            )
            
            if self.task_logger and self.current_task_id:
                self.task_logger.complete_task(self.current_task_id, status="completed")
        
        except Exception as e:
            print(f"[NPM] Error in parse_data: {e}")
            if self.task_logger and self.current_task_id:
                self.task_logger.fail_task(self.current_task_id, f"Error in parse_data: {str(e)}")


if __name__ == '__main__':
    while True:
        collector = NPMCollector()
        data = collector.fetch_data()
        if data:
            collector.parse_data(data)

