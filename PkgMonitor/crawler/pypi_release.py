import requests
import feedparser
from pathlib import Path
from datetime import datetime
from typing import Dict, Optional, Tuple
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

class ReleaseCollector:
    def __init__(self, url, data_dir=None, task_logger=None):
        self.url = url
        self.extension_tar = ".tar.gz"
        self.extension_zip = ".zip"
        self.extension_whl = ".whl"
        
        if data_dir is None:
            MonitorConfig.ensure_monitor_dirs()
            self.download_dir = MonitorConfig.PYPI_RELEASE_DIR
            self.unzip_dir = MonitorConfig.PYPI_UNZIP_DIR
        else:
            self.data_dir = Path(data_dir)
            self.download_dir = self.data_dir / "releasepkgs"
            self.unzip_dir = self.data_dir / "unzip"
        
        self.sascadetoos = CascadeToos()
        self.processed_packages = set()
        self.task_logger = task_logger
        self.current_task_id = None


    def fetch_data(self):
        try:
            feed = _fetch_feed(self.url)
            if feed.bozo == 0:
                return feed
            print("Failed to parse feed from the URL.")
            return None
        except Exception as e:
            print("Error: ", str(e))
            return None


    def detectpkg(self, fullpath, pkgname, version, unzip_dir, package_metadata=None):
        unzip_path = depresspkg(fullpath, pkgname, version, unzip_dir)
        self.sascadetoos.detect_main("release", pkgname, version, fullpath, unzip_path, package_metadata)


    def parse_data(self, data):
        try:
            db = get_db_manager()
            items = data.entries if data else []
            
            if self.task_logger:
                self.current_task_id = self.task_logger.create_task(
                    trigger_source="cron"
                )
                self.task_logger.update_total_packages(self.current_task_id, len(items))
            
            for item in items:
                title = item.get("title", "")
                if title in self.processed_packages:
                    continue
                
                pkgname = title.replace(" added to PyPI", "").strip()
                if not pkgname:
                    print(f"Unable to determine package name from title: {title}")
                    self.processed_packages.add(title)
                    continue
                
                link = item.get("link", "")
                description = item.get("summary", "") or item.get("description", "")
                author = item.get("author", "")
                publish_time = item.get("published", "") or item.get("updated", "")
                
                print(f"Processing new release: {title}")
                
                version, selected_file, package_info = self.get_latest_release_from_json(pkgname)
                if selected_file and selected_file.get("filename") and selected_file.get("url"):
                    try:
                        selected_filename = selected_file.get("filename")
                        selected_link = selected_file.get("url")
                        
                        if not version:
                            version = self._infer_version_from_filename(pkgname, selected_filename)
                        
                        if selected_filename and selected_link and version:
                            try:
                                
                                existing_record = db.get_package_record(pkgname, version, "pypi")
                                if existing_record:
                                    print(f"Package {pkgname} {version} has already been analyzed, skipping...")
                                    if self.task_logger and self.current_task_id:
                                        self.task_logger.add_package_result(
                                            self.current_task_id,
                                            package_name=pkgname,
                                            version=version,
                                            status="skipped",
                                            download_link=selected_link,
                                            error="Already analyzed in database"
                                        )
                                    self.processed_packages.add(title)
                                    continue
                                
                                print(f"Selected package format: {selected_filename}")
                                
                                pkg_start_time = datetime.now()
                                download_time = pkg_start_time.isoformat()
                                
                                save_path = download_pkg(str(self.download_dir), pkgname, version, selected_filename, selected_link)
                                print(f"Package saved to: {save_path}")
                                
                                package_metadata = {
                                    "download_link": selected_link,
                                    "author": author or package_info.get("author", "") if package_info else author,
                                    "description": description or package_info.get("summary", "") if package_info else description,
                                    "publish_time": publish_time,
                                    "download_time": download_time
                                }
                                
                                self.detectpkg(save_path, pkgname, version, str(self.unzip_dir), package_metadata)
                                print("Detection done")
                                
                                pkg_end_time = datetime.now()
                                pkg_duration = (pkg_end_time - pkg_start_time).total_seconds()

                                detection_record = db.get_package_record(pkgname, version, "pypi")

                                # Reclaim disk BEFORE task logging so a logging
                                # failure can never leave package files behind.
                                cleanup_package_files(
                                    detection_record,
                                    str(self.download_dir),
                                    str(self.unzip_dir),
                                    pkgname,
                                    version,
                                )

                                if self.task_logger and self.current_task_id:
                                    detection_results = {}
                                    if detection_record:
                                        detection_results = detection_record.get('detection_results', {})

                                    self.task_logger.add_package_result(
                                        self.current_task_id,
                                        package_name=pkgname,
                                        version=version,
                                        status="success",
                                        download_link=selected_link,
                                        detection_results=detection_results,
                                        start_time=pkg_start_time,
                                        end_time=pkg_end_time,
                                        duration=pkg_duration
                                    )

                                self.processed_packages.add(title)
                                
                            except Exception as e:
                                print(f"Error processing {selected_filename}: {e}")
                                if self.task_logger and self.current_task_id:
                                    self.task_logger.add_package_result(
                                        self.current_task_id,
                                        package_name=pkgname,
                                        version=version if 'version' in locals() else "unknown",
                                        status="failed",
                                        download_link=selected_link if 'selected_link' in locals() else None,
                                        error=str(e)
                                    )
                                    self.task_logger.add_error(
                                        self.current_task_id,
                                        error_type="detection",
                                        message=str(e),
                                        package_name=pkgname
                                    )
                        else:
                            print(f"No valid download link found for {pkgname}")
                            if self.task_logger and self.current_task_id:
                                self.task_logger.add_package_result(
                                    self.current_task_id,
                                    package_name=pkgname,
                                    version="unknown",
                                    status="failed",
                                    error="No valid download link found"
                                )
                                self.task_logger.add_error(
                                    self.current_task_id,
                                    error_type="download",
                                    message="No valid download link found",
                                    package_name=pkgname
                                )
                    except Exception as e:
                        print(f"Error processing download links: {e}")
                        if self.task_logger and self.current_task_id:
                            self.task_logger.add_package_result(
                                self.current_task_id,
                                package_name=pkgname,
                                version="unknown",
                                status="failed",
                                error=f"Error processing download links: {str(e)}"
                            )
                            self.task_logger.add_error(
                                self.current_task_id,
                                error_type="download",
                                message=str(e),
                                package_name=pkgname
                            )
                else:
                    print(f"No downloadable files discovered for {pkgname}")
                    if self.task_logger and self.current_task_id:
                        self.task_logger.add_package_result(
                            self.current_task_id,
                            package_name=pkgname,
                            version="unknown",
                            status="failed",
                            error="No downloadable files discovered"
                        )
                        self.task_logger.add_error(
                            self.current_task_id,
                            error_type="download",
                            message="No downloadable files discovered",
                            package_name=pkgname
                        )
            
            if self.task_logger and self.current_task_id:
                self.task_logger.complete_task(self.current_task_id, status="completed")
        except Exception as e:
            print(f"Unexpected error in parse_data: {e}")
            if self.task_logger and self.current_task_id:
                self.task_logger.fail_task(self.current_task_id, f"Unexpected error: {str(e)}")

    def get_latest_release_from_json(self, pkgname: str) -> Tuple[Optional[str], Optional[Dict], Dict]:
        """
        Fetch the latest release file information for a package directly from the PyPI JSON API.
        Returns (version, selected_file_dict, package_info_dict)
        """
        api_url = f"https://pypi.org/pypi/{pkgname}/json"
        try:
            response = requests.get(api_url, timeout=15)
            if response.status_code != 200:
                print(f"Failed to fetch PyPI JSON for {pkgname}: HTTP {response.status_code}")
                return None, None, {}
            
            data = response.json()
            package_info = data.get("info", {}) or {}
            releases = data.get("releases", {}) or {}
            version = package_info.get("version")
            
            files = releases.get(version, []) if version else []
            if not files:
                for candidate_version in sorted(releases.keys(), reverse=True):
                    candidate_files = releases.get(candidate_version, [])
                    if candidate_files:
                        version = candidate_version
                        files = candidate_files
                        break
            
            if not files:
                files = data.get("urls", [])
            
            selected_file = self._select_release_file(files)
            return version, selected_file, package_info
        except Exception as e:
            print(f"Error fetching PyPI JSON for {pkgname}: {e}")
            return None, None, {}

    def _select_release_file(self, files):
        if not files:
            return None
        priority_exts = [self.extension_tar, self.extension_zip, self.extension_whl]
        for ext in priority_exts:
            for file_info in files:
                filename = file_info.get("filename", "")
                url = file_info.get("url")
                if filename and filename.endswith(ext) and url:
                    return file_info
        for file_info in files:
            if file_info.get("filename") and file_info.get("url"):
                return file_info
        return None

    def _infer_version_from_filename(self, pkgname: str, filename: Optional[str]) -> Optional[str]:
        """Version from a distribution file name (PEP 427 wheel / PEP 625 sdist).

        Only a fallback for when the JSON API gave no version. Parsed with
        ``packaging`` so the wheel tags (``-py3-none-any``) never end up in the
        version; anything it cannot parse returns None instead of a guess.
        """
        if not filename:
            return None
        from packaging.utils import (parse_wheel_filename, parse_sdist_filename,
                                     canonicalize_name)
        try:
            if filename.endswith(self.extension_whl):
                name, version, _build, _tags = parse_wheel_filename(filename)
            elif filename.endswith(self.extension_tar) or filename.endswith(self.extension_zip):
                name, version = parse_sdist_filename(filename)
            else:
                return None
        except Exception:
            return None
        if canonicalize_name(name) != canonicalize_name(pkgname):
            return None
        return str(version)
        prefix = f"{pkgname}-"
        if filename.startswith(prefix):
            trimmed = filename[len(prefix):]
            if trimmed.endswith(self.extension_tar):
                return trimmed[:-len(self.extension_tar)]
            if trimmed.endswith(self.extension_whl):
                return trimmed[:-len(self.extension_whl)]
            if trimmed.endswith(self.extension_zip):
                return trimmed[:-len(self.extension_zip)]
            if "." in trimmed:
                return trimmed.rsplit(".", 1)[0]
            return trimmed
        return None