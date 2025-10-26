import os
import requests
import xml.etree.ElementTree as ET
from pathlib import Path
from datetime import datetime
from configs.config import MonitorConfig
from database import get_db_manager, PyGuardTaskLogger
from crawler.utils import download_pkg, depresspkg
from crawler.extract_link import PyPIPageParserWebDriver
from crawler.cascade_tools import CascadeToos


class ReleaseCollector:
    def __init__(self, url, data_dir=None, task_logger=None):
        self.url = url
        self.extension_tar = ".tar.gz"
        self.extension_zip = ".zip"
        self.extension_whl = ".whl"
        
        if data_dir is None:
            MonitorConfig.ensure_monitor_dirs()
            self.download_dir = MonitorConfig.MONITOR_RELEASE_DIR
            self.unzip_dir = MonitorConfig.MONITOR_UNZIP_DIR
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
            response = requests.get(self.url)
            if response.status_code == 200:
                return response.content
            else:
                print("Failed to fetch data from the URL.")
        except requests.exceptions.RequestException as e:
            print("Error: ", str(e))


    def detectpkg(self, fullpath, pkgname, version, unzip_dir, package_metadata=None):
        unzip_path = depresspkg(fullpath, pkgname, version, unzip_dir)
        self.sascadetoos.detect_main("release", pkgname, version, fullpath, unzip_path, package_metadata)


    def parse_data(self, data):
        try:
            db = get_db_manager()
            root = ET.fromstring(data)
            items = root.findall(".//item")
            
            if self.task_logger:
                self.current_task_id = self.task_logger.create_task(
                    task_type="scheduled",
                    trigger_source="cron"
                )
                self.task_logger.update_total_packages(self.current_task_id, len(items))
            
            for item in items:
                title = item.find("title").text
                if title in self.processed_packages:
                    continue
                
                pkgname = title.replace(" added to PyPI", "")
                link = item.find("link").text
                
                description_elem = item.find("description")
                description = description_elem.text if description_elem is not None else ""
                author_elem = item.find("author")
                author = author_elem.text if author_elem is not None else ""
                pubdate_elem = item.find("pubDate")
                publish_time = pubdate_elem.text if pubdate_elem is not None else ""
                
                print(f"Processing new release: {title}")
                
                parser = PyPIPageParserWebDriver(link + "#files")
                download_links = parser.get_download_link()
                print(f"Download links: {download_links}")
                
                if download_links:
                    try:
                        selected_filename = None
                        selected_link = None
                        
                        for ext in [self.extension_tar, self.extension_zip, self.extension_whl]:
                            for filename, download_link in download_links.items():
                                if filename.endswith(ext):
                                    selected_filename = filename
                                    selected_link = download_link
                                    break
                            if selected_filename:
                                break
                        
                        if not selected_filename and download_links:
                            selected_filename, selected_link = next(iter(download_links.items()))
                        
                        if selected_filename and selected_link:
                            try:
                                version = selected_filename.replace(pkgname+"-", "").replace(self.extension_tar, "").replace(self.extension_whl, "").replace(self.extension_zip, "")
                                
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
                                
                                print(f"Selected package format: {selected_filename} (from {len(download_links)} available formats)")
                                
                                pkg_start_time = datetime.now()
                                download_time = pkg_start_time.isoformat()
                                
                                save_path = download_pkg(str(self.download_dir), pkgname, version, selected_filename, selected_link)
                                print(f"Package saved to: {save_path}")
                                
                                package_metadata = {
                                    "download_link": selected_link,
                                    "author": author,
                                    "description": description,
                                    "publish_time": publish_time,
                                    "download_time": download_time
                                }
                                
                                self.detectpkg(save_path, pkgname, version, str(self.unzip_dir), package_metadata)
                                print("Detection done")
                                
                                pkg_end_time = datetime.now()
                                pkg_duration = (pkg_end_time - pkg_start_time).total_seconds()
                                
                                if self.task_logger and self.current_task_id:
                                    detection_record = db.get_package_record(pkgname, version, "pypi")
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
            
            if self.task_logger and self.current_task_id:
                self.task_logger.complete_task(self.current_task_id, status="completed")
        except ET.ParseError as e:
            print("Error parsing XML data: ", str(e))
            if self.task_logger and self.current_task_id:
                self.task_logger.fail_task(self.current_task_id, f"Error parsing XML data: {str(e)}")
        except Exception as e:
            print(f"Unexpected error in parse_data: {e}")
            if self.task_logger and self.current_task_id:
                self.task_logger.fail_task(self.current_task_id, f"Unexpected error: {str(e)}")