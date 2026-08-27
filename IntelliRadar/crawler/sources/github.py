"""
GitHub Security Advisory crawler - integrated link collection and structured data extraction
Extracts structured vulnerability data from GitHub Security Advisories
Saves data directly as JSON without LLM analysis
"""

import time
import json
import os
import re
import requests
from pathlib import Path
from typing import Optional, Dict
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from ..base import RequestsCrawler
from configs.crawler_config import SOURCES
from ..content_extractor import ContentExtractor
from utils.time_utils import normalize_datetime, get_date_only

GHSA_RE = re.compile(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)

# API ecosystem -> the label the old page scraper used to produce, so downstream
# (analysis "Package Manager" values, merger normalization) sees identical strings.
API_ECOSYSTEM_LABELS = {
    "npm": "npm", "pip": "pip", "rubygems": "RubyGems", "maven": "Maven",
    "nuget": "NuGet", "composer": "Composer", "go": "Go", "rust": "Rust",
    "erlang": "Erlang", "actions": "GitHub Actions", "pub": "Pub",
    "swift": "Swift", "other": "Other",
}


def github_api_token() -> Optional[str]:
    """Optional GitHub token from platform settings (hot-reloaded, admin-rotatable).
    Without it the Advisory API allows only 60 requests/hour."""
    try:
        from runtime_config import get_section
        tok = ((get_section("secrets", {}) or {}).get("github_token") or "").strip()
        return tok or None
    except Exception:
        return None


def fetch_advisory_structured(url: str, token: Optional[str] = None,
                              session: Optional[requests.Session] = None) -> Optional[Dict]:
    """Fetch one advisory's structured data via the official REST API.

    Replaces the old Selenium page scrape: GitHub renamed its Primer CSS utility
    classes (px-5 -> tmp-px-5, ...) in mid-2026, which silently broke every
    class-anchored selector. The API returns the same fields as stable JSON.
    Returns the exact dict shape the old scraper produced, or None on failure
    (missing GHSA in URL, HTTP error, advisory without package vulnerabilities).
    Raises requests.HTTPError with response attached for 403/404/429 so callers
    that care (backfill) can distinguish rate limiting from gone advisories.
    """
    m = GHSA_RE.search(url)
    if not m:
        return None
    ghsa = m.group(1).upper()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    http = session or requests
    resp = http.get(f"https://api.github.com/advisories/{ghsa}", headers=headers, timeout=30)
    resp.raise_for_status()
    d = resp.json()
    vulns = d.get("vulnerabilities") or []
    if not vulns:
        return None
    pkg = vulns[0].get("package") or {}
    name = pkg.get("name")
    eco = pkg.get("ecosystem")
    if not name:
        return None
    versions = [v.get("vulnerable_version_range")
                for v in vulns
                if (v.get("package") or {}).get("name") == name and v.get("vulnerable_version_range")]
    return {
        "datetime": (d.get("published_at") or "")[:10],
        "package_name": name,
        "package_manager": API_ECOSYSTEM_LABELS.get(eco, eco),
        "versions": versions,
        "description": (d.get("description") or d.get("summary") or "").strip(),
        "ghsa_id": d.get("ghsa_id") or ghsa,
        "url": url,
    }


class GitHubCrawler(RequestsCrawler, ContentExtractor):
    """Integrated crawler for GitHub Security Advisories with structured data extraction"""
    
    def __init__(self):
        RequestsCrawler.__init__(self, "github")
        ContentExtractor.__init__(self)
        self.config = SOURCES["github"]
        self.name = "github"  # Add name attribute for compatibility
        self._content_driver = None
        self._list_driver = None
        # Statistics tracking
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }
    
    def get_content_driver(self):
        """Get or create a dedicated WebDriver for content extraction"""
        if self._content_driver is None:
            self._content_driver = super().get_content_driver()
            self._content_driver.implicitly_wait(5)
        return self._content_driver
    
    def get_list_driver(self):
        """Get or create a dedicated WebDriver for browsing article lists"""
        if self._list_driver is None:
            self._list_driver = super().get_content_driver()
            self._list_driver.implicitly_wait(5)
        return self._list_driver
    
    def close_content_driver(self):
        """Close the dedicated content driver"""
        if self._content_driver:
            try:
                self._content_driver.quit()
            except Exception:
                pass
            self._content_driver = None
    
    def close_list_driver(self):
        """Close the dedicated list driver"""
        if self._list_driver:
            try:
                self._list_driver.quit()
            except Exception:
                pass
            self._list_driver = None

    def convert_date_format(self, date_str: str) -> str:
        """Convert Socket.dev date format using unified time_utils function"""
        try:
            formatted_date = get_date_only(date_str)
            return formatted_date
        except Exception:
            return "None"
    
    def collect_links(self):
        """Collect links from GitHub Security Advisory pages using Selenium"""
        
        for ecosystem, ecosystem_config in self.config["url_pattern"].items():
            base_url = ecosystem_config["url"]
            max_pages = ecosystem_config["max_pages"]
            ecosystem_stopped = False  # 标记当前生态系统是否因重复而停止
            
            for page_index in range(1, max_pages + 1):
                if ecosystem_stopped:  # 如果当前生态系统已停止，跳出页面循环
                    break
                    
                page_url = base_url.format(page_index)
                
                try:
                    # Use Selenium for GitHub pages
                    driver = self.get_list_driver()
                    driver.get(page_url)
                    driver.implicitly_wait(10)
                    
                    # Find navigation container and items
                    navigation_container = driver.find_element(By.CLASS_NAME, "js-active-navigation-container")
                    navigation_items = navigation_container.find_elements(By.CLASS_NAME, "js-navigation-item")
                    
                    for navigation_item in navigation_items:
                        try:
                            # Extract date from relative-time element
                            datetime = navigation_item.find_element(By.TAG_NAME, "relative-time").get_attribute("datetime")
                            formatted_date = self.convert_date_format(datetime)
                            
                            # Extract link
                            href_value = navigation_item.find_element(By.TAG_NAME, "a").get_attribute("href")
                            print(f"github-{ecosystem}", formatted_date, href_value)
                            
                            # Use GitHub-specific processing method with structured data extraction
                            if not self.process_discovered_link_with_structured_data(formatted_date, href_value):
                                # Found duplicate, stop this ecosystem and move to next
                                ecosystem_stopped = True
                                break
                        
                        except Exception as e:
                            self.logger.warning(f"Error parsing GitHub navigation item for {ecosystem}: {e}")
                
                except Exception as e:
                    self.logger.error(f"Error processing GitHub {ecosystem} page {page_index}: {e}")
                
                self.delay()
            
            self.logger.info(f"✅ {ecosystem} ecosystem completed")
    
    def process_discovered_link_with_structured_data(self, post_date: str, url: str) -> bool:
        """
        GitHub-specific link processing with structured data extraction
        Returns False if duplicate found (should stop), True to continue
        """
        # Check if already processed
        if self.storage.is_duplicate(url):
            self.logger.info(f"Duplicate found: {url}")
            return False
        
        # Update statistics - link discovered
        self.stats['links_discovered'] += 1
        self.stats['links_processed'] += 1
        
        # Extract structured data from GitHub advisory
        structured_data = self.extract_github_structured_data(url)
        if not structured_data:
            self.logger.warning(f"Failed to extract structured data from {url}")
            # Still save the link even if data extraction failed
            self.storage.save_link_entry(self.name, url, post_date)
            self.stats['links_failed'] += 1
            return True
        
        # For structured data, content_saved equals links_discovered
        self.stats['content_saved'] += 1
        
        # Use Storage's unified method to ensure timestamp consistency
        timestamp = self.storage.save_github_link_with_verify_data(url, post_date, structured_data)
        
        self.logger.info(f"Successfully processed GitHub advisory: {url} (timestamp: {timestamp})")
        return True
    
    def extract_github_structured_data(self, url: str) -> Optional[Dict]:
        """Extract structured data from GitHub Security Advisory via the REST API."""
        try:
            data = fetch_advisory_structured(url, token=github_api_token(),
                                             session=self.get_session())
            if data is None:
                self.logger.warning(f"No structured data available for {url}")
            return data
        except Exception as e:
            self.logger.error(f"Error extracting GitHub structured data from {url}: {e}")
            return None
    
    
    def run(self) -> dict:
        """
        Main method to execute the complete GitHub Security Advisory crawling pipeline:
        1. Collect links from GitHub Advisory pages
        2. Extract structured data from each advisory
        3. Save data as timestamped verify JSON files
        
        Returns:
            dict: Summary of the crawling results
        """
        from datetime import datetime
        start_time = datetime.now()
        
        try:
            self.logger.info("🚀 Starting GitHub Security Advisory crawler pipeline...")
            
            # Step 1: Collect links with integrated structured data extraction
            self.collect_links()
            
            # Calculate duration
            duration = (datetime.now() - start_time).total_seconds()
            
            # Generate summary with correct field names for TaskLogger
            result = {
                'source': self.name,
                'status': 'success',
                'links_discovered': self.stats['links_discovered'],
                'links_processed': self.stats['links_processed'],
                'content_saved': self.stats['content_saved'],  # Same as links_discovered for structured data
                'links_failed': self.stats['links_failed'],
                'duration': duration,
                'pipeline_mode': True
            }
            
            self.logger.info(f"✅ GitHub crawler completed: {self.stats['links_discovered']} discovered, "
                           f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed")
            return result
            
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            error_msg = f"❌ GitHub crawler failed: {e}"
            self.logger.error(error_msg)
            return {
                'source': self.name,
                'status': 'failed',
                'links_discovered': self.stats['links_discovered'],
                'links_processed': self.stats['links_processed'],
                'content_saved': self.stats['content_saved'],
                'links_failed': self.stats['links_failed'],
                'duration': duration,
                'error': str(e)
            }
        
        finally:
            self.cleanup()
    
    def cleanup(self):
        """Clean up resources after crawling"""
        self.close_content_driver()