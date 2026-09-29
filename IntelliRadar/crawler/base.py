"""
Base crawler class with common functionality
"""

import time
import logging
from abc import ABC, abstractmethod
from datetime import datetime
from typing import List, Dict, Optional, Callable
from pathlib import Path
import os
import sys

import requests
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from bs4 import BeautifulSoup

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
from configs.crawler_config import config
from utils.time_utils import get_current_collected_at

from database.mongodb_manager import MongoDBStorageManager as StorageManager


class BaseCrawler(ABC):
    """Base class for all crawlers"""
    
    def __init__(self, source_name: str, enable_content_processing: bool = True):
        self.source_name = source_name
        self.logger = logging.getLogger(f"crawler.{source_name}")
        self._setup_logging()
        self.storage = StorageManager()
        self.enable_content_processing = enable_content_processing
        self._collected_urls = self.storage.load_existing_links(source_name)
        
        self.stats = {
            'links_discovered': 0,
            'links_processed': 0,
            'links_failed': 0,
            'content_saved': 0
        }


    def _setup_logging(self):
        """Setup logging configuration"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )


    def is_url_collected(self, url: str) -> bool:
        """Check if URL was already collected"""
        return url in self._collected_urls


    def process_discovered_link(self, date: str, url: str, content_extractor: Optional[Callable] = None) -> bool:
        """
        Pipeline processing: check if new, save link, and optionally process content immediately
        Returns False if already collected (signal to stop)
        """
        if self.is_url_collected(url):
            self.logger.debug(f"URL already collected: {url}")
            return False
            
        self.stats['links_discovered'] += 1
        self._collected_urls.add(url)
        
        if self.enable_content_processing and content_extractor:
            try:
                content = content_extractor(url)
                if content:
                    timestamp = self.storage.save_link_entry(
                        source=self.source_name,
                        url=url,
                        post_date=date,
                        content=content
                    )
                    self.stats['content_saved'] += 1
                    self.logger.info(f"✓ Content processed for: {url} -> {timestamp}")
                else:
                    self.storage.save_link_entry(
                        source=self.source_name,
                        url=url,
                        post_date=date
                    )
                    self.stats['links_failed'] += 1
                    self.logger.warning(f"✗ Content extraction failed: {url}")
                    
                self.stats['links_processed'] += 1
                
            except Exception as e:
                self.storage.save_link_entry(
                    source=self.source_name,
                    url=url,
                    post_date=date
                )
                self.stats['links_failed'] += 1
                self.logger.error(f"✗ Error processing {url}: {e}")
        else:
            self.storage.save_link_entry(
                source=self.source_name,
                url=url,
                post_date=date
            )
            self.logger.info(f"New link discovered: {url}")
        
        return True


    def save_link_only(self, date: str, url: str) -> bool:
        """Save discovered link without processing content"""
        if self.is_url_collected(url):
            self.logger.info(f"URL already collected, stopping: {url}")
            return False
            
        self.storage.save_link_entry(
            source=self.source_name,
            url=url,
            post_date=date
        )
        
        self._collected_urls.add(url)
        self.logger.info(f"Saved new link: {url}")
        return True


    def get_session(self) -> requests.Session:
        """Get configured requests session"""
        session = requests.Session()
        session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36'
        })
        session.hooks['response'].append(self._fix_text_encoding)
        return session

    @staticmethod
    def _fix_text_encoding(response, *args, **kwargs):
        """When the server sends no charset, requests decodes `.text` as ISO-8859-1 (RFC 2616
        default) and UTF-8 pages come out as mojibake ("â\x80\x94", broken CJK). Modern
        HTML/XML/JSON is UTF-8, so default to it; a charset the server does declare wins.
        Only affects `.text`; `.content` / `.json()` are untouched."""
        ctype = (response.headers.get('content-type') or '').lower()
        if 'charset' not in ctype and any(t in ctype for t in ('text/', 'xml', 'json', 'javascript')):
            response.encoding = 'utf-8'
        return response


    def get_link_driver(self) -> webdriver.Chrome:
        """Get configured Chrome driver for link collection using local chromedriver"""
        options = Options()
        options.add_argument("--headless")
        options.add_argument("--disable-gpu")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-blink-features=AutomationControlled")
        options.add_argument("--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
        
        import os
        current_dir = os.path.dirname(os.path.abspath(__file__))
        chromedriver_path = os.path.join(current_dir, "../drivers/linux/chromedriver")
        
        service = Service(chromedriver_path)
        driver = webdriver.Chrome(service=service, options=options)
        driver.implicitly_wait(10)
        
        return driver


    def get_content_driver(self) -> webdriver.Chrome:
        """Get configured Chrome driver for content extraction using local chromedriver"""
        options = Options()
        options.add_argument("--headless")
        options.add_argument("--disable-gpu")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-blink-features=AutomationControlled")
        options.add_argument("--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
        
        import os
        current_dir = os.path.dirname(os.path.abspath(__file__))
        chromedriver_path = os.path.join(current_dir, "../drivers/linux/chromedriver")
        
        service = Service(chromedriver_path)
        driver = webdriver.Chrome(service=service, options=options)
        driver.implicitly_wait(10)
        
        return driver


    def parse_date(self, date_str: str) -> str:
        """Parse and normalize date string"""
        try:
            for fmt in ["%b %d, %Y", "%B %d, %Y", "%Y-%m-%d"]:
                try:
                    date_obj = datetime.strptime(date_str.strip(), fmt)
                    return date_obj.strftime("%Y-%m-%d")
                except ValueError:
                    continue
            
            return date_str.strip()
            
        except Exception:
            return "None"


    def delay(self):
        """Add delay between requests"""
        time.sleep(config.REQUEST_DELAY)


    @abstractmethod
    def collect_links(self) -> int:
        """Collect links from this source. Returns number of links found."""
        pass


    def extract_content(self, url: str) -> Optional[str]:
        """
        Extract content from a URL. Override this method in subclasses 
        to provide content extraction functionality.
        """
        return None


    def run(self) -> Dict[str, any]:
        """Run the crawler and return results"""
        start_time = datetime.now()
        self.logger.info(f"Starting {self.source_name} crawler")
        
        try:
            links_count = self.collect_links()
            
            result = {
                'source': self.source_name,
                'status': 'success',
                'links_discovered': self.stats['links_discovered'],
                'links_processed': self.stats['links_processed'], 
                'links_failed': self.stats['links_failed'],
                'content_saved': self.stats['content_saved'],
                'duration': (datetime.now() - start_time).total_seconds(),
                'timestamp': get_current_collected_at(),
                'pipeline_mode': self.enable_content_processing
            }
            
            if self.enable_content_processing:
                self.logger.info(f"✓ {self.source_name}: {self.stats['links_discovered']} discovered, "
                               f"{self.stats['content_saved']} content saved, {self.stats['links_failed']} failed")
            else:
                self.logger.info(f"✓ {self.source_name}: {links_count} links collected")
            
            return result
            
        except Exception as e:
            result = {
                'source': self.source_name,
                'status': 'error',
                'error': str(e),
                'duration': (datetime.now() - start_time).total_seconds(),
                'timestamp': datetime.now().isoformat()
            }
            
            self.logger.error(f"Error in {self.source_name}: {e}")
            return result


class RequestsCrawler(BaseCrawler):
    """Base class for crawlers using requests library"""
    
    def __init__(self, source_name: str):
        super().__init__(source_name)
        self.session = self.get_session()


    def get_soup(self, url: str) -> Optional[BeautifulSoup]:
        """Get BeautifulSoup object for URL"""
        try:
            response = self.session.get(url, timeout=config.TIMEOUT)
            response.raise_for_status()
            return BeautifulSoup(response.text, 'html.parser')
        except Exception as e:
            self.logger.error(f"Failed to get soup for {url}: {e}")
            return None

    FLARESOLVERR_URL = os.getenv("FLARESOLVERR_URL", "http://flaresolverr:8191/v1")

    def _fetch_via_flaresolverr(self, url: str, max_timeout_ms: int = 90000) -> Optional[str]:
        """Render a page through the FlareSolverr sidecar (gets past Cloudflare's JS
        challenge, which blocks both requests and our headless Chrome). HTML or None."""
        try:
            resp = requests.post(
                self.FLARESOLVERR_URL,
                json={"cmd": "request.get", "url": url, "maxTimeout": max_timeout_ms},
                timeout=max_timeout_ms / 1000 + 30,
            )
            payload = resp.json()
            solution = payload.get("solution") or {}
            if payload.get("status") == "ok" and solution.get("status") == 200:
                return solution.get("response")
            self.logger.warning(
                f"FlareSolverr returned {payload.get('status')}/{solution.get('status')} for {url}")
        except Exception as e:
            self.logger.error(f"FlareSolverr request failed for {url}: {e}")
        return None

    def extract_article_http(self, url: str, selectors, min_chars: int = 100,
                             timeout: Optional[int] = None, flaresolverr: bool = False) -> Optional[str]:
        """Article text from a server-rendered page: the first selector whose text is at
        least `min_chars` long, flattened with ContentExtractor.soup_to_text. Returns None
        (caller falls back to Selenium) when the page cannot be fetched or no selector
        matches. Most article pages are server-rendered; headless Chrome timing out or
        being blocked was the main cause of articles saved without content.
        flaresolverr: when the plain request is refused (Cloudflare), retry the page
        through the FlareSolverr sidecar before giving up."""
        soup = None
        try:
            response = self.session.get(url, timeout=timeout or config.TIMEOUT)
            response.raise_for_status()
            soup = BeautifulSoup(response.text, 'html.parser')
        except Exception as e:
            self.logger.warning(f"HTTP fetch failed for {url}: {e}")
        if soup is None and flaresolverr:
            html = self._fetch_via_flaresolverr(url)
            soup = BeautifulSoup(html, 'html.parser') if html else None
        if soup is None:
            return None
        for selector in selectors:
            elem = soup.select_one(selector)
            if elem is None:
                continue
            text = self.soup_to_text(elem)
            if text and len(text.strip()) >= min_chars:
                return text
        return None


class SeleniumCrawler(BaseCrawler):
    """Base class for crawlers using Selenium with separate drivers for links and content"""
    
    def __init__(self, source_name: str, enable_content_processing: bool = True):
        super().__init__(source_name, enable_content_processing)
        self.link_driver = None
        self.content_driver = None


    def start_link_driver(self):
        """Start Chrome driver for link collection"""
        if self.link_driver is None:
            self.link_driver = self.get_link_driver()
            self.logger.info("🔗 Link collection driver started")


    def stop_link_driver(self):
        """Stop Chrome driver for link collection"""
        if self.link_driver:
            self.link_driver.quit()
            self.link_driver = None
            self.logger.info("🔗 Link collection driver stopped")


    def start_content_driver(self):
        """Start Chrome driver for content extraction"""
        if self.content_driver is None:
            self.content_driver = self.get_content_driver()
            self.logger.info("📄 Content extraction driver started")


    def stop_content_driver(self):
        """Stop Chrome driver for content extraction"""
        if self.content_driver:
            self.content_driver.quit()
            self.content_driver = None
            self.logger.info("📄 Content extraction driver stopped")


    def get_link_page(self, url: str) -> bool:
        """Navigate to URL using link driver with error handling"""
        try:
            if self.link_driver is None:
                self.start_link_driver()
            self.link_driver.get(url)
            return True
        except Exception as e:
            self.logger.error(f"Failed to load page with link driver {url}: {e}")
            return False


    def get_content_page(self, url: str) -> bool:
        """Navigate to URL using content driver with error handling"""
        try:
            if self.content_driver is None:
                self.start_content_driver()
            self.content_driver.get(url)
            return True
        except Exception as e:
            self.logger.error(f"Failed to load page with content driver {url}: {e}")
            return False


    def run(self) -> Dict[str, any]:
        """Override run to handle both drivers lifecycle"""
        try:
            self.start_link_driver()
            
            if self.enable_content_processing:
                self.start_content_driver()
            
            return super().run()
        finally:
            # Quit each driver independently — a hang/exception quitting one must
            # not skip the other (that was one path leaking chrome processes).
            for stop in (self.stop_link_driver, self.stop_content_driver):
                try:
                    stop()
                except Exception as e:
                    self.logger.warning(f"driver cleanup failed: {e}")
