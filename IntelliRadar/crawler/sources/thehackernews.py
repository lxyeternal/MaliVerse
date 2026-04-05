"""
The Hacker News crawler - cybersecurity news with keyword filtering
Integrated link collection, content extraction and LLM analysis.
Requires Selenium (Cloudflare protection). Incremental crawling with keyword filter.

Source: https://thehackernews.com/
Focus: Supply chain attacks, malicious packages, VSCode/MCP/AI skills security
Strategy: Crawl all posts but only LLM-analyze those matching security keywords.
"""

import time
import os
from datetime import datetime
from typing import Optional
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium import webdriver
from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import get_date_only


TITLE_KEYWORDS = [
    "malware", "malicious", "supply chain", "supply-chain", "backdoor", "trojan",
    "infostealer", "info-stealer", "stealer", "typosquat",
    "npm", "pypi", "pip", "maven", "nuget", "rubygem", "crates.io", "go module",
    "package", "library", "dependency",
    "vscode", "vs code", "visual studio code", "extension", "marketplace",
    "chrome extension", "browser extension", "firefox addon",
    "mcp", "model context protocol", "ai agent", "claude", "skill",
    "clawhub", "openclaw", "clawdbot", "cursor",
    "credential theft", "data exfiltration", "reverse shell",
    "prompt injection", "tool poisoning",
]


class TheHackerNewsCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for The Hacker News with keyword-based filtering"""

    def __init__(self):
        RequestsCrawler.__init__(self, "thehackernews")
        ContentExtractor.__init__(self)
        self.name = "thehackernews"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://thehackernews.com"
        self.cutoff_date = "2026-02-26"
        self.max_pages = 30
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0,
            'links_skipped_keyword': 0
        }

    def _create_anti_detect_driver(self):
        """Create Chrome driver with anti-Cloudflare detection"""
        options = Options()
        options.add_argument("--headless=new")
        options.add_argument("--disable-gpu")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-blink-features=AutomationControlled")
        options.add_argument("--window-size=1920,1080")
        options.add_argument(
            "--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )
        options.add_experimental_option("excludeSwitches", ["enable-automation"])
        options.add_experimental_option("useAutomationExtension", False)

        current_dir = os.path.dirname(os.path.abspath(__file__))
        chromedriver_path = os.path.join(current_dir, "..", "..", "drivers", "linux", "chromedriver")
        if not os.path.exists(chromedriver_path):
            chromedriver_path = os.path.join(current_dir, "..", "..", "drivers", "macos", "chromedriver")

        service = Service(chromedriver_path)
        driver = webdriver.Chrome(service=service, options=options)
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {
            "source": 'Object.defineProperty(navigator, "webdriver", {get: () => undefined})'
        })
        driver.implicitly_wait(10)
        return driver

    def get_list_driver(self):
        if self._list_driver is None:
            self._list_driver = self._create_anti_detect_driver()
        return self._list_driver

    def get_content_driver(self):
        if self._content_driver is None:
            self._content_driver = self._create_anti_detect_driver()
        return self._content_driver

    def close_list_driver(self):
        if self._list_driver:
            try:
                self._list_driver.quit()
            except Exception:
                pass
            self._list_driver = None

    def close_content_driver(self):
        if self._content_driver:
            try:
                self._content_driver.quit()
            except Exception:
                pass
            self._content_driver = None

    def convert_date_format(self, date_str: str) -> str:
        """Convert 'Apr 05, 2026' to 'YYYY-MM-DD'"""
        try:
            d = get_date_only(date_str)
            if d and d != "None":
                return d
            dt = datetime.strptime(date_str.strip(), "%b %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            return "None"

    def _matches_keywords(self, text: str) -> bool:
        text_lower = text.lower()
        for kw in TITLE_KEYWORDS:
            if kw in text_lower:
                return True
        return False

    def _is_past_cutoff(self, date_str: str) -> bool:
        try:
            if not date_str or date_str == "None":
                return False
            return date_str < self.cutoff_date
        except Exception:
            return False

    def collect_links(self):
        """
        Collect links from The Hacker News with pagination.
        Uses anti-Cloudflare Selenium driver.

        Post structure:
          <div class="body-post">
            <a class="story-link" href="URL">
              <h2>Title</h2>
              <div class="home-desc">Excerpt...</div>
            </a>
            <span class="h-datetime">Apr 05, 2026</span>
          </div>

        Pagination: #Blog1_blog-pager-older-link
        """
        try:
            driver = self.get_list_driver()
            current_url = self.base_url
            page_num = 0

            while page_num < self.max_pages:
                driver.get(current_url)
                time.sleep(6 if page_num == 0 else 4)

                if "Just a moment" in driver.title:
                    self.logger.warning("Cloudflare challenge detected, waiting...")
                    time.sleep(10)
                    if "Just a moment" in driver.title:
                        self.logger.error("Cannot bypass Cloudflare, stopping")
                        break

                posts = driver.find_elements(By.CSS_SELECTOR, ".body-post")
                if not posts:
                    self.logger.info(f"No posts found on page {page_num}, stopping")
                    break

                self.logger.info(f"Page {page_num}: {len(posts)} posts")
                page_stopped = False

                for post in posts:
                    try:
                        try:
                            title = post.find_element(By.CSS_SELECTOR, "h2").text.strip()
                        except Exception:
                            continue

                        if not title:
                            continue

                        try:
                            link_elem = post.find_element(By.CSS_SELECTOR, "a.story-link")
                            article_url = link_elem.get_attribute("href")
                        except Exception:
                            continue

                        if not article_url or not article_url.startswith("http"):
                            continue

                        if "thehackernews.com" not in article_url:
                            continue

                        post_date = ""
                        try:
                            date_elem = post.find_element(By.CSS_SELECTOR, ".h-datetime")
                            post_date = self.convert_date_format(date_elem.text.strip())
                        except Exception:
                            pass

                        if self._is_past_cutoff(post_date):
                            self.logger.info(f"Reached cutoff date {self.cutoff_date} at {article_url}, stopping")
                            page_stopped = True
                            break

                        if self.storage.is_duplicate(article_url):
                            self.logger.info(f"Duplicate found: {article_url}, stopping")
                            page_stopped = True
                            break

                        excerpt = ""
                        try:
                            desc = post.find_element(By.CSS_SELECTOR, ".home-desc")
                            excerpt = desc.text.strip()
                        except Exception:
                            pass

                        combined_text = f"{title} {excerpt}"
                        if self._matches_keywords(combined_text):
                            self._process_relevant_article(post_date, article_url)
                        else:
                            self.storage.save_link_entry(self.name, article_url, post_date)
                            self._collected_urls.add(article_url)
                            self.stats['links_skipped_keyword'] += 1

                    except Exception as e:
                        self.logger.warning(f"Error parsing THN post: {e}")

                if page_stopped:
                    break

                try:
                    pager = driver.find_element(By.CSS_SELECTOR, "#Blog1_blog-pager-older-link")
                    next_url = pager.get_attribute("href")
                    if next_url:
                        current_url = next_url
                        page_num += 1
                        time.sleep(5)
                    else:
                        break
                except Exception:
                    self.logger.info("No more pages")
                    break

        except Exception as e:
            self.logger.error(f"Error collecting THN links: {e}")

    def _process_relevant_article(self, post_date: str, url: str):
        """Process a keyword-matched article with content extraction and LLM analysis"""
        self.stats['links_discovered'] += 1
        self.stats['links_processed'] += 1
        self._collected_urls.add(url)

        content = self.extract_content(url)
        if not content:
            self.logger.warning(f"Failed to extract content from {url}")
            self.storage.save_link_entry(self.name, url, post_date)
            self.stats['links_failed'] += 1
            return

        self.stats['content_saved'] += 1

        self.logger.info(f"Performing LLM analysis for {url}...")
        analyzer = IntelligenceAnalyzer()
        analysis_result = analyzer.analyze_content(content)

        timestamp = self.storage.save_link_with_analysis(
            self.name, url, post_date, content, analysis_result
        )
        self.logger.info(f"Successfully processed: {url} (timestamp: {timestamp})")

    def extract_content(self, url: str) -> Optional[str]:
        """Extract article content using Selenium"""
        try:
            driver = self.get_content_driver()
            driver.get(url)
            time.sleep(3)
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1)

            for selector in [".articlebody", "#articlebody", ".article-content",
                             "article", ".post-body", "#post-body"]:
                try:
                    elem = driver.find_element(By.CSS_SELECTOR, selector)
                    if elem and len(elem.text) > 100:
                        return self.parse_elements(driver, elem)
                except Exception:
                    continue

            try:
                body = driver.find_element(By.TAG_NAME, "body")
                return self.parse_elements(driver, body)
            except Exception:
                pass

            return None

        except Exception as e:
            self.logger.error(f"Error extracting content from {url}: {e}")
            return None

    def run(self) -> dict:
        from datetime import datetime
        start_time = datetime.now()
        try:
            self.logger.info("Starting The Hacker News crawler...")
            self.collect_links()
            duration = (datetime.now() - start_time).total_seconds()
            result = {
                'source': self.name,
                'status': 'success',
                'links_discovered': self.stats['links_discovered'],
                'links_processed': self.stats['links_processed'],
                'content_saved': self.stats['content_saved'],
                'links_failed': self.stats['links_failed'],
                'links_skipped_keyword': self.stats['links_skipped_keyword'],
                'duration': duration,
                'pipeline_mode': True
            }
            self.logger.info(
                f"THN crawler completed: {self.stats['links_discovered']} relevant, "
                f"{self.stats['links_skipped_keyword']} skipped (no keyword match), "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"THN crawler failed: {e}")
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
        self.close_list_driver()
        self.close_content_driver()
