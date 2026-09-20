"""
Datadog Security Labs crawler - supply chain security research
Integrated link collection, content extraction and LLM analysis.
Static HTML, HTTP requests for listing. Selenium for content extraction.

Source: https://securitylabs.datadoghq.com/articles/
Focus: npm/PyPI/VSCode malicious packages, supply chain attacks, threat research
Note: This is separate from the existing datadoghq crawler which covers the main Datadog blog.
"""

import time
import re
import os
from datetime import datetime
from typing import Optional
from bs4 import BeautifulSoup
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import get_date_only


# A listing can pin an older post above newer ones, so one already-collected entry
# is not proof the rest are known. Stop only after this many consecutive duplicates —
# duplicate checks hit an in-memory set, so scanning a whole listing page costs nothing.
MAX_CONSECUTIVE_DUPES = 25


class DatadogSecLabsCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Datadog Security Labs - supply chain security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "datadogseclabs")
        ContentExtractor.__init__(self)
        self.name = "datadogseclabs"
        self._content_driver = None
        self.base_url = "https://securitylabs.datadoghq.com"
        self.listing_url = "https://securitylabs.datadoghq.com/articles/"
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }

    def get_content_driver(self):
        if self._content_driver is None:
            self._content_driver = super().get_content_driver()
            self._content_driver.implicitly_wait(5)
        return self._content_driver

    def close_content_driver(self):
        if self._content_driver:
            try:
                self._content_driver.quit()
            except Exception:
                pass
            self._content_driver = None

    def convert_date_format(self, date_str: str) -> str:
        """Convert 'March 31, 2026' to 'YYYY-MM-DD'"""
        try:
            d = get_date_only(date_str)
            if d and d != "None":
                return d
            # Manual parse for "Month DD, YYYY"
            dt = datetime.strptime(date_str.strip(), "%B %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            return "None"

    def collect_links(self):
        """
        Collect article links from Datadog Security Labs.
        Static HTML, all articles on one page.

        Structure:
          <li>
            <p>category</p>
            <p>March 31, 2026</p>           ← date
            <h3><a href="/articles/slug/">Title</a></h3>  ← link + title
            <ul><li><a>tags</a></li></ul>
          </li>
        """
        soup = self.get_soup(self.listing_url)
        if not soup:
            self.logger.error("Failed to fetch Datadog Security Labs listing page")
            return

        # Find all article links inside h3 > a or h2 > a
        consecutive_dupes = 0
        for heading in soup.find_all(["h2", "h3"]):
            try:
                link_elem = heading.find("a", href=True)
                if not link_elem:
                    continue

                href = link_elem.get("href", "")
                if not href.startswith("/articles/"):
                    continue

                title = link_elem.text.strip()
                if not title:
                    continue

                # Build full URL
                full_url = self.base_url + href

                # Find date - it's in a <p> sibling before this heading
                post_date = ""
                parent = heading.parent
                if parent:
                    paragraphs = parent.find_all("p")
                    for p in paragraphs:
                        text = p.text.strip()
                        # Match date pattern like "March 31, 2026"
                        if re.match(r'^[A-Z][a-z]+ \d{1,2}, \d{4}$', text):
                            post_date = self.convert_date_format(text)
                            break

                # Duplicates: the listing is newest-first apart from pinned/featured
                # entries, so tolerate a few before concluding we are up to date.
                if not self.process_discovered_link_with_analysis(post_date, full_url):
                    consecutive_dupes += 1
                    if consecutive_dupes >= MAX_CONSECUTIVE_DUPES:
                        self.logger.info(
                            f"{consecutive_dupes} consecutive duplicates (last: {full_url}), stopping")
                        return
                    continue
                consecutive_dupes = 0

            except Exception as e:
                self.logger.warning(f"Error parsing Datadog Security Labs entry: {e}")

    def process_discovered_link_with_analysis(self, post_date: str, url: str) -> bool:
        """Process link with content extraction and LLM analysis.
        Returns False if duplicate (should stop), True to continue."""
        if self.storage.is_duplicate(url):
            self.logger.info(f"Duplicate found: {url}")
            return False

        self.stats['links_discovered'] += 1
        self.stats['links_processed'] += 1

        content = self.extract_content(url)
        if not content:
            self.logger.warning(f"Failed to extract content from {url}")
            self.storage.save_link_entry(self.name, url, post_date)
            self.stats['links_failed'] += 1
            return True

        self.stats['content_saved'] += 1

        self.logger.info(f"Performing LLM analysis for {url}...")
        analyzer = IntelligenceAnalyzer()
        analysis_result = analyzer.analyze_content(content)

        timestamp = self.storage.save_link_with_analysis(
            self.name, url, post_date, content, analysis_result
        )

        self.logger.info(f"Successfully processed: {url} (timestamp: {timestamp})")
        return True

    def extract_content(self, url: str) -> Optional[str]:
        """Extract article content using Selenium"""
        try:
            driver = self.get_content_driver()
            driver.get(url)
            time.sleep(2)
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1)

            for selector in ["article", "main", ".article-content", ".post-content"]:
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
            self.logger.info("Starting Datadog Security Labs crawler...")
            self.collect_links()
            duration = (datetime.now() - start_time).total_seconds()
            result = {
                'source': self.name,
                'status': 'success',
                'links_discovered': self.stats['links_discovered'],
                'links_processed': self.stats['links_processed'],
                'content_saved': self.stats['content_saved'],
                'links_failed': self.stats['links_failed'],
                'duration': duration,
                'pipeline_mode': True
            }
            self.logger.info(
                f"Datadog Security Labs crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Datadog Security Labs crawler failed: {e}")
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
        self.close_content_driver()
