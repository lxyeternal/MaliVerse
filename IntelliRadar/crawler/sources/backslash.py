"""
Backslash Security blog crawler - MCP server security research
Integrated link collection, content extraction and LLM analysis.
Webflow CMS site - JS-rendered, requires Selenium for listing and content.

Source: https://www.backslash.security/blog
Focus: MCP server vulnerabilities, AI agent skills security, vibe coding security
Pagination: ?f66e53b0_page=N
"""

import time
import re
from datetime import datetime
from typing import Optional
from selenium.webdriver.common.by import By
from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import get_date_only


class BackslashCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Backslash Security blog - MCP and AI agent security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "backslash")
        ContentExtractor.__init__(self)
        self.name = "backslash"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://www.backslash.security"
        self.listing_url = "https://www.backslash.security/blog"
        self.max_pages = 5
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }

    def get_list_driver(self):
        if self._list_driver is None:
            self._list_driver = super().get_content_driver()
            self._list_driver.implicitly_wait(5)
        return self._list_driver

    def get_content_driver(self):
        if self._content_driver is None:
            self._content_driver = super().get_content_driver()
            self._content_driver.implicitly_wait(5)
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
        """Convert 'March 25, 2026' to 'YYYY-MM-DD'"""
        try:
            d = get_date_only(date_str)
            if d and d != "None":
                return d
            dt = datetime.strptime(date_str.strip(), "%B %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            return "None"

    def collect_links(self):
        """
        Collect links from Backslash Security blog using Selenium.

        DOM structure after rendering:
          div.w-dyn-list > div.w-dyn-items > div.w-dyn-item
            > a[href="/blog/slug"]
              > h3 (title)
              > div (date: "March 25, 2026")

        Pagination: ?f66e53b0_page=N
        """
        try:
            driver = self.get_list_driver()

            for page_num in range(1, self.max_pages + 1):
                if page_num == 1:
                    page_url = self.listing_url
                else:
                    page_url = f"{self.listing_url}?f66e53b0_page={page_num}"

                driver.get(page_url)
                time.sleep(5)

                try:
                    list_container = driver.find_element(By.CSS_SELECTOR, ".collection-list-pricing .w-dyn-items")
                except Exception:
                    self.logger.warning(f"Cannot find .collection-list-pricing on page {page_num}, stopping")
                    break

                post_items = list_container.find_elements(By.CSS_SELECTOR, ".w-dyn-item")

                if not post_items:
                    self.logger.info(f"No posts on page {page_num}, stopping")
                    break

                self.logger.info(f"Page {page_num}: {len(post_items)} posts")

                found_on_page = 0
                page_stopped = False

                for item in post_items:
                    try:
                        try:
                            link = item.find_element(By.CSS_SELECTOR, "a[href*='/blog/']")
                        except Exception:
                            continue

                        href = link.get_attribute("href") or ""
                        if not href:
                            continue

                        try:
                            title_elem = link.find_element(By.TAG_NAME, "h3")
                            title = title_elem.text.strip()
                        except Exception:
                            continue

                        if not title:
                            continue

                        post_date = ""
                        try:
                            date_div = link.find_element(By.CSS_SELECTOR, ".row.align-left")
                            date_text = date_div.text.strip()
                            date_match = re.search(r'([A-Z][a-z]+ \d{1,2}, \d{4})', date_text)
                            if date_match:
                                post_date = self.convert_date_format(date_match.group(1))
                        except Exception:
                            for div in link.find_elements(By.TAG_NAME, "div"):
                                date_match = re.search(r'([A-Z][a-z]+ \d{1,2}, \d{4})', div.text.strip())
                                if date_match:
                                    post_date = self.convert_date_format(date_match.group(1))
                                    break

                        if not post_date:
                            continue

                        if not href.startswith("http"):
                            full_url = self.base_url + href
                        else:
                            full_url = href

                        if not self.process_discovered_link_with_analysis(post_date, full_url):
                            self.logger.info(f"Duplicate found at {full_url}, stopping collection")
                            page_stopped = True
                            break

                        found_on_page += 1

                    except Exception as e:
                        self.logger.warning(f"Error parsing Backslash blog entry: {e}")

                if page_stopped:
                    return

                if found_on_page == 0:
                    self.logger.info(f"No new posts on page {page_num}, stopping")
                    break

                self.delay()

        except Exception as e:
            self.logger.error(f"Error collecting Backslash links: {e}")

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

    # Webflow blog: the post body is the .w-richtext block (the old article/main/
    # .rich-text-block selectors no longer exist on the page).
    CONTENT_SELECTORS = (".w-richtext", ".rich-text-block", "article", "main")

    def extract_content(self, url: str) -> Optional[str]:
        content = self.extract_article_http(url, self.CONTENT_SELECTORS)
        if content:
            return content
        self.logger.info(f"HTTP extraction empty for {url}, falling back to Selenium")
        return self._extract_content_selenium(url)

    def _extract_content_selenium(self, url: str) -> Optional[str]:
        """Extract article content using Selenium"""
        try:
            driver = self.get_content_driver()
            driver.get(url)
            time.sleep(2)
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1)

            for selector in ["article", "main", ".blog-content", ".post-content", ".rich-text-block"]:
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
            self.logger.info("Starting Backslash Security crawler...")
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
                f"Backslash crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Backslash crawler failed: {e}")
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
