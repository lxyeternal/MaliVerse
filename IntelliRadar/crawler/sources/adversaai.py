"""
Adversa AI blog crawler - MCP and Agentic AI security research
Integrated link collection, content extraction and LLM analysis.
WordPress site with JS rendering. Requires Selenium for listing and content.

Source: https://adversa.ai/blog
Focus: Monthly MCP Security Digests, Agentic AI security, OpenClaw attacks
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


class AdversaAICrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Adversa AI blog - MCP and Agentic AI security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "adversaai")
        ContentExtractor.__init__(self)
        self.name = "adversaai"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://adversa.ai"
        self.blog_url = "https://adversa.ai/blog"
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
        """Convert 'APRIL 2, 2026' or 'MARCH 31, 2026' to 'YYYY-MM-DD'"""
        try:
            cleaned = date_str.strip()
            d = get_date_only(cleaned)
            if d and d != "None":
                return d
            dt = datetime.strptime(cleaned, "%B %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            pass
        try:
            dt = datetime.strptime(date_str.strip().title(), "%B %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            return "None"

    def collect_links(self):
        """
        Collect blog post links using Selenium.
        WordPress with JS rendering.

        Structure (after rendering):
          <article>
            <h3><a href="/blog/slug/">Title</a></h3>
            text contains: "APRIL 2, 2026" (date in uppercase)
          </article>
        """
        try:
            driver = self.get_list_driver()
            driver.get(self.blog_url)
            time.sleep(5)

            for _ in range(5):
                driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                time.sleep(2)

            articles = driver.find_elements(By.CSS_SELECTOR, "article")
            self.logger.info(f"Found {len(articles)} article elements")

            for article in articles:
                try:
                    blog_links = article.find_elements(By.CSS_SELECTOR, "a[href*='/blog/']")
                    if not blog_links:
                        continue

                    full_url = None
                    for bl in blog_links:
                        href = bl.get_attribute("href") or ""
                        if "pinterest.com" in href:
                            continue
                        if "/blog/" in href and href.startswith("http"):
                            full_url = href
                            break

                    if not full_url:
                        continue

                    if full_url.rstrip("/") == self.blog_url:
                        continue

                    try:
                        h3 = article.find_element(By.TAG_NAME, "h3")
                        title = h3.text.strip()
                    except Exception:
                        title = ""

                    if not title:
                        continue

                    post_date = ""
                    article_text = article.text
                    date_match = re.search(
                        r'([A-Z]+\s+\d{1,2},\s+\d{4})',
                        article_text
                    )
                    if date_match:
                        post_date = self.convert_date_format(date_match.group(1))

                    if not self.process_discovered_link_with_analysis(post_date, full_url):
                        self.logger.info(f"Duplicate found at {full_url}, stopping collection")
                        return

                except Exception as e:
                    self.logger.warning(f"Error parsing Adversa AI article: {e}")

        except Exception as e:
            self.logger.error(f"Error collecting Adversa AI links: {e}")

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
            time.sleep(3)
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1)

            for selector in [".entry-content", ".post-content", "article",
                             ".wp-block-post-content", "main"]:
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
            self.logger.info("Starting Adversa AI crawler...")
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
                f"Adversa AI crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Adversa AI crawler failed: {e}")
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
