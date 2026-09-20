"""
Invariant Labs blog crawler - MCP security research
Integrated link collection, content extraction and LLM analysis.
Uses HTTP requests for listing, Selenium for content extraction.

Source: https://invariantlabs.ai/blog
Focus: MCP security, Tool Poisoning, prompt injection, AI agent security
"""

import time
from typing import Optional
from selenium.webdriver.common.by import By
from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer


# A listing can pin an older post above newer ones, so one already-collected entry
# is not proof the rest are known. Stop only after this many consecutive duplicates —
# duplicate checks hit an in-memory set, so scanning a whole listing page costs nothing.
MAX_CONSECUTIVE_DUPES = 25


class InvariantLabsCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Invariant Labs blog - MCP security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "invariantlabs")
        ContentExtractor.__init__(self)
        self.name = "invariantlabs"
        self._content_driver = None
        self.blog_url = "https://invariantlabs.ai/blog"
        self.base_url = "https://invariantlabs.ai"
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

    def collect_links(self):
        """
        Collect links from Invariant Labs blog page.
        Static HTML, no pagination - all posts on one page.

        Structure:
          <a href="/blog/post-slug.html">
            <h4>2025-06-24</h4>       (date)
            <h3>Post Title</h3>        (title)
            <p>Description...</p>
          </a>
        """
        soup = self.get_soup(self.blog_url)
        if not soup:
            self.logger.error("Failed to fetch Invariant Labs blog page")
            return

        blog_container = soup.find("div", class_="blog")
        if not blog_container:
            self.logger.error("Cannot find div.blog container")
            return

        post_links = blog_container.find_all("a", href=True)

        consecutive_dupes = 0
        for link in post_links:
            try:
                href = link.get("href", "")

                title_elem = link.find("h3")
                if not title_elem:
                    continue

                date_elem = link.find("h4")
                post_date = ""
                if date_elem:
                    post_date = date_elem.text.strip()

                if href.startswith("http"):
                    full_url = href
                elif href.startswith("/"):
                    full_url = self.base_url + href
                else:
                    continue

                if "invariantlabs.ai" not in full_url:
                    continue

                if not self.process_discovered_link_with_analysis(post_date, full_url):
                    consecutive_dupes += 1
                    if consecutive_dupes >= MAX_CONSECUTIVE_DUPES:
                        self.logger.info(
                            f"{consecutive_dupes} consecutive duplicates (last: {full_url}), stopping")
                        return
                    continue
                consecutive_dupes = 0

            except Exception as e:
                self.logger.warning(f"Error parsing Invariant Labs blog entry: {e}")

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

            content = None
            for selector in ["article", "main", ".post-content", ".blog-content", ".content"]:
                try:
                    elem = driver.find_element(By.CSS_SELECTOR, selector)
                    if elem and len(elem.text) > 100:
                        content = self.parse_elements(driver, elem)
                        break
                except Exception:
                    continue

            if not content:
                try:
                    body = driver.find_element(By.TAG_NAME, "body")
                    content = self.parse_elements(driver, body)
                except Exception:
                    pass

            return content

        except Exception as e:
            self.logger.error(f"Error extracting content from {url}: {e}")
            return None

    def run(self) -> dict:
        from datetime import datetime
        start_time = datetime.now()

        try:
            self.logger.info("Starting Invariant Labs crawler...")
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
                f"Invariant Labs crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result

        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Invariant Labs crawler failed: {e}")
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
