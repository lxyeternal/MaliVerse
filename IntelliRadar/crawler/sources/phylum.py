"""
Veracode/Phylum blog crawler - software supply chain security research
Phylum was acquired by Veracode, blog.phylum.io redirects to veracode.com/blog.
Selenium required (JS rendered). Integrated link collection, content extraction and LLM analysis.

Source: https://www.veracode.com/blog/?_blog_category=research,security-news,malware,software-supply-chain
Focus: Malicious npm/PyPI packages, supply chain attacks, software security research

Page structure:
  div.bs-posts > div.bs-posts__list > div.bs-post (9 per page)
    > a.bs-post__trigger (href)
      > div.bs-post__details
        > div.bs-post__date > span ("Sep 9, 2025")
        > div.bs-post__title > p ("Article Title")
"""

import time
from datetime import datetime
from typing import Optional
from selenium.webdriver.common.by import By
from ..base import RequestsCrawler
from configs.crawler_config import SOURCES
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import get_date_only


# A listing can pin an old post at the top, so a single duplicate is not proof
# that everything below it is already collected. Stop only after this many in a row
# (duplicate checks are in-memory, so covering a full listing page is free).
MAX_CONSECUTIVE_DUPES = 25


class PhylumCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Veracode blog (formerly Phylum) - supply chain security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "phylum")
        ContentExtractor.__init__(self)
        self.config = SOURCES["phylum"]
        self.name = "phylum"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://www.veracode.com"
        self.listing_url = "https://www.veracode.com/blog/?_blog_category=research%2Csecurity-news%2Cmalware%2Csoftware-supply-chain"
        self.max_pages = self.config.get("max_pages", 10)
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
        """Convert 'Sep 9, 2025' to 'YYYY-MM-DD'"""
        try:
            d = get_date_only(date_str)
            if d and d != "None":
                return d
            dt = datetime.strptime(date_str.strip(), "%b %d, %Y")
            return dt.strftime("%Y-%m-%d")
        except Exception:
            return "None"

    def collect_links(self):
        """Collect blog post links from Veracode blog using Selenium.
        Targets div.bs-post elements inside div.bs-posts (9 per page)."""
        try:
            driver = self.get_list_driver()

            for page_num in range(1, self.max_pages + 1):
                if page_num == 1:
                    page_url = self.listing_url
                else:
                    page_url = f"{self.listing_url}&_paged={page_num}"

                driver.get(page_url)
                time.sleep(6)

                post_cards = driver.find_elements(By.CSS_SELECTOR, ".bs-posts .bs-post")

                if not post_cards:
                    self.logger.info(f"No posts on page {page_num}, stopping")
                    break

                self.logger.info(f"Page {page_num}: {len(post_cards)} posts")

                page_stopped = False
                consecutive_dupes = 0
                for card in post_cards:
                    try:
                        link_elem = card.find_element(By.CSS_SELECTOR, "a.bs-post__trigger")
                        href = link_elem.get_attribute("href") or ""
                        if not href:
                            continue

                        post_date = ""
                        try:
                            date_elem = card.find_element(By.CSS_SELECTOR, ".bs-post__date span")
                            post_date = self.convert_date_format(date_elem.text.strip())
                        except Exception:
                            pass

                        try:
                            title_elem = card.find_element(By.CSS_SELECTOR, ".bs-post__title")
                            title = title_elem.text.strip()[:60]
                        except Exception:
                            title = href.split("/")[-2] if "/" in href else href

                        if not self.process_discovered_link_with_analysis(post_date, href):
                            # The listing is newest-first EXCEPT for pinned posts, and
                            # Veracode keeps one pinned at the top. Stopping on the first
                            # duplicate meant the pinned card ended every run before the
                            # 10 newer posts behind it were ever seen (nothing collected
                            # since 2026-07-30). Only stop after a run of duplicates,
                            # which still ends the scan quickly on an up-to-date feed.
                            consecutive_dupes += 1
                            if consecutive_dupes >= MAX_CONSECUTIVE_DUPES:
                                self.logger.info(
                                    f"{consecutive_dupes} consecutive duplicates (last: {title}), stopping")
                                page_stopped = True
                                break
                            continue
                        consecutive_dupes = 0

                    except Exception as e:
                        self.logger.warning(f"Error parsing Veracode post card: {e}")

                if page_stopped:
                    return

                self.delay()

        except Exception as e:
            self.logger.error(f"Error collecting Veracode links: {e}")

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

            for selector in ["article", ".blog-content", ".post-content",
                             ".entry-content", "main", ".content-area"]:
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
            self.logger.info("Starting Veracode/Phylum crawler...")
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
                f"Veracode/Phylum crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Veracode/Phylum crawler failed: {e}")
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
