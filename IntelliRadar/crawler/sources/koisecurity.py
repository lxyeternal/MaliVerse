"""
Koi Security blog crawler - VSCode/Chrome/Firefox extension security research
Integrated link collection, content extraction and LLM analysis.
JavaScript-rendered Webflow site with Load More button. Requires Selenium for listing.

Source: https://www.koi.ai/blog
Focus: Malicious VSCode extensions, Chrome extensions, browser extension supply chain attacks
"""

import time
from datetime import datetime
from typing import Optional
from selenium.webdriver.common.by import By
from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer


class KoiSecurityCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Koi Security (formerly ExtensionTotal) blog -
    VSCode/Chrome/Firefox extension security research"""

    def __init__(self):
        RequestsCrawler.__init__(self, "koisecurity")
        ContentExtractor.__init__(self)
        self.name = "koisecurity"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://www.koi.ai"
        self.blog_url = "https://www.koi.ai/blog"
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

    def collect_links(self):
        """
        Collect blog post links using Selenium.
        Webflow JS-rendered site with Load More button.

        Post structure (in DOM after JS renders):
          <div class="posts_item" slug="post-slug" item-date="2026-03-31">
            <h3>Title</h3>
            <a href="/blog/post-slug"></a>
          </div>
        """
        try:
            driver = self.get_list_driver()
            driver.get(self.blog_url)
            time.sleep(3)

            load_more_clicks = 0
            max_clicks = 10
            while load_more_clicks < max_clicks:
                try:
                    load_more = driver.find_element(By.ID, "load-more-btn")
                    if not load_more.is_displayed():
                        break
                    load_more.click()
                    load_more_clicks += 1
                    time.sleep(2)
                    driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                    time.sleep(1)
                except Exception:
                    break

            self.logger.info(f"Clicked Load More {load_more_clicks} times")
            time.sleep(2)

            post_items = driver.find_elements(By.CSS_SELECTOR, ".posts_item")
            self.logger.info(f"Found {len(post_items)} post items in DOM")

            for item in post_items:
                try:
                    slug = item.get_attribute("slug")
                    item_date = item.get_attribute("item-date")

                    if not slug:
                        continue

                    try:
                        title_elem = item.find_element(By.TAG_NAME, "h3")
                        title = title_elem.text.strip()
                    except Exception:
                        title = slug

                    if not title:
                        continue

                    try:
                        link_elem = item.find_element(By.TAG_NAME, "a")
                        href = link_elem.get_attribute("href")
                        if href and href.startswith("http"):
                            full_url = href
                        elif href:
                            full_url = self.base_url + href
                        else:
                            full_url = f"{self.base_url}/blog/{slug}"
                    except Exception:
                        full_url = f"{self.base_url}/blog/{slug}"

                    if "/blog-categories/" in full_url:
                        continue
                    if "/blog/" not in full_url and "/incident/" not in full_url:
                        continue

                    post_date = ""
                    if item_date:
                        try:
                            post_date = item_date[:10]
                        except Exception:
                            pass

                    if not self.process_discovered_link_with_analysis(post_date, full_url):
                        self.logger.info(f"Duplicate found at {full_url}, stopping collection")
                        return

                except Exception as e:
                    self.logger.warning(f"Error parsing Koi Security post: {e}")

        except Exception as e:
            self.logger.error(f"Error collecting Koi Security links: {e}")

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

            for selector in [".blog-content", ".post-content", ".w-richtext",
                             "article", "main", ".content-wrapper"]:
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
            self.logger.info("Starting Koi Security crawler...")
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
                f"Koi Security crawler completed: {self.stats['links_discovered']} discovered, "
                f"{self.stats['content_saved']} saved, {self.stats['links_failed']} failed"
            )
            return result
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Koi Security crawler failed: {e}")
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
