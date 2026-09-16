"""
Adversa AI blog crawler - MCP and Agentic AI security research
Integrated link collection, content extraction and LLM analysis.
Server-rendered (2026-09 "ds-blog" layout): listing and content via requests; Selenium is only a content fallback.

Source: https://adversa.ai/blog
Focus: Monthly MCP Security Digests, Agentic AI security, OpenClaw attacks
"""

import time
import re
from datetime import datetime
from typing import Optional
from selenium.webdriver.common.by import By
from bs4 import BeautifulSoup, Tag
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

    # Listing (2026-09 redesign): posts are <a class="ds-blog-card ..."> (featured + grid) and
    # <a class="ds-blog-row ..."> (list); the <article> elements on the page are a product
    # promo block with no links, which is why the old Selenium/<article> parser found nothing
    # after 2026-07-17. The page is server-rendered, so plain requests is enough.
    POST_SELECTOR = "a.ds-blog-card[href], a.ds-blog-row[href]"
    DATE_RE = re.compile(r"([A-Z][a-z]+ \d{1,2}, \d{4})")
    NON_POST_RE = re.compile(r"/blog/(category|tag|topic|series|page|\d+)(/|$)|/blog/?$")
    MAX_PAGES = 5

    def _page_url(self, page: int) -> str:
        return self.blog_url if page <= 1 else f"{self.blog_url}/{page}"

    def discover_posts(self, page: int = 1) -> list:
        """Return [{url,title,date}] for one listing page, newest first (no DB access)."""
        posts, seen = [], set()
        try:
            resp = self.session.get(self._page_url(page), timeout=30)
            resp.raise_for_status()
        except Exception as e:
            self.logger.warning(f"Failed to fetch listing page {page}: {e}")
            return posts
        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.select(self.POST_SELECTOR):
            href = a.get("href") or ""
            if not href or self.NON_POST_RE.search(href):
                continue
            url = href if href.startswith("http") else self.base_url + href
            url = url.split("?")[0].split("#")[0]
            if url in seen:
                continue
            seen.add(url)
            heading = a.select_one("h1, h2, h3, h4, [class*=title]")
            title = (heading.get_text(" ", strip=True) if heading else a.get_text(" ", strip=True)).strip()
            m = self.DATE_RE.search(a.get_text(" ", strip=True))
            date = self.convert_date_format(m.group(1)) if m else "None"
            posts.append({"url": url, "title": title, "date": date})
        # featured card may be older than the grid/list; process strictly newest-first so the
        # duplicate-stop never fires on an old featured post before newer ones are seen
        posts.sort(key=lambda x: x["date"] if x["date"] != "None" else "", reverse=True)
        self.logger.info(f"Found {len(posts)} posts on listing page {page}")
        return posts

    def collect_links(self):
        """Collect posts newest-first across listing pages; stop at the first known URL."""
        try:
            for page in range(1, self.MAX_PAGES + 1):
                posts = self.discover_posts(page)
                if not posts:
                    self.logger.info(f"No posts on page {page} - reached end of list")
                    return
                for post in posts:
                    if not self.process_discovered_link_with_analysis(post["date"], post["url"]):
                        self.logger.info(f"Duplicate found at {post['url']}, stopping collection")
                        return
                self.delay()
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

    CONTENT_SELECTORS = [".ds-blog-prose", "article.ds-blog-post-layout__main", ".entry-content",
                         ".post-content", ".wp-block-post-content", "article", "main"]

    def _soup_to_text(self, element) -> str:
        """BeautifulSoup counterpart of ContentExtractor.parse_elements (same p/h/table/list rules)."""
        out = ""

        def walk(tag):
            nonlocal out
            for br in tag.find_all("br"):
                br.replace_with("\n")
            if tag.name in ('p', 'code', 'pre', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote'):
                t = tag.get_text().strip()
                if t:
                    out += '\n' + t
                return
            if tag.name == 'table':
                out += '\n' + self.parse_table(tag)
                return
            if tag.name in ('ul', 'ol'):
                out += '\n' + self.parse_list_tags(tag)
                return
            if tag.name in ('script', 'style', 'iframe', 'svg', 'noscript', 'nav', 'header', 'footer'):
                return
            kids = [c for c in tag.children if isinstance(c, Tag)]
            if kids:
                for k in kids:
                    walk(k)
            else:
                t = tag.get_text().strip()
                if t:
                    out += '\n' + t

        for child in element.children:
            if isinstance(child, Tag):
                walk(child)
        return out.strip()

    def extract_content(self, url: str) -> Optional[str]:
        """Extract article text: server-rendered HTML via requests, Selenium only as fallback."""
        try:
            resp = self.session.get(url, timeout=30)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "html.parser")
            for selector in self.CONTENT_SELECTORS:
                elem = soup.select_one(selector)
                if elem and len(elem.get_text(" ", strip=True)) > 100:
                    text = self._soup_to_text(elem)
                    h1 = soup.select_one("h1")
                    if h1 and h1.get_text(strip=True) and h1.get_text(strip=True) not in text[:300]:
                        text = h1.get_text(strip=True) + "\n" + text
                    if len(text) > 100:
                        return text
        except Exception as e:
            self.logger.warning(f"HTTP content fetch failed for {url}, falling back to Selenium: {e}")

        try:
            driver = self.get_content_driver()
            driver.get(url)
            time.sleep(3)
            driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
            time.sleep(1)
            for selector in self.CONTENT_SELECTORS:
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
