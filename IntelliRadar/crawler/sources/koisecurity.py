"""
Koi Security blog crawler - VSCode/Chrome/Firefox extension security research
Integrated link collection, content extraction and LLM analysis.

Source history:
  * Original source: https://www.koi.ai/blog (Webflow). The post list there was
    server-rendered (``.posts_item`` collection items in the raw HTML), so plain
    requests is enough - Selenium is no longer used by this crawler.
  * Koi was acquired by Palo Alto Networks (closed 2026-04-14). The Koi blog stopped
    publishing after 2026-03-31 and since ~July 2026 every koi.ai / koi.security URL
    301-redirects to https://www.paloaltonetworks.com/cortex/agentic-endpoint-security.
  * Koi content is now published on the Palo Alto Networks blog: posts tagged "koi"
    (RSS: /blog/tag/koi/feed/) and posts whose title/categories mention Koi in the
    blog-wide feed (/blog/feed/). Both feeds carry the full article HTML in
    <content:encoded>, which is used for content extraction.

collect_links() still checks the legacy Koi blog first: if it stops redirecting
off-domain it is parsed again; while it redirects it is logged as retired and only the
Palo Alto Networks feeds are used.

Focus: Malicious VSCode extensions, Chrome extensions, browser extension supply chain attacks
"""

import re
import time
from datetime import datetime

try:  # feeds are third-party XML: prefer the hardened parser when available
    import defusedxml.ElementTree as ET
    from xml.etree.ElementTree import ParseError
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET
    from xml.etree.ElementTree import ParseError
from email.utils import parsedate_to_datetime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Tag

from ..base import RequestsCrawler
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from configs.crawler_config import config


class KoiSecurityCrawler(RequestsCrawler, ContentExtractor):
    """Crawler for Koi Security (formerly ExtensionTotal, now part of Palo Alto Networks) -
    VSCode/Chrome/Firefox extension security research"""

    LEGACY_HOSTS = ("koi.ai", "koi.security")

    # (name, feed url, koi_only) - koi_only feeds are filtered to items whose title or
    # categories mention Koi; the tag feed is already Koi-specific.
    SUCCESSOR_FEEDS: List[Tuple[str, str, bool]] = [
        ("paloaltonetworks-blog-tag-koi", "https://www.paloaltonetworks.com/blog/tag/koi/feed/", False),
        # Koi posts live in the Security Operations category but are not always tagged.
        ("paloaltonetworks-blog-secops", "https://www.paloaltonetworks.com/blog/security-operations/feed/", True),
        ("paloaltonetworks-blog", "https://www.paloaltonetworks.com/blog/feed/", True),
    ]
    KOI_KEYWORD = re.compile(r"\bkoi\b", re.IGNORECASE)

    # Article body containers, in priority order (Palo Alto Networks blog first, then the
    # legacy Webflow selectors kept for the koi.ai fallback).
    CONTENT_SELECTORS = ["section.article", ".entry-content", ".post-content", ".blog-content",
                         ".w-richtext", "article", "main", ".content-wrapper"]
    NOISE_TAGS = ["script", "style", "noscript", "nav", "header", "footer", "form", "svg", "button"]
    # Non-article widgets inside the body container (category/tag chips, share bars).
    NOISE_SELECTORS = [".tags", ".post-tags", ".post-categories", ".share", ".social-share"]

    RSS_CONTENT_NS = "{http://purl.org/rss/1.0/modules/content/}encoded"

    def __init__(self):
        RequestsCrawler.__init__(self, "koisecurity")
        ContentExtractor.__init__(self)
        self.name = "koisecurity"
        self._content_driver = None
        self._list_driver = None
        self.base_url = "https://www.koi.ai"
        self.blog_url = "https://www.koi.ai/blog"
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        # url -> article HTML taken from the RSS <content:encoded>, so extract_content()
        # does not need a second request for feed-discovered posts.
        self._feed_content: Dict[str, str] = {}
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }

    # Selenium drivers are kept for interface compatibility only; nothing below uses them.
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

    # ------------------------------------------------------------------ fetching
    def _get(self, url: str, attempts: int = 2) -> Optional[requests.Response]:
        """GET with a small retry (the container has no IPv6 route and the first
        connection attempt to a dual-stack host occasionally fails)."""
        last_error = None
        for attempt in range(attempts):
            try:
                response = self.session.get(url, timeout=config.TIMEOUT)
                response.raise_for_status()
                return response
            except requests.RequestException as e:
                last_error = e
                if attempt + 1 < attempts:
                    time.sleep(2)
        self.logger.warning(f"Request failed for {url}: {last_error}")
        return None

    @staticmethod
    def _is_legacy_host(url: str) -> bool:
        host = (urlparse(url).netloc or "").lower()
        return any(host == h or host.endswith("." + h) for h in KoiSecurityCrawler.LEGACY_HOSTS)

    # ------------------------------------------------------------------ discovery
    def _collect_legacy_posts(self) -> List[Tuple[str, str, str]]:
        """
        Posts from the original Koi blog (Webflow), newest first.

        Post structure (server-rendered in the raw HTML, no JS needed):
          <div class="posts_item w-dyn-item" slug="post-slug" item-date="March 31, 2026">
            <h3>Title</h3>
            <a href="/blog/post-slug"></a>
          </div>
        Each item appears twice (an "all" copy for the tab filter) and is de-duplicated
        by slug. Returns [] while koi.ai redirects off-domain.
        """
        response = self._get(self.blog_url)
        if response is None:
            return []

        if not self._is_legacy_host(response.url):
            self.logger.info(
                f"Koi blog {self.blog_url} redirects off-domain to {response.url}; "
                f"legacy source retired, using Palo Alto Networks feeds"
            )
            return []

        soup = BeautifulSoup(response.text, "html.parser")
        post_items = soup.select(".posts_item")
        self.logger.info(f"Found {len(post_items)} post items on {self.blog_url}")

        posts: List[Tuple[str, str, str]] = []
        seen_slugs = set()
        for item in post_items:
            try:
                slug = (item.get("slug") or "").strip()
                if not slug or slug in seen_slugs:
                    continue
                seen_slugs.add(slug)

                title_elem = item.find("h3")
                title = title_elem.get_text(strip=True) if title_elem else slug
                if not title:
                    continue

                link_elem = item.find("a", href=True)
                href = link_elem["href"] if link_elem else f"/blog/{slug}"
                full_url = urljoin(self.base_url, href)

                if "/blog-categories/" in full_url:
                    continue
                if "/blog/" not in full_url and "/incident/" not in full_url:
                    continue

                post_date = ""
                item_date = (item.get("item-date") or "").strip()
                if item_date:
                    post_date = self.parse_date(item_date)
                    if post_date == "None":
                        post_date = ""

                posts.append((post_date, full_url, title))
            except Exception as e:
                self.logger.warning(f"Error parsing Koi Security post: {e}")

        return posts

    def _collect_feed_posts(self, feed_name: str, feed_url: str,
                            koi_only: bool) -> List[Tuple[str, str, str]]:
        """Posts from a Palo Alto Networks blog RSS feed, newest first.
        Caches the <content:encoded> HTML per URL for extract_content()."""
        response = self._get(feed_url)
        if response is None:
            return []

        try:
            root = ET.fromstring(response.content)
        except ParseError as e:
            self.logger.warning(f"Could not parse feed {feed_name}: {e}")
            return []

        posts: List[Tuple[datetime, str, str, str]] = []
        for item in root.iter("item"):
            try:
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                if not link or not title:
                    continue

                categories = [(c.text or "").strip() for c in item.findall("category")]
                if koi_only and not self.KOI_KEYWORD.search(" ".join([title] + categories)):
                    continue

                pub_date = item.findtext("pubDate") or ""
                try:
                    published = parsedate_to_datetime(pub_date)
                except (TypeError, ValueError):
                    published = datetime.min
                post_date = published.strftime("%Y-%m-%d") if published != datetime.min else ""

                content_html = item.findtext(self.RSS_CONTENT_NS) or ""
                if content_html.strip():
                    self._feed_content[link] = content_html

                posts.append((published, post_date, link, title))
            except Exception as e:
                self.logger.warning(f"Error parsing {feed_name} item: {e}")

        posts.sort(key=lambda p: p[0], reverse=True)
        self.logger.info(f"Found {len(posts)} Koi posts in feed {feed_name}")
        return [(d, u, t) for _, d, u, t in posts]

    def collect_links(self):
        """
        Collect Koi blog post links from the legacy Koi blog (if it is back) and from the
        Palo Alto Networks blog feeds. Each source list is newest-first; the first
        duplicate stops that source (existing behaviour), then the next source is tried.
        """
        try:
            sources: List[Tuple[str, List[Tuple[str, str, str]]]] = []
            sources.append(("koi.ai/blog", self._collect_legacy_posts()))
            for feed_name, feed_url, koi_only in self.SUCCESSOR_FEEDS:
                sources.append((feed_name, self._collect_feed_posts(feed_name, feed_url, koi_only)))

            seen_urls = set()
            for source_name, posts in sources:
                for post_date, full_url, title in posts:
                    if full_url in seen_urls:
                        continue
                    seen_urls.add(full_url)
                    try:
                        if not self.process_discovered_link_with_analysis(post_date, full_url):
                            self.logger.info(
                                f"Duplicate found at {full_url}, stopping collection for {source_name}"
                            )
                            break
                    except Exception as e:
                        self.logger.warning(f"Error processing Koi Security post {full_url}: {e}")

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

    # ------------------------------------------------------------------ content
    def _element_to_text(self, element: Tag) -> str:
        """BeautifulSoup counterpart of ContentExtractor.parse_elements (same output
        shape: one paragraph/heading/list/table per line)."""
        page_content = ""

        for noise in element.find_all(self.NOISE_TAGS):
            noise.decompose()
        for selector in self.NOISE_SELECTORS:
            for noise in element.select(selector):
                noise.decompose()
        for br in element.find_all("br"):
            br.replace_with("\n")

        def process_tag(tag: Tag):
            nonlocal page_content
            if tag.name in ['p', 'code', 'pre', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote']:
                tag_content = tag.get_text().strip()
                if tag_content:
                    page_content += '\n' + tag_content
                return
            if tag.name == 'table':
                page_content += '\n' + self.parse_table(tag)
                return
            if tag.name in ['ul', 'ol']:
                page_content += '\n' + self.parse_list_tags(tag)
                return
            if tag.name == 'iframe':
                return
            children = [c for c in tag.children if isinstance(c, Tag)]
            if children:
                for child in children:
                    process_tag(child)
            else:
                tag_content = tag.get_text().strip()
                if tag_content:
                    page_content += '\n' + tag_content

        for child in element.children:
            if isinstance(child, Tag):
                process_tag(child)
        return page_content.strip()

    def _html_to_text(self, html: str) -> str:
        soup = BeautifulSoup(html, "html.parser")
        container = soup.body if soup.body is not None else soup
        return self._element_to_text(container)

    def extract_content(self, url: str) -> Optional[str]:
        """Extract article text: from the cached RSS <content:encoded> when the post was
        discovered through a feed, otherwise from the article page."""
        try:
            cached_html = self._feed_content.get(url)
            if cached_html:
                text = self._html_to_text(cached_html)
                if len(text) > 100:
                    return text

            response = self._get(url)
            if response is None:
                return None

            soup = BeautifulSoup(response.text, "html.parser")
            for selector in self.CONTENT_SELECTORS:
                try:
                    elem = soup.select_one(selector)
                    if elem is None or len(elem.get_text(strip=True)) <= 100:
                        continue
                    text = self._element_to_text(elem)
                    if len(text) > 100:
                        return text
                except Exception:
                    continue

            if soup.body is not None:
                text = self._element_to_text(soup.body)
                return text or None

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
