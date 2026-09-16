"""
Socket.dev crawler - integrated link collection, content extraction and LLM analysis
Uses ContentExtractor base class for content extraction functionality
Integrates IntelligenceAnalyzer for threat intelligence analysis

socket.dev/blog is server-rendered (Next.js + Panda CSS), so listing pages and
articles are fetched with plain requests and parsed with BeautifulSoup. The
Selenium drivers are only used as a fallback when the HTTP fetch fails. The
Atom feed (/api/blog/feed.atom, ~10 newest posts) is the fallback listing
source if the HTML listing yields no post cards (e.g. after another redesign).
"""

import time
import json
import os
try:  # hardened parser if available (not required)
    import defusedxml.ElementTree as ET
except ImportError:  # pragma: no cover
    import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Tuple
from datetime import datetime
from urllib.parse import urljoin, urlsplit, urlunsplit
from bs4 import BeautifulSoup, Tag
from ..base import RequestsCrawler
from configs.crawler_config import SOURCES, config
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import normalize_datetime, get_date_only


class SocketCrawler(RequestsCrawler, ContentExtractor):
    """Integrated crawler for Socket.dev blog with link collection, content extraction and LLM analysis"""

    SITE_URL = "https://socket.dev"
    FEED_URL = "https://socket.dev/api/blog/feed.atom"
    ATOM_NS = {"a": "http://www.w3.org/2005/Atom"}
    # Panda CSS text-style token used for the article body paragraphs/lists
    ARTICLE_BODY_MARKER = "article-body"

    def __init__(self):
        RequestsCrawler.__init__(self, "socketdev")
        ContentExtractor.__init__(self)
        self.config = SOURCES["socketdev"]
        self.name = "socketdev"  # Add name attribute for compatibility
        self._content_driver = None
        self._list_driver = None
        # Statistics tracking
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }

    def get_content_driver(self):
        """Get or create a dedicated WebDriver for content extraction"""
        if self._content_driver is None:
            self._content_driver = super().get_content_driver()
            self._content_driver.implicitly_wait(5)
        return self._content_driver

    def get_list_driver(self):
        """Get or create a dedicated WebDriver for browsing article lists"""
        if self._list_driver is None:
            self._list_driver = super().get_content_driver()
            self._list_driver.implicitly_wait(5)
        return self._list_driver

    def close_content_driver(self):
        """Close the dedicated content driver"""
        if self._content_driver:
            try:
                self._content_driver.quit()
            except Exception:
                pass
            self._content_driver = None

    def close_list_driver(self):
        """Close the dedicated list driver"""
        if self._list_driver:
            try:
                self._list_driver.quit()
            except Exception:
                pass
            self._list_driver = None

    def convert_date_format(self, date_str: str) -> str:
        """Convert Socket.dev date format using unified time_utils function"""
        try:
            formatted_date = get_date_only(date_str)
            return formatted_date or "None"
        except Exception:
            return "None"

    # ------------------------------------------------------------------
    # Fetching / parsing helpers
    # ------------------------------------------------------------------

    def _fetch_html(self, url: str, driver_getter) -> Optional[str]:
        """
        Fetch a page with requests; fall back to the given Selenium driver
        (list or content driver) if the HTTP fetch fails.
        """
        try:
            response = self.session.get(url, timeout=config.TIMEOUT)
            response.raise_for_status()
            if response.text:
                return response.text
            self.logger.warning(f"Empty HTTP response for {url}, falling back to Selenium")
        except Exception as e:
            self.logger.warning(f"HTTP fetch failed for {url} ({e}), falling back to Selenium")

        try:
            driver = driver_getter()
            driver.get(url)
            time.sleep(3)  # Wait for page to load
            return driver.page_source
        except Exception as e:
            self.logger.error(f"Selenium fetch failed for {url}: {e}")
            return None

    def _normalize_post_url(self, href: str) -> Optional[str]:
        """
        Turn an href into the canonical article URL (https://socket.dev/blog/<slug>),
        dropping query strings / fragments / trailing slashes so dedup stays stable.
        Returns None for non-article links (categories, pagination, external).
        """
        if not href:
            return None
        parts = urlsplit(urljoin(self.SITE_URL, href.strip()))
        if parts.netloc not in ("socket.dev", "www.socket.dev"):
            return None
        path = parts.path.rstrip("/")
        segments = path.strip("/").split("/")
        # Articles live at exactly /blog/<slug>; /blog/category/<x> etc. are not posts
        if len(segments) != 2 or segments[0] != "blog" or not segments[1]:
            return None
        return urlunsplit(("https", "socket.dev", path, "", ""))

    def _parse_listing(self, html: str) -> List[Tuple[str, str]]:
        """
        Parse a blog listing page into an ordered, de-duplicated list of
        (post_date, url). A post card is an article link that carries a <time>
        element (the header banner / category links do not).
        """
        soup = BeautifulSoup(html, "html.parser")
        entries: List[Tuple[str, str]] = []
        seen = set()

        for anchor in soup.find_all("a", href=True):
            full_url = self._normalize_post_url(anchor["href"])
            if not full_url or full_url in seen:
                continue

            time_tag = anchor.find("time")
            if time_tag is None and isinstance(anchor.parent, Tag):
                time_tag = anchor.parent.find("time")
            if time_tag is None:
                continue

            date_text = (time_tag.get("datetime") or time_tag.get_text(" ", strip=True) or "")
            date_text = date_text.replace("\xa0", " ").strip()
            formatted_date = self.convert_date_format(date_text)

            seen.add(full_url)
            entries.append((formatted_date, full_url))

        return entries

    def _parse_feed(self) -> List[Tuple[str, str]]:
        """Fallback listing source: the Socket blog Atom feed (newest first)."""
        entries: List[Tuple[str, str]] = []
        try:
            response = self.session.get(self.FEED_URL, timeout=config.TIMEOUT)
            response.raise_for_status()
            root = ET.fromstring(response.content)
        except Exception as e:
            self.logger.error(f"Failed to fetch Atom feed {self.FEED_URL}: {e}")
            return entries

        seen = set()
        for entry in root.findall("a:entry", self.ATOM_NS):
            link = entry.find("a:link", self.ATOM_NS)
            href = link.get("href") if link is not None else entry.findtext("a:id", namespaces=self.ATOM_NS)
            full_url = self._normalize_post_url(href or "")
            if not full_url or full_url in seen:
                continue
            published = (entry.findtext("a:published", namespaces=self.ATOM_NS)
                         or entry.findtext("a:updated", namespaces=self.ATOM_NS) or "")
            formatted_date = self.convert_date_format(published[:10])
            seen.add(full_url)
            entries.append((formatted_date, full_url))

        return entries

    def _soup_to_text(self, element: Tag) -> str:
        """
        Convert a BeautifulSoup element to text using the same rules as
        ContentExtractor.parse_elements (which expects a Selenium element).
        """
        page_content = ""

        def process_tag(tag: Tag):
            nonlocal page_content
            for br in tag.find_all("br"):
                br.replace_with("\n")

            if tag.name in ['p', 'code', 'pre', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'blockquote']:
                tag_content = tag.get_text().strip()
                if tag_content:
                    page_content += '\n' + tag_content
                return
            elif tag.name == 'table':
                page_content += '\n' + self.parse_table(tag)
                return
            elif tag.name in ['ul', 'ol']:
                page_content += '\n' + self.parse_list_tags(tag)
                return
            elif tag.name in ['script', 'style', 'iframe', 'svg', 'noscript']:
                return

            children = [child for child in tag.children if isinstance(child, Tag)]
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

    def _find_article_body(self, soup: BeautifulSoup) -> Optional[Tag]:
        """
        Locate the article body: the smallest element containing every
        article-body paragraph. Falls back to <article>, then <main>.
        """
        article = soup.find("article") or soup.find("main")
        if article is None:
            return None

        body_parts = article.select(f"[class*={self.ARTICLE_BODY_MARKER}]")
        if not body_parts:
            return article

        container = body_parts[0]
        while container is not None and container is not article:
            parent = container.parent
            if parent is None:
                break
            if all(part is container or part in container.descendants for part in body_parts):
                break
            container = parent
        return container if isinstance(container, Tag) else article

    # ------------------------------------------------------------------
    # Pipeline
    # ------------------------------------------------------------------

    def process_discovered_link_with_analysis(self, post_date: str, url: str) -> bool:
        """
        Enhanced link processing with LLM analysis using unified StorageManager
        Returns False if duplicate found (should stop), True to continue
        """
        # Check if already processed
        if self.storage.is_duplicate(url):
            self.logger.info(f"Duplicate found: {url}")
            return False

        # Update statistics
        self.stats['links_discovered'] += 1
        self.stats['links_processed'] += 1

        # Extract content
        print(f"Extracting content from {url}...")
        content = self.extract_content(url)
        if not content:
            self.logger.warning(f"Failed to extract content from {url}")
            # Still save the link even if content extraction failed
            self.storage.save_link_entry(self.name, url, post_date)
            self.stats['links_failed'] += 1
            return True

        self.stats['content_saved'] += 1

        # Perform LLM analysis
        self.logger.info(f"Performing LLM analysis for {url}...")
        analyzer = IntelligenceAnalyzer()
        analysis_result = analyzer.analyze_content(content)

        # Save link with content and analysis results using unified storage
        timestamp = self.storage.save_link_with_analysis(
            self.name, url, post_date, content, analysis_result
        )

        self.logger.info(f"Successfully processed and analyzed: {url} (timestamp: {timestamp})")
        return True

    def collect_links(self):
        """
        Collect article links from Socket.dev blog with pagination and process them with analysis
        """
        print(f"🔗 Starting link collection for {self.name}")

        try:
            # Get base URL from config
            base_url = self.config.get("url", "https://socket.dev/blog?page={}")
            print(f"📄 Processing Socket.dev blog with pagination...")

            # Loop through pages based on config
            max_pages = self.config.get("max_pages", 9)
            for page in range(1, max_pages + 1):
                try:
                    page_url = base_url.format(page)
                    print(f"🔄 Processing page {page}: {page_url}")

                    html = self._fetch_html(page_url, self.get_list_driver)
                    entries = self._parse_listing(html) if html else []

                    if not entries and page == 1:
                        # Listing DOM changed (or fetch failed): fall back to the Atom feed
                        self.logger.warning("No post cards found on the Socket.dev listing page, "
                                            "falling back to the Atom feed")
                        entries = self._parse_feed()
                        print(f"📊 Found {len(entries)} articles in Atom feed")
                        for formatted_date, full_url in entries:
                            if not self.process_discovered_link_with_analysis(formatted_date, full_url):
                                return
                            print(f"✅ Processed: {full_url} (date: {formatted_date})")
                        return

                    if not entries:
                        print(f"⚠️  No articles found on page {page}, stopping pagination")
                        break

                    print(f"📊 Found {len(entries)} articles on page {page}")

                    for formatted_date, full_url in entries:
                        try:
                            # Process the link with analysis
                            if not self.process_discovered_link_with_analysis(formatted_date, full_url):
                                # Duplicate found: everything older is already stored
                                return
                            print(f"✅ Processed: {full_url} (date: {formatted_date})")

                        except Exception as article_error:
                            print(f"❌ Error processing article: {article_error}")
                            continue

                    # Add delay between pages
                    time.sleep(self.config.get("delay", 1))

                except Exception as page_error:
                    print(f"❌ Error processing page {page}: {page_error}")
                    continue

        except Exception as e:
            print(f"❌ Error in link collection: {e}")

        print(f"🎯 Link collection completed. Found {self.stats['links_discovered']} articles")

    def extract_content(self, url: str, driver=None) -> Optional[str]:
        """
        Extract article content from Socket.dev (server-rendered <article>);
        requests first, Selenium content driver as fallback.
        """
        try:
            print(f"🔍 Extracting content from: {url}")
            html = self._fetch_html(url, self.get_content_driver)
            if not html:
                return None

            soup = BeautifulSoup(html, "html.parser")
            body = self._find_article_body(soup)
            if body is None:
                print(f"❌ No article container found at {url}")
                return None

            webpage_content = self._soup_to_text(body)
            if not webpage_content:
                return None

            # Prepend the headline so the analysis sees what the post is about
            title_tag = soup.find("h1")
            title = title_tag.get_text(" ", strip=True) if title_tag else ""
            if title and not webpage_content.startswith(title):
                webpage_content = f"{title}\n{webpage_content}"
            return webpage_content

        except Exception as e:
            print(f"❌ Error extracting content from {url}: {e}")
            return None

    def run(self) -> dict:
        """
        Main method to execute the complete Socket.dev crawling pipeline:
        1. Collect links from Socket.dev blog page
        2. Extract content from each link
        3. Perform LLM analysis on content
        4. Save everything to storage

        Returns:
            dict: Summary of the crawling results
        """
        from datetime import datetime
        start_time = datetime.now()

        try:
            self.logger.info("🚀 Starting Socket.dev crawler pipeline...")

            # Step 1: Collect links with integrated content extraction and analysis
            self.collect_links()

            # Calculate duration
            duration = (datetime.now() - start_time).total_seconds()

            # Generate summary with correct field names for TaskLogger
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

            self.logger.info(f"✅ Socket.dev crawler completed: {self.stats['links_discovered']} discovered, "
                           f"{self.stats['content_saved']} content saved, {self.stats['links_failed']} failed")
            return result

        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            error_msg = f"❌ Socket.dev crawler failed: {e}"
            self.logger.error(error_msg)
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
        """Clean up resources after crawling"""
        self.close_content_driver()
        self.close_list_driver()
