"""
Medium Security crawler - integrated link collection, content extraction and LLM analysis
Uses ContentExtractor base class for content extraction functionality
Integrates IntelligenceAnalyzer for threat intelligence analysis

Link discovery uses Medium's RSS tag feeds (https://medium.com/feed/tag/<tag>).
The HTML tag page (/tag/<tag>/recommended) is no longer usable for logged-out
clients: Medium sits behind Cloudflare, which intermittently hard-blocks this
host ("Attention Required! | Cloudflare"), and even when the page renders the
post previews are replaced by a sign-up wall as soon as the page is scrolled,
and the old `div[role=link][data-href]` / date class selectors no longer exist.
The RSS feeds are served reliably (plain HTTP 200) and carry title/link/pubDate.

Article content is fetched from the article page: a cheap `requests` fetch
first, then the existing Selenium path as a fallback (each has an independent
chance of getting past the Cloudflare block). Both paths feed the same
ContentExtractor.parse_elements() so the stored text format is unchanged.
"""

import time
import json
import os
import re
from pathlib import Path
from typing import Optional, List, Dict
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, urlunsplit
try:
    import defusedxml.ElementTree as ET  # hardened parser if available
    from xml.etree.ElementTree import ParseError as XMLParseError
except ImportError:  # not in the IntelliRadar image; stdlib expat >= 2.4 has entity-expansion limits
    import xml.etree.ElementTree as ET
    XMLParseError = ET.ParseError
from bs4 import BeautifulSoup, Tag
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from ..base import RequestsCrawler
from configs.crawler_config import SOURCES
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import normalize_datetime, get_date_only


class _SoupElement:
    """
    Minimal adapter that lets a BeautifulSoup Tag be consumed by
    ContentExtractor.parse_elements(), which only needs `tag_name`,
    `get_attribute()` and `find_elements(By.XPATH, "./*")` on the element.
    """

    def __init__(self, tag: Tag):
        self._tag = tag

    @property
    def tag_name(self) -> str:
        return self._tag.name or ""

    def get_attribute(self, name: str):
        if name == "outerHTML":
            return str(self._tag)
        value = self._tag.get(name)
        if isinstance(value, list):
            return " ".join(value)
        return value

    def find_elements(self, by, value):
        return [_SoupElement(c) for c in self._tag.children if isinstance(c, Tag)]


class MediumCrawler(RequestsCrawler, ContentExtractor):
    """Integrated crawler for Medium supply chain security tag with link collection, content extraction and LLM analysis"""

    # Related tag feeds crawled in addition to the tag derived from the config URL.
    # Each Medium tag feed is capped at 10 items, so a few related tags widen the window.
    # "software-supply-chain" was tried too but carries logistics/freight SEO posts; keep the security tags only
    EXTRA_FEED_TAGS = ("supply-chain-attack",)

    # Reject parses that only captured a block page / empty shell.
    MIN_CONTENT_CHARS = 200

    BROWSER_HEADERS = {
        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 '
                      '(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
    }

    def __init__(self):
        RequestsCrawler.__init__(self, "medium")
        ContentExtractor.__init__(self)
        self.config = SOURCES["medium"]
        self.name = "medium"  # Add name attribute for compatibility
        self._content_driver = None
        self._list_driver = None
        self.session.headers.update(self.BROWSER_HEADERS)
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
            self._content_driver.set_page_load_timeout(60)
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
        """
        Convert Medium date format to YYYY-MM-DD format
        Handles four cases:
        0. RSS pubDate "Wed, 09 Sep 2026 18:59:30 GMT" -> RFC 2822 dates
        1. "2d ago", "3 days ago" -> relative dates
        2. "Sep 9", "Apr 15" -> current year dates
        3. "Apr 15, 2024" -> specific year dates
        """
        try:
            date_str_clean = date_str.strip()
            date_str_lower = date_str_clean.lower()

            # Case 0: RFC 2822 pubDate from the RSS feed
            try:
                parsed = parsedate_to_datetime(date_str_clean)
                if parsed:
                    return parsed.strftime('%Y-%m-%d')
            except (TypeError, ValueError, IndexError):
                pass

            # Case 1: Handle relative dates like "2d ago", "3 days ago"
            if "ago" in date_str_lower:
                # Extract number from beginning
                match = re.match(r'(\d+)\s*d', date_str_lower)
                if match:
                    days_ago = int(match.group(1))
                    specific_date = datetime.now() - timedelta(days=days_ago)
                    return specific_date.strftime('%Y-%m-%d')

                # Handle "days ago" format
                if "days ago" in date_str_lower:
                    days_ago = int(date_str_lower.split()[0])
                    specific_date = datetime.now() - timedelta(days=days_ago)
                    return specific_date.strftime('%Y-%m-%d')

            # Case 2: Handle "Sep 9", "Apr 15" format (current year)
            try:
                specific_date = datetime.strptime(date_str_clean, '%b %d')
                specific_date = specific_date.replace(year=datetime.now().year)
                return specific_date.strftime('%Y-%m-%d')
            except ValueError:
                pass

            # Case 3: Handle "Apr 15, 2024" format (with year)
            try:
                specific_date = datetime.strptime(date_str_clean, '%b %d, %Y')
                return specific_date.strftime('%Y-%m-%d')
            except ValueError:
                pass

            # Fallback to time_utils if available
            try:
                formatted_date = get_date_only(date_str)
                return formatted_date if formatted_date else "None"
            except:
                return "None"

        except Exception as e:
            print(f"⚠️  Date conversion error for '{date_str}': {e}")
            return "None"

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

    # ------------------------------------------------------------------ #
    # Link discovery (RSS)
    # ------------------------------------------------------------------ #

    @staticmethod
    def clean_url(href: str) -> str:
        """Strip Medium tracking parameters (?source=rss---..., #fragment) from a post URL"""
        href = href.strip().split("?source")[0].strip()
        parts = urlsplit(href)
        return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/") or parts.path, "", ""))

    def get_feed_urls(self) -> List[str]:
        """Build the list of RSS tag feeds to crawl from the configured tag page URL"""
        feeds: List[str] = []
        explicit = self.config.get("feed_url")
        if explicit:
            feeds.append(explicit)

        page_url = self.config.get("url", "https://medium.com/tag/supply-chain-security/recommended")
        match = re.search(r"/tag/([^/?#]+)", page_url)
        primary_tag = match.group(1) if match else "supply-chain-security"

        for tag in (primary_tag, *self.EXTRA_FEED_TAGS):
            feed = f"https://medium.com/feed/tag/{tag}"
            if feed not in feeds:
                feeds.append(feed)
        return feeds

    def fetch_feed(self, feed_url: str) -> List[Dict[str, str]]:
        """
        Fetch one Medium RSS feed and return its posts newest-first as
        [{"url": ..., "post_date": "YYYY-MM-DD", "title": ...}, ...]
        """
        try:
            response = self.session.get(feed_url, timeout=30)
        except Exception as e:
            print(f"❌ Failed to fetch feed {feed_url}: {e}")
            return []

        if response.status_code != 200:
            print(f"❌ Feed {feed_url} returned HTTP {response.status_code}")
            return []

        try:
            root = ET.fromstring(response.content)
        except XMLParseError as e:
            print(f"❌ Feed {feed_url} is not valid XML: {e}")
            return []

        posts: List[Dict[str, str]] = []
        for item in root.findall("./channel/item"):
            link = (item.findtext("link") or item.findtext("guid") or "").strip()
            if not link.startswith("http"):
                continue
            pub_date = (item.findtext("pubDate") or "").strip()
            posts.append({
                "url": self.clean_url(link),
                "post_date": self.convert_date_format(pub_date) if pub_date else "None",
                "title": (item.findtext("title") or "").strip(),
            })
        return posts

    def discover_posts(self) -> List[Dict[str, str]]:
        """
        Discover posts across all configured feeds (no database access).
        Returns a list of {"url", "post_date", "title", "feed"} dicts, newest-first per feed,
        de-duplicated by URL across feeds.
        """
        seen = set()
        discovered: List[Dict[str, str]] = []
        for feed_url in self.get_feed_urls():
            posts = self.fetch_feed(feed_url)
            print(f"📊 Feed {feed_url}: {len(posts)} items")
            for post in posts:
                if post["url"] in seen:
                    continue
                seen.add(post["url"])
                post["feed"] = feed_url
                discovered.append(post)
        return discovered

    def collect_links(self):
        """
        Collect article links from Medium supply chain security RSS feeds and process them with analysis
        """
        print(f"🔗 Starting link collection for {self.name}")

        try:
            delay = self.config.get("delay", 2)
            seen = set()

            for feed_url in self.get_feed_urls():
                print(f"📄 Processing Medium feed: {feed_url}")
                posts = self.fetch_feed(feed_url)

                if not posts:
                    print(f"⚠️  No articles found in {feed_url}")
                    continue

                print(f"📊 Found {len(posts)} articles")

                for post in posts:
                    news_url = post["url"]
                    formatted_date = post["post_date"]

                    if news_url in seen:
                        continue
                    seen.add(news_url)

                    try:
                        print(f"medium {formatted_date} {news_url}")

                        # Process the link with analysis
                        if not self.process_discovered_link_with_analysis(formatted_date, news_url):
                            # Duplicate found: feed is newest-first, so everything
                            # older in this feed is already collected.
                            break

                        print(f"✅ Processed: {news_url} (date: {formatted_date})")
                        time.sleep(delay)

                    except Exception as article_error:
                        print(f"❌ Error processing article: {article_error}")
                        continue

        except Exception as e:
            print(f"❌ Error in link collection: {e}")

        print(f"🎯 Link collection completed. Found {self.stats['links_discovered']} articles")
        return self.stats['links_discovered']

    # ------------------------------------------------------------------ #
    # Content extraction
    # ------------------------------------------------------------------ #

    @staticmethod
    def _is_blocked_page(title: str, html: str) -> bool:
        """Detect the Cloudflare WAF block page Medium serves to this host intermittently"""
        title_l = (title or "").lower()
        if "attention required" in title_l or "access denied" in title_l:
            return True
        head = (html or "")[:20000].lower()
        return "you have been blocked" in head or "cf-error-details" in head

    def _extract_content_requests(self, url: str) -> Optional[str]:
        """Fetch the article page with requests and parse `article > section`"""
        try:
            response = self.session.get(url, timeout=30)
        except Exception as e:
            print(f"⚠️  requests fetch failed for {url}: {e}")
            return None

        if response.status_code != 200:
            print(f"⚠️  requests fetch got HTTP {response.status_code} for {url}")
            return None

        soup = BeautifulSoup(response.text, 'html.parser')
        title = soup.title.string if soup.title and soup.title.string else ""
        if self._is_blocked_page(title, response.text):
            print(f"⚠️  Cloudflare block page (requests) for {url}")
            return None

        article = soup.find("article")
        section = article.find("section") if article else None
        if section is None:
            print(f"⚠️  No article section in HTML for {url}")
            return None

        content = self.parse_elements(None, _SoupElement(section))
        if not content or len(content) < self.MIN_CONTENT_CHARS:
            return None
        return content

    def _extract_content_selenium(self, url: str) -> Optional[str]:
        """Fetch the article page with Selenium and parse `article > section`"""
        driver = self.get_content_driver()
        driver.implicitly_wait(5)
        driver.get(url)

        if self._is_blocked_page(driver.title, driver.page_source):
            print(f"⚠️  Cloudflare block page (selenium) for {url}")
            # A blocked browser session stays blocked; start fresh next time.
            self.close_content_driver()
            return None

        # Wait for the article body, then a short scroll to settle lazy content
        WebDriverWait(driver, 15).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, "article section"))
        )
        self.smooth_scroll(driver, duration=3)

        # Find the first article element
        article_element = driver.find_element(By.TAG_NAME, "article")

        # Find the first section under the article (this is the main content area)
        content_section = article_element.find_element(By.TAG_NAME, "section")

        # Use ContentExtractor to parse elements from the content section
        content = self.parse_elements(driver, content_section)
        if not content or len(content) < self.MIN_CONTENT_CHARS:
            return None
        return content

    def extract_content(self, url: str, driver=None) -> Optional[str]:
        """
        Extract article content from Medium: the author's/publication's RSS feed first
        (not behind Cloudflare), then a plain HTTP fetch, then Selenium.
        Returns None if all fail (article older than the feed window and page blocked).
        """
        print(f"🔍 Extracting content from: {url}")

        try:
            content = self._extract_content_feed(url)
            if content:
                return content
        except Exception as e:
            print(f"⚠️  author feed extraction error for {url}: {e}")

        try:
            content = self._extract_content_requests(url)
            if content:
                return content
        except Exception as e:
            print(f"⚠️  requests extraction error for {url}: {e}")

        try:
            content = self._extract_content_selenium(url)
            if content:
                return content
        except Exception as e:
            print(f"❌ Error extracting content from {url}: {e}")

        return None

    @staticmethod
    def _author_feed_url(url: str) -> Optional[str]:
        """medium.com/@user/slug -> medium.com/feed/@user; medium.com/pub/slug ->
        medium.com/feed/pub; sub.medium.com/slug -> sub.medium.com/feed."""
        m = re.match(r"^(https?://)([^/]+)/([^/?#]+)/[^/]+", url)
        if not m:
            return None
        scheme, host, first = m.groups()
        if host in ("medium.com", "www.medium.com"):
            return f"{scheme}medium.com/feed/{first}"
        if host.endswith(".medium.com"):
            return f"{scheme}{host}/feed"
        return None

    def _extract_content_feed(self, url: str) -> Optional[str]:
        """Full article text from the author's / publication's RSS feed.

        Article pages sit behind a Cloudflare JS challenge ("Just a moment...", 403) that
        blocks requests, headless Chrome and FlareSolverr alike; the per-author and
        per-publication feeds are not challenged and carry the whole post in
        <content:encoded> for their ~10 newest entries (tag feeds carry no body)."""
        feed = self._author_feed_url(url)
        if not feed:
            return None
        try:
            response = self.session.get(feed, timeout=30)
            response.raise_for_status()
        except Exception as e:
            print(f"⚠️  author feed fetch failed for {feed}: {e}")
            return None
        post_id = url.split("?")[0].rstrip("/").rsplit("-", 1)[-1]
        for item in re.findall(r"<item>(.*?)</item>", response.text, re.S):
            if post_id not in item:
                continue
            m = re.search(r"<content:encoded><!\[CDATA\[(.*?)\]\]></content:encoded>", item, re.S)
            if not m:
                return None
            content = self.soup_to_text(BeautifulSoup(m.group(1), 'html.parser'))
            return content if content and len(content) >= self.MIN_CONTENT_CHARS else None
        return None

    def run(self) -> dict:
        """
        Main method to execute the complete Medium crawling pipeline:
        1. Collect links from Medium supply chain security tag
        2. Extract content from each link
        3. Perform LLM analysis on content
        4. Save everything to storage

        Returns:
            dict: Summary of the crawling results
        """
        from datetime import datetime
        start_time = datetime.now()

        try:
            self.logger.info("🚀 Starting Medium crawler pipeline...")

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

            self.logger.info(f"✅ Medium crawler completed: {self.stats['links_discovered']} discovered, "
                           f"{self.stats['content_saved']} content saved, {self.stats['links_failed']} failed")
            return result

        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            error_msg = f"❌ Medium crawler failed: {e}"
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
