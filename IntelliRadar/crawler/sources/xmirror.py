"""
XMirror crawler - integrated link collection, content extraction and LLM analysis
Uses ContentExtractor base class for content extraction functionality
Integrates IntelligenceAnalyzer for threat intelligence analysis

www.xmirror.cn is a Next.js (App Router) site. Nothing here needs a browser:

* The bulletin list is served by the site's own JSON API
  ``GET /api2/Data/getNewsList?page_size=N&page_num=P&type=0&title=``
  (the exact call the /dynamic page makes client-side; ``?page=N`` on the
  HTML route is ignored by the server and always renders page 1).
* The bulletin body is server-rendered into the article HTML as a React
  Server Components text chunk (``defaultData.data.content`` -> ``"$13"`` ->
  ``13:T<hexlen>,<html>`` inside the ``self.__next_f.push`` stream).

Headless Chrome used to be the only path and regularly hung until Selenium's
120 s socket timeout because Chrome never fires ``load`` on these pages even
after every request has finished. Selenium is now only a bounded (eager,
short-timeout) fallback for the article body if the RSC payload cannot be
parsed - e.g. if the site is rebuilt with a different payload shape.
"""

import time
import json
import os
import re
from pathlib import Path
from typing import Optional, List, Dict
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from selenium import webdriver
from bs4 import BeautifulSoup, Tag
from ..base import RequestsCrawler
from configs.crawler_config import SOURCES
from ..content_extractor import ContentExtractor
from analysis.intelligence_analyzer import IntelligenceAnalyzer
from utils.time_utils import normalize_datetime, get_date_only


class XMirrorCrawler(RequestsCrawler, ContentExtractor):
    """Integrated crawler for XMirror Security Dynamic with link collection, content extraction and LLM analysis"""

    BASE_URL = "https://www.xmirror.cn"
    LIST_API = f"{BASE_URL}/api2/Data/getNewsList"
    LIST_PAGE = f"{BASE_URL}/dynamic"
    ARTICLE_URL = f"{BASE_URL}/particulars?type=dt&id={{}}"
    # (connect, read) timeouts for plain HTTP. The list API answers in ~1 s
    # and article pages in ~2 s, so anything past this is a real outage.
    HTTP_TIMEOUT = (10, 20)
    # Bounded Selenium fallback: eager page-load strategy + short timeouts so a
    # broken page costs at most ~30 s instead of the 120 s socket timeout.
    SELENIUM_PAGE_LOAD_TIMEOUT = 15
    SELENIUM_WAIT_TIMEOUT = 15

    def __init__(self):
        RequestsCrawler.__init__(self, "xmirror")
        ContentExtractor.__init__(self)
        self.config = SOURCES["xmirror"]
        self.name = "xmirror"  # Add name attribute for compatibility
        self._content_driver = None
        self.page_size = int(self.config.get("articles_per_page", 5))
        self.session.headers.update({
            'Accept': 'application/json, text/plain, */*',
            'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
            'Referer': self.LIST_PAGE,
        })
        # Statistics tracking
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0
        }

    def get_content_driver(self):
        """Get or create a dedicated WebDriver for content extraction (fallback path only)"""
        if self._content_driver is None:
            options = Options()
            options.add_argument("--headless")
            options.add_argument("--disable-gpu")
            options.add_argument("--no-sandbox")
            options.add_argument("--disable-dev-shm-usage")
            options.add_argument("--disable-blink-features=AutomationControlled")
            options.add_argument("--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
            # Return from driver.get() at DOMContentLoaded: xmirror.cn never
            # reaches the 'load' event in headless Chrome (renderer timeout).
            options.page_load_strategy = "eager"
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            chromedriver_path = os.path.join(base_dir, "drivers", "linux", "chromedriver")
            driver = webdriver.Chrome(service=Service(chromedriver_path), options=options)
            driver.set_page_load_timeout(self.SELENIUM_PAGE_LOAD_TIMEOUT)
            driver.implicitly_wait(5)
            self._content_driver = driver
        return self._content_driver

    def close_content_driver(self):
        """Close the dedicated content driver"""
        if self._content_driver:
            try:
                self._content_driver.quit()
            except Exception:
                pass
            self._content_driver = None

    # ------------------------------------------------------------------ #
    # Next.js RSC payload helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _decode_rsc_stream(html: str) -> str:
        """Concatenate every ``self.__next_f.push([1,"..."])`` chunk into the raw RSC stream"""
        parts = []
        for raw in re.findall(r'self\.__next_f\.push\(\[1,"((?:[^"\\]|\\.)*)"\]\)', html):
            try:
                parts.append(json.loads(f'"{raw}"'))
            except ValueError:
                continue
        return "".join(parts)

    @staticmethod
    def _rsc_text_chunk(stream: str, ref: str) -> Optional[str]:
        """
        Resolve a ``$<ref>`` text reference: ``<ref>:T<hexlen>,`` is followed by
        exactly <hexlen> UTF-8 *bytes* of text (possibly spanning several pushes).
        """
        header = re.search(rf'(?:^|\n){re.escape(ref)}:T([0-9a-fA-F]+),', stream)
        if not header:
            return None
        length = int(header.group(1), 16)
        payload = stream[header.end():].encode("utf-8")[:length]
        return payload.decode("utf-8", "ignore")

    @classmethod
    def _parse_ssr_news_list(cls, html: str) -> List[Dict]:
        """Extract ``newsList.data.list`` from the server-rendered /dynamic page (page 1 only)"""
        stream = cls._decode_rsc_stream(html)
        match = re.search(r'"newsList":\{"code":200,"msg":"[^"]*","data":\{"list":(\[.*?\]),"page_info"', stream, re.DOTALL)
        if not match:
            return []
        try:
            return json.loads(match.group(1))
        except ValueError:
            return []

    # ------------------------------------------------------------------ #
    # Link discovery
    # ------------------------------------------------------------------ #

    def fetch_page_items(self, page_index: int) -> Optional[List[Dict]]:
        """
        Fetch one page of bulletins (newest first) from the JSON API.
        Returns a list of {id,title,cdate,...} dicts, [] when past the last page,
        or None if the page could not be fetched.
        """
        params = {
            "page_size": self.page_size,
            "page_num": page_index,
            "type": 0,       # 0 = 全部 (all categories)
            "title": "",
        }
        started = time.time()
        try:
            response = self.session.get(self.LIST_API, params=params, timeout=self.HTTP_TIMEOUT)
            response.raise_for_status()
            payload = response.json()
        except Exception as e:
            self.logger.warning(f"⚠️ List API failed for page {page_index} after {time.time() - started:.1f}s: {e}")
            payload = None

        if isinstance(payload, dict) and payload.get("code") == 200:
            data = payload.get("data") or {}
            items = data.get("list") or []
            self.logger.info(f"📡 List API page {page_index}: {len(items)} items in {time.time() - started:.1f}s "
                             f"(total_count={data.get('page_info', {}).get('total_count')})")
            return items

        if payload is not None:
            self.logger.warning(f"⚠️ List API returned unexpected payload for page {page_index}: {str(payload)[:200]}")

        # Fallback (page 1 only): the SSR HTML of /dynamic embeds the same list
        if page_index == 1:
            self.logger.info("🔁 Falling back to server-rendered /dynamic page for page 1")
            try:
                response = self.session.get(self.LIST_PAGE, timeout=self.HTTP_TIMEOUT)
                response.raise_for_status()
                items = self._parse_ssr_news_list(response.text)
                if items:
                    self.logger.info(f"📡 SSR fallback page 1: {len(items)} items")
                    return items
                self.logger.warning("⚠️ SSR fallback: no newsList found in /dynamic HTML")
            except Exception as e:
                self.logger.warning(f"⚠️ SSR fallback failed: {e}")
        return None

    def collect_links(self):
        """Collect links from XMirror dynamic pages via the site's JSON API (no browser needed)"""
        try:
            for page_index in range(1, self.config["max_pages"] + 1):
                self.logger.info(f"Processing XMirror page {page_index}: {self.LIST_API} (page_num={page_index}, page_size={self.page_size})")

                items = self.fetch_page_items(page_index)
                if items is None:
                    if page_index == 1:
                        self.logger.error("❌ Failed to fetch first page of XMirror bulletins, aborting")
                        return
                    self.logger.warning(f"Skipping page {page_index} (fetch failed)")
                    continue

                if not items:
                    self.logger.info(f"No articles on page {page_index} - reached end of list")
                    return

                self.logger.info(f"Found {len(items)} articles on page {page_index}")

                # Collect all article data first
                articles_data = []
                for i, item in enumerate(items):
                    try:
                        article_id = str(item.get("id", "")).strip()
                        if not article_id.isdigit():
                            self.logger.warning(f"Skipping article {i+1} with invalid id: {item.get('id')!r}")
                            continue
                        title_text = (item.get("title") or "N/A").strip()
                        full_link = self.ARTICLE_URL.format(article_id)
                        formatted_date = get_date_only(item.get("cdate") or "") or "None"

                        self.logger.info(f"Processing article {i+1}/{len(items)} on page {page_index}: ID={article_id}")
                        self.logger.info(f"  Title: {title_text[:50]}{'...' if len(title_text) > 50 else ''}")
                        self.logger.info(f"  Date: {formatted_date}")
                        self.logger.info(f"  URL: {full_link}")

                        articles_data.append({
                            'title': title_text,
                            'url': full_link,
                            'date': formatted_date
                        })
                    except Exception as e:
                        self.logger.warning(f"Error collecting article {i+1}: {e}")

                # Now process all collected articles
                self.logger.info(f"Starting to process {len(articles_data)} collected articles from page {page_index}")
                for idx, article_data in enumerate(articles_data):
                    try:
                        self.logger.info(f"Processing article {idx+1}/{len(articles_data)}: {article_data['url']}")

                        # Process the link
                        if not self.process_discovered_link_with_analysis(
                            article_data['date'],
                            article_data['url'],
                            article_data['title']
                        ):
                            # Duplicate found, stop processing
                            self.logger.info(f"Duplicate found: {article_data['url']} - stopping processing")
                            return

                        self.logger.info(f"Successfully processed article {idx+1}: {article_data['title'][:30]}...")
                        print("xmirror", article_data['date'], article_data['url'])

                    except Exception as e:
                        self.logger.error(f"Error processing article {idx+1}: {e}")
                        continue

                self.logger.info(f"📊 Page {page_index} completed: {len(articles_data)} articles processed")
                if len(items) < self.page_size:
                    self.logger.info(f"Page {page_index} was short ({len(items)} < {self.page_size}) - reached end of list")
                    return
                self.delay()

        finally:
            pass

    def process_discovered_link_with_analysis(self, post_date: str, url: str, title: str = None) -> bool:
        """
        Enhanced link processing with LLM analysis using unified StorageManager
        Returns False if duplicate found (should stop), True to continue
        """
        self.logger.info(f"🔍 Checking for duplicates: {url}")

        # Check if already processed
        if self.storage.is_duplicate(url):
            self.logger.info(f"❌ Duplicate found: {url}")
            return False

        self.logger.info(f"✅ New article found, proceeding with content extraction...")

        # Update statistics - link discovered
        self.stats['links_discovered'] += 1
        self.stats['links_processed'] += 1

        # Extract content
        self.logger.info(f"📄 Extracting content from: {url}")
        content = self.extract_content(url)
        if not content:
            self.logger.warning(f"⚠️ Failed to extract content from {url}")
            # Still save the link even if content extraction failed
            self.logger.info(f"💾 Saving link entry without content...")
            self.storage.save_link_entry(self.name, url, post_date)
            self.stats['links_failed'] += 1
            return True

        self.logger.info(f"✅ Content extracted successfully ({len(content)} characters)")
        self.stats['content_saved'] += 1

        # Perform LLM analysis
        self.logger.info(f"🤖 Performing LLM analysis for {url}...")
        analyzer = IntelligenceAnalyzer()
        analysis_result = analyzer.analyze_content(content)
        self.logger.info(f"✅ LLM analysis completed")

        # Save link with content and analysis results using unified storage
        self.logger.info(f"💾 Saving to database: {url}")
        timestamp = self.storage.save_link_with_analysis(
            self.name, url, post_date, content, analysis_result
        )

        self.logger.info(f"🎉 Successfully processed and analyzed: {url} (timestamp: {timestamp})")
        return True

    # ------------------------------------------------------------------ #
    # Content extraction
    # ------------------------------------------------------------------ #

    def html_to_text(self, html: str) -> str:
        """Flatten article HTML to text with the same rules ContentExtractor.parse_elements applies"""
        soup = BeautifulSoup(html, 'html.parser')
        page_content = ""

        def process_tag(tag):
            nonlocal page_content
            for br in tag.find_all("br"):
                br.replace_with("\n")
            if tag.name in ['p', 'code', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6']:
                tag_content = tag.get_text().strip()
                if tag_content:
                    page_content += '\n' + tag_content
            elif tag.name == 'table':
                page_content += '\n' + self.parse_table(tag)
            elif tag.name in ['ul', 'ol']:
                page_content += '\n' + self.parse_list_tags(tag)
            elif tag.name in ['script', 'style', 'svg', 'iframe']:
                return
            else:
                children = [c for c in tag.children if isinstance(c, Tag)]
                if children:
                    for child in children:
                        process_tag(child)
                else:
                    tag_content = tag.get_text().strip()
                    if tag_content:
                        page_content += '\n' + tag_content

        for tag in soup.children:
            if isinstance(tag, Tag):
                process_tag(tag)
        return page_content.strip()

    def extract_article_from_html(self, html: str) -> Optional[str]:
        """Pull the bulletin body out of the server-rendered article page (RSC payload)"""
        stream = self._decode_rsc_stream(html)
        if not stream:
            return None
        # Long bodies are an RSC text reference ("content":"$13"); short ones are inlined
        # as a JSON string ("content":"<div>...</div>").
        match = re.search(r'"defaultData":\{"code":200,.*?"content":"((?:[^"\\]|\\.)*)"', stream, re.DOTALL)
        if not match:
            return None
        raw = match.group(1)
        if re.fullmatch(r"\$\d+", raw):
            body_html = self._rsc_text_chunk(stream, raw[1:])
        else:
            try:
                body_html = json.loads(f'"{raw}"')
            except ValueError:
                body_html = None
        if not body_html:
            return None
        # image-only bulletins (posters, calendars) have no text -> None
        return self.html_to_text(body_html) or None

    def extract_content_via_selenium(self, url: str) -> Optional[str]:
        """Bounded headless-Chrome fallback (eager load + short waits)"""
        driver = self.get_content_driver()
        started = time.time()
        try:
            driver.get(url)
        except Exception as e:
            # 'eager' usually returns well before the timeout; if not, the DOM may still be usable
            self.logger.warning(f"⚠️ Selenium page load did not finish in {time.time() - started:.1f}s: {str(e).splitlines()[0][:120]}")
        WebDriverWait(driver, self.SELENIUM_WAIT_TIMEOUT).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, "[class^='particulars_content__']"))
        )
        article_content = driver.find_element(By.CSS_SELECTOR, "[class^='particulars_content__']")
        return self.parse_elements(driver, article_content)

    def extract_content(self, url: str) -> Optional[str]:
        """Extract content from XMirror article"""
        try:
            self.logger.info(f"🌐 Fetching article page: {url}")
            started = time.time()
            response = self.session.get(url, timeout=self.HTTP_TIMEOUT)
            response.raise_for_status()
            self.logger.info(f"⏳ Article HTML fetched in {time.time() - started:.1f}s ({len(response.text)} bytes)")

            self.logger.info(f"📝 Parsing article body from server-rendered payload...")
            content = self.extract_article_from_html(response.text)
            if not content:
                self.logger.warning(f"⚠️ Article body not found in server-rendered payload, trying Selenium fallback")
                content = self.extract_content_via_selenium(url)

            if content:
                self.logger.info(f"✅ Content parsed successfully: {len(content)} characters")
            else:
                self.logger.warning(f"⚠️ No content extracted from article")

            return content

        except Exception as e:
            self.logger.error(f"❌ Error extracting XMirror content from {url}: {e}")
            return None

    def run(self) -> dict:
        """
        Main method to execute the complete XMirror crawling pipeline:
        1. Collect links from XMirror dynamic pages
        2. Extract content from each link
        3. Perform LLM analysis on content
        4. Save everything to storage

        Returns:
            dict: Summary of the crawling results
        """
        from datetime import datetime
        start_time = datetime.now()

        try:
            self.logger.info("🚀 Starting XMirror crawler pipeline...")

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

            self.logger.info(f"✅ XMirror crawler completed: {self.stats['links_discovered']} discovered, "
                           f"{self.stats['content_saved']} content saved, {self.stats['links_failed']} failed")
            return result

        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            error_msg = f"❌ XMirror crawler failed: {e}"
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


if __name__ == "__main__":
    """Main execution block for running the XMirror crawler directly"""
    crawler = XMirrorCrawler()
    try:
        result = crawler.run()
        print(f"\n✅ XMirror crawler completed: {result}")
    except Exception as e:
        print(f"\n❌ XMirror crawler failed: {e}")
        import traceback
        traceback.print_exc()
    finally:
        crawler.cleanup()
