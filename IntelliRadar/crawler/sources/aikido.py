#!/usr/bin/env python3
"""
Aikido Security Malware Monitor crawler
Extracts structured malware package data from Aikido's API.
Cookie-based auth: reads from configs/aikido_cookies.json (host-mounted volume).
Saves data directly as structured JSON without LLM analysis.

API: https://app.aikido.dev/api/malware/packages
Web: https://app.aikido.dev/reports/malware/software-supply-chain-attacks

Cookie refresh:
  When expired, update the cookie on the host machine:
  echo '{"auth":"<new_jwt>","x_group_id":"38639"}' > IntelliRadar/configs/aikido_cookies.json
  No container restart needed.
"""

import time
import json
import os
import logging
import requests
from datetime import datetime
from typing import Optional, Dict

from ..base import RequestsCrawler


ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "pypi",
    "python": "pypi",
    "nuget": "nuget",
    "go": "go",
    "golang": "go",
    "rubygems": "rubygem",
    "ruby": "rubygem",
    "maven": "maven",
    "rust": "rust",
    "crates.io": "rust",
    "packagist": "packagist",
    "php": "packagist",
    "vscode": "vscode",
    "vs code": "vscode",
    "open vsx": "vscode",
    "openvsx": "vscode",
    "chrome": "chrome",
    "wordpress": "wordpress",
    "skills": "skill",
    "skill": "skill",
    "skills_sh": "skill",
    "open_vsx": "vscode",
    "github actions": "github_actions",
    "github": "github_actions",
    "github_actions": "github_actions",
    "pub": "pub",
    "hex": "hex",
}


class AikidoCrawler(RequestsCrawler):
    """Crawler for Aikido Security Malware Monitor.
    Pure HTTP API crawler with cookie-based auth (no Selenium needed)."""

    def __init__(self):
        RequestsCrawler.__init__(self, "aikido")
        self.name = "aikido"
        self.logger = logging.getLogger("crawler.aikido")
        self.api_url = "https://app.aikido.dev/api/malware/packages"
        self.cookie_file = self._find_cookie_file()
        self.request_delay = 2.0
        self.max_pages = 1000
        self.page_size = 18
        self.x_group_id = "38639"
        self.stats = {
            'links_discovered': 0,
            'content_saved': 0,
            'links_processed': 0,
            'links_failed': 0,
            'pages_fetched': 0,
            'auth_ok': False
        }

    def _find_cookie_file(self) -> str:
        candidates = [
            "/app/intelliradar/configs/aikido_cookies.json",
            os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "..", "..", "configs", "aikido_cookies.json"),
        ]
        for path in candidates:
            resolved = os.path.realpath(path)
            if os.path.exists(resolved):
                return resolved
        return candidates[0]

    def _load_cookies(self) -> Optional[Dict[str, str]]:
        """Load cookies from JSON file (re-read each time for hot-reload).

        Supports formats:
          1. Clean JSON: {"auth": "<jwt>", "x_group_id": "38639"}
          2. Raw browser cookie string: {"raw": "...auth=eyJ...; intercom-session=..."}
          3. Full cookie string in auth field: {"auth": "...auth=eyJ...; ..."}
        """
        try:
            data = None
            # Prefer admin-managed value from platform settings (set in the admin
            # console; no file edit / container rebuild needed). File is fallback.
            try:
                from runtime_config import get_section
                aik = (get_section("secrets", {}) or {}).get("aikido_cookies") or {}
                if aik.get("raw") or aik.get("auth"):
                    data = aik
            except Exception:
                data = None
            if data is None and os.path.exists(self.cookie_file):
                with open(self.cookie_file, 'r') as f:
                    data = json.load(f)

            if data:
                if data.get('x_group_id'):
                    self.x_group_id = data['x_group_id']

                if data.get('auth') and not data['auth'].startswith('_') and 'cookieyes' not in data['auth']:
                    return {"auth": data["auth"]}

                raw = data.get('raw', '')
                if raw:
                    auth = self._extract_auth_from_cookie_string(raw)
                    if auth:
                        return {"auth": auth}

                if data.get('auth') and '; ' in data['auth']:
                    auth = self._extract_auth_from_cookie_string(data['auth'])
                    if auth:
                        return {"auth": auth}

        except Exception as e:
            self.logger.error(f"Failed to load cookies: {e}")
        return None

    def _extract_auth_from_cookie_string(self, cookie_string: str) -> Optional[str]:
        """Extract auth JWT from a full browser cookie string."""
        for part in cookie_string.split('; '):
            if part.startswith('auth='):
                return part[5:]
        return None

    def _test_api(self, cookies: Dict[str, str]) -> bool:
        try:
            resp = requests.get(
                self.api_url,
                params={'page': 0, 'status': 'MALWARE'},
                cookies=cookies,
                headers={'accept': 'application/json', 'x-group-id': self.x_group_id},
                timeout=15
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _fetch_page(self, cookies: Dict[str, str], page: int) -> Optional[list]:
        try:
            resp = requests.get(
                self.api_url,
                params={'page': page, 'search': '', 'status': 'MALWARE'},
                cookies=cookies,
                headers={'accept': 'application/json', 'x-group-id': self.x_group_id},
                timeout=30
            )
            if resp.status_code == 200:
                data = resp.json()
                return data if isinstance(data, list) else []
            elif resp.status_code == 401:
                self.logger.error(f"Auth expired at page {page}")
                return None
            else:
                self.logger.warning(f"Page {page}: HTTP {resp.status_code}")
                return None
        except Exception as e:
            self.logger.error(f"Page {page} error: {e}")
            return None

    def _normalize_ecosystem(self, ecosystem: str) -> str:
        if not ecosystem:
            return "unknown"
        return ECOSYSTEM_MAP.get(ecosystem.strip().lower(), ecosystem.strip().lower())

    def _process_package(self, pkg: Dict) -> Optional[Dict]:
        """Convert Aikido API package to structured JSON format"""
        package_name = pkg.get("package_name", "").strip()
        if not package_name:
            return None

        ecosystem = pkg.get("ecosystem", "")
        package_manager = self._normalize_ecosystem(ecosystem)
        version = pkg.get("version", "")

        discovery_date = ""
        for ts_field in ["detected_on", "release_date"]:
            ts = pkg.get(ts_field)
            if ts and isinstance(ts, (int, float)):
                try:
                    discovery_date = datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
                    break
                except Exception:
                    pass

        result = {
            "Package Name": package_name,
            "Package Manager": package_manager,
        }

        if version:
            result["Package Version"] = [str(version)]

        if discovery_date:
            result["Date of Discovery"] = discovery_date

        reasons = pkg.get("reasons", [])
        if reasons:
            result["Attack Method"] = reasons

        result["Discoverer"] = "Aikido Security"

        return result

    def collect_links(self):
        pass

    def run(self) -> Dict:
        self.logger.info("Starting Aikido Security crawler...")

        cookies = self._load_cookies()
        if not cookies:
            self.logger.error(
                f"No cookies found. Please save your Aikido auth cookie to:\n"
                f"  {self.cookie_file}\n"
                f"  Format: {{\"auth\":\"<jwt>\",\"x_group_id\":\"38639\"}}"
            )
            return {
                'source': self.name,
                'status': 'error',
                'error': 'No cookie file found'
            }

        if not self._test_api(cookies):
            self.logger.error(
                "Cookie expired or invalid. Please update:\n"
                f"  {self.cookie_file}"
            )
            return {
                'source': self.name,
                'status': 'error',
                'error': 'Cookie expired - please refresh'
            }

        self.stats['auth_ok'] = True
        self.logger.info("Auth validated, starting pagination...")

        page = 0
        consecutive_empty = 0
        consecutive_no_new = 0
        prev_ids = set()

        while page < self.max_pages:
            packages = self._fetch_page(cookies, page)

            if packages is None:
                self.logger.error(f"API error at page {page}, stopping")
                break

            if not packages:
                consecutive_empty += 1
                if consecutive_empty >= 3:
                    self.logger.info("3 consecutive empty pages, stopping")
                    break
                page += 1
                time.sleep(self.request_delay)
                continue

            current_ids = {p.get('id') for p in packages if p.get('id')}
            if current_ids and current_ids == prev_ids:
                self.logger.info(f"Page {page} returned same data as previous, stopping")
                break
            prev_ids = current_ids

            consecutive_empty = 0
            self.stats['pages_fetched'] += 1

            new_on_page = 0
            for pkg in packages:
                result = self._process_package(pkg)
                if not result:
                    continue

                package_name = result["Package Name"]
                package_manager = result.get("Package Manager", "unknown")
                version = ""
                if result.get("Package Version"):
                    version = result["Package Version"][0]

                pkg_url = f"https://app.aikido.dev/malware/{package_manager}/{package_name}"
                if version:
                    pkg_url += f"/{version}"

                if self.is_url_collected(pkg_url):
                    continue

                self._collected_urls.add(pkg_url)
                self.stats['links_discovered'] += 1
                new_on_page += 1

                post_date = result.get("Date of Discovery", "")
                try:
                    self.storage.save_link_with_data(
                        source=self.name,
                        url=pkg_url,
                        post_date=post_date,
                        structured_data=result
                    )
                    self.stats['content_saved'] += 1
                except Exception as e:
                    self.logger.error(f"Failed to save {package_name}: {e}")
                    self.stats['links_failed'] += 1

            self.logger.info(
                f"Page {page}: {len(packages)} packages, {new_on_page} new "
                f"(total: {self.stats['links_discovered']})"
            )

            # Stop after several consecutive pages with no NEW packages — this is
            # the normal incremental-crawl exit (we've reached already-collected
            # data). Tracked separately from `consecutive_empty` (which counts
            # genuinely empty API responses) so a full-but-all-seen page still
            # advances the early-stop counter.
            if new_on_page == 0:
                consecutive_no_new += 1
                if consecutive_no_new >= 3:
                    self.logger.info("No new packages for 3 consecutive pages, stopping")
                    break
            else:
                consecutive_no_new = 0

            page += 1
            time.sleep(self.request_delay)

        self.logger.info(
            f"Aikido crawl complete: {self.stats['pages_fetched']} pages, "
            f"{self.stats['links_discovered']} discovered, "
            f"{self.stats['content_saved']} saved"
        )

        return {
            'source': self.name,
            'status': 'success',
            'links_discovered': self.stats['links_discovered'],
            'content_saved': self.stats['content_saved'],
            'links_failed': self.stats['links_failed'],
            'pages_fetched': self.stats['pages_fetched'],
        }
