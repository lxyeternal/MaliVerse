#!/usr/bin/env python3
"""
SkillsMP full scan - exhaustive skill collection via category + DFS keyword search.

SkillsMP API caps results at 5000 per query. This script bypasses the limit by
combining category filtering with recursive keyword search (DFS) to enumerate
all skills across the platform.

Pipeline:
  Phase 1: This script collects all skill metadata to JSON files
  Phase 2: batch_process.py reads JSON, downloads, and runs detection

Output: skillsmp_data/{YYYY-MM-DD}/{category}.json

Schedule: Weekly via cron or manual execution.
"""

import json
import os
import sys
import time
import random
import threading
import urllib.request
import concurrent.futures
from datetime import datetime
from pathlib import Path

from curl_cffi import requests

from configs.config import SkillMonitorConfig

API_ENDPOINT = "https://skillsmp.com/api/skills"

# ─── Cloudflare clearance (shared across worker threads) ───
# skillsmp.com is behind a Cloudflare JS challenge; bare curl_cffi gets 403.
# We solve it once via FlareSolverr to obtain a cf_clearance cookie + the UA it
# was issued for, then every request carries them. Re-solved (under lock) on 403.
_CF_CLEARANCE = None
_CF_UA = None
_CF_LOCK = threading.Lock()


def solve_cloudflare(force=False):
    """Obtain/refresh the cf_clearance cookie + UA via FlareSolverr. Thread-safe;
    only one thread solves at a time, others reuse the fresh result."""
    global _CF_CLEARANCE, _CF_UA
    with _CF_LOCK:
        if _CF_CLEARANCE and not force:
            return True
        try:
            r = requests.post(
                SkillMonitorConfig.FLARESOLVERR_URL,
                json={"cmd": "request.get",
                      "url": SkillMonitorConfig.SKILLSMP_SITE_URL,
                      "maxTimeout": 70000},
                timeout=90,
            )
            sol = r.json().get("solution", {}) or {}
            ua = sol.get("userAgent")
            cf = next((c for c in sol.get("cookies", []) if c.get("name") == "cf_clearance"), None)
            if cf and cf.get("value") and ua:
                _CF_CLEARANCE, _CF_UA = cf["value"], ua
                print("[cloudflare] solved via FlareSolverr (cf_clearance obtained)")
                return True
            print(f"[cloudflare] FlareSolverr returned no cf_clearance: {r.json().get('status')}")
        except Exception as e:
            print(f"[cloudflare] FlareSolverr solve failed: {e}")
        return False


def _cf_session():
    """curl_cffi session seeded with the current cf_clearance + matching UA."""
    s = requests.Session(impersonate="chrome")
    headers = {"Accept": "application/json, text/plain, */*", "Referer": "https://skillsmp.com/"}
    if _CF_UA:
        headers["User-Agent"] = _CF_UA
    s.headers.update(headers)
    if _CF_CLEARANCE:
        s.cookies.set("cf_clearance", _CF_CLEARANCE, domain=".skillsmp.com")
    return s

CATEGORIES = [
    "academic", "architecture-patterns", "arts-crafts", "astronomy-physics",
    "automation-tools", "backend", "bioinformatics", "business-apps",
    "cicd", "cli-tools", "cloud", "cms-platforms", "code-quality",
    "computational-chemistry", "containers", "content-creation", "culinary-arts",
    "data-analysis", "data-engineering", "database-tools", "debugging",
    "defi", "design", "divination-mysticism", "documents", "domain-utilities",
    "ecommerce", "ecommerce-development", "education", "finance-investment",
    "framework-internals", "frontend", "full-stack", "gaming", "git-workflows",
    "health-fitness", "ide-plugins", "knowledge-base", "lab-tools",
    "literature-writing", "llm-ai", "machine-learning", "media", "mobile",
    "monitoring", "nosql-databases", "package-distribution", "payment",
    "philosophy-ethics", "productivity-tools", "project-management",
    "real-estate-legal", "sales-marketing", "scientific-computing", "scripting",
    "security", "smart-contracts", "sql-databases", "system-admin",
    "technical-docs", "testing", "web3-tools", "wellness-health",
    "",
]

MAX_WORKERS = 3

# Output directory
BASE_DATA_DIR = Path(__file__).parent / "skillsmp_data"


def get_output_dir():
    today = datetime.utcnow().strftime("%Y-%m-%d")
    output_dir = BASE_DATA_DIR / today
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def load_existing_ids(output_dir):
    """Load IDs from previous scan files for dedup."""
    existing_ids = set()

    # Load from all JSON files in skillsmp_data/
    for date_dir in BASE_DATA_DIR.iterdir():
        if not date_dir.is_dir():
            continue
        for json_file in date_dir.glob("**/*.json"):
            try:
                with open(json_file, "r") as f:
                    data = json.load(f)
                for item in data:
                    sid = item.get("id") or item.get("slug")
                    if sid:
                        existing_ids.add(sid)
            except Exception:
                pass

    print(f"Loaded {len(existing_ids)} existing IDs for dedup")
    return existing_ids


def load_search_words():
    """Load search keyword pool."""
    core_words = [
        "the", "and", "to", "of", "a", "in", "for", "is", "on", "that", "by", "this", "with",
        "data", "api", "app", "tool", "github", "python", "web", "ai", "model", "agent",
        "use", "create", "manage", "server", "file", "system", "code", "database", "sql",
        "json", "xml", "html", "js", "node", "linux", "docker", "test", "user", "time", "new",
    ]
    cloud_words = []
    try:
        url = "https://raw.githubusercontent.com/first20hours/google-10000-english/master/google-10000-english-no-swears.txt"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        cloud_words = urllib.request.urlopen(req, timeout=10).read().decode("utf-8").splitlines()[:3000]
    except Exception:
        cloud_words = ["it", "as", "be", "are", "from", "or", "an", "will", "my"]

    fallback_chars = list("1234567890qwertyuiopasdfghjklzxcvbnm")
    full_pool = list(dict.fromkeys(core_words + cloud_words + fallback_chars))
    print(f"Search word pool: {len(full_pool)} words")
    return core_words, full_pool


def fetch_with_retry(params, max_retries=15):
    for retry in range(max_retries):
        try:
            resp = _cf_session().get(API_ENDPOINT, params=params, timeout=20)
            if resp.status_code == 429:
                time.sleep(10)
                continue
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 403:
                # cf_clearance expired/invalid — re-solve via FlareSolverr and retry.
                solve_cloudflare(force=True)
                time.sleep(3)
                continue
            if resp.status_code == 500 and not params.get("search"):
                # API rejects empty search - add minimal search term
                params["search"] = "a"
                continue
            time.sleep(3)
        except Exception:
            time.sleep(3)
    return None


def build_params(page, limit, sort, param_key, category, search):
    params = {"page": page, "limit": limit, "sortBy": sort}
    if param_key in ("category", "domain"):
        params[param_key] = category
    # API requires non-empty search to avoid 500
    params["search"] = search if search else "a"
    return params


def extract_total(data):
    if not data:
        return 0
    pag = data.get("pagination", {})
    return pag.get("totalAll") or pag.get("total", 0)


def process_category(category, core_words, full_words, existing_ids, output_dir):
    cat_name = category if category else "global_pool"
    output_file = output_dir / f"{cat_name}.json"

    if output_file.exists():
        print(f"[skip] {cat_name} already exists")
        return 0

    time.sleep(random.uniform(0.5, 3.0))

    local_new = []
    valid_key = None
    total_all = 0
    last_save = 0

    print(f"[start] {cat_name}")

    # Probe with search term (API rejects empty search)
    if category == "":
        valid_key = "global"
        probe = fetch_with_retry(build_params(1, 10, "recent", "global", "", "a"))
        total_all = extract_total(probe)
    else:
        probe_cat = fetch_with_retry(build_params(1, 10, "recent", "category", category, "a"))
        total_cat = extract_total(probe_cat)

        probe_dom = fetch_with_retry(build_params(1, 10, "recent", "domain", category, "a"))
        total_dom = extract_total(probe_dom)

        if total_cat >= total_dom:
            valid_key = "category"
            total_all = total_cat
        elif total_dom > 0:
            valid_key = "domain"
            total_all = total_dom
        else:
            print(f"[empty] {cat_name}: 0 skills")
            return 0

    # Phase 1: Paginated scan with different sort orders
    for sort_by in ("stars", "recent"):
        params = build_params(1, 100, sort_by, valid_key, category, "a")
        p_data = fetch_with_retry(params)
        if not p_data:
            continue

        pages = min(p_data.get("pagination", {}).get("totalPages", 1), 50)
        for p in range(1, pages + 1):
            page_data = p_data if p == 1 else fetch_with_retry(
                build_params(p, 100, sort_by, valid_key, category, "a"))
            if not page_data:
                continue

            for s in page_data.get("skills", []):
                sid = s.get("id") or s.get("slug")
                if sid and sid not in existing_ids:
                    existing_ids.add(sid)
                    local_new.append(s)

            if len(local_new) - last_save >= 200:
                with open(output_file, "w") as f:
                    json.dump(local_new, f, ensure_ascii=False, indent=2)
                last_save = len(local_new)
            time.sleep(0.3)

    # Phase 2: DFS keyword search
    current_pool = core_words if (valid_key != "global" and total_all <= 20000) else full_words
    dfs_queue = [[w] for w in current_pool]

    while dfs_queue:
        combo = dfs_queue.pop(0)
        search_str = " ".join(combo)

        params = build_params(1, 100, "stars", valid_key, category, search_str)
        data = fetch_with_retry(params)
        if not data:
            continue

        pagination = data.get("pagination", {})
        is_capped = pagination.get("isCapped", False)
        total_pages = pagination.get("totalPages", 0)

        if total_pages == 0:
            continue

        fetch_pages = min(total_pages, 50)
        for page in range(1, fetch_pages + 1):
            p_data = data if page == 1 else fetch_with_retry(
                build_params(page, 100, "stars", valid_key, category, search_str))
            if not p_data:
                continue
            for s in p_data.get("skills", []):
                sid = s.get("id") or s.get("slug")
                if sid and sid not in existing_ids:
                    existing_ids.add(sid)
                    local_new.append(s)
            time.sleep(0.3)

        # If capped, go deeper with more keywords
        if is_capped:
            last_word = combo[-1]
            try:
                start_idx = current_pool.index(last_word) + 1
            except ValueError:
                start_idx = len(current_pool)

            if start_idx < len(current_pool):
                for next_word in reversed(current_pool[start_idx:]):
                    dfs_queue.insert(0, combo + [next_word])

        if len(local_new) - last_save >= 200:
            with open(output_file, "w") as f:
                json.dump(local_new, f, ensure_ascii=False, indent=2)
            last_save = len(local_new)

    # Final save
    if local_new:
        with open(output_file, "w") as f:
            json.dump(local_new, f, ensure_ascii=False, indent=2)

    print(f"[done] {cat_name}: {len(local_new)} new skills")
    return len(local_new)


def main():
    output_dir = get_output_dir()
    print(f"Output: {output_dir}")

    existing_ids = load_existing_ids(output_dir)
    core_words, full_words = load_search_words()

    # Solve Cloudflare once upfront so all worker threads share a valid clearance.
    if not solve_cloudflare():
        print("[fatal] could not obtain Cloudflare clearance via FlareSolverr — aborting full scan")
        return

    print(f"Starting full scan with {MAX_WORKERS} workers...")

    total_new = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(
                process_category, cat, core_words, full_words, existing_ids, output_dir
            ): cat
            for cat in CATEGORIES
        }

        for future in concurrent.futures.as_completed(futures):
            cat = futures[future]
            try:
                count = future.result()
                total_new += count
            except Exception as e:
                print(f"[error] {cat}: {e}")

    print(f"\nFull scan complete: {total_new} new skills")
    print(f"Data saved to: {output_dir}/")

    if total_new > 0:
        print(f"Run batch processing: python batch_process.py")
    else:
        print("No new skills to process.")


if __name__ == "__main__":
    main()
