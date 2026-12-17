#!/usr/bin/env python3
"""
SkillsMP full scan - occupation-driven recent sweep.

Replaces the old brute-force category x keyword DFS, which exploded
combinatorially on common stop-words (every "the"/"a"/"data" query stayed
capped, so it expanded forever), never converged, and bloated disk with
hundreds of MB of redundant JSON while only ever covering 1-2 categories.

New strategy: skillsmp.com maps every skill to the ~988 SOC occupations listed
at https://skillsmp.com/occupations. We enumerate those occupations and, for
each, pull the *newest* skills (sortBy=recent) via the occupation filter, which
partitions the catalog into small buckets (most < 500). We stop an occupation
early once a page yields no skill we don't already have, so steady-state runs
are cheap (typically one page per occupation) and naturally incremental.

Bounds (no more runaway): <= 988 occupations x <= 11 pages x 48/page. The API
hard-caps `limit` at 48 and page depth at ~500 results per filter, so a single
occupation query returns at most ~500 of its newest skills — which is far more
than a week's delta. Skills with no occupation mapping are still caught by the
2h incremental global "recent" feed (start_monitoring.py); this scan complements
it, it does not replace it.

Pipeline (unchanged contract):
  Phase 1 (this script): collect new skill metadata to skillsmp_data/{YYYY-MM-DD}/{occupation}.json
  Phase 2 (batch_process.py): download + DB-dedup + run detection

Dedup is defence-in-depth: Phase 1 skips skills already in the DB
(find_existing) AND batch_process re-checks before detecting, and the
(id, updated_at_version) unique index is the final backstop — so overlapping
occupations or re-runs never re-detect.

Schedule: weekly, via start_fullscan.py.
"""

import json
import os
import re
import sys
import time
import threading
import concurrent.futures
from datetime import datetime
from pathlib import Path

from curl_cffi import requests
from loguru import logger

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from configs.config import SkillMonitorConfig
from database.mongo_client import get_db_manager

API_ENDPOINT = "https://skillsmp.com/api/skills"
OCCUPATIONS_URL = "https://skillsmp.com/occupations"

LIMIT = 48               # API hard-caps `limit` at 48 (was 100; now 400s above 48)
MAX_PAGES = 11           # keep ~500 results/filter depth (48×11≈528) after the limit drop
MAX_WORKERS = 3
# Stop an occupation after a page where every skill is already in the DB — the
# "recent" tail below that is older and already collected.
EARLY_STOP_EMPTY_PAGES = 1

# ─── Cloudflare clearance (shared across worker threads) ───
# skillsmp.com is behind a Cloudflare JS challenge; bare curl_cffi gets 403.
# Solve once via FlareSolverr for a cf_clearance cookie + the UA it was issued
# for, then every request carries them. Re-solved (under lock) on 403.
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
                logger.info("[cloudflare] solved via FlareSolverr (cf_clearance obtained)")
                return True
            logger.warning(f"[cloudflare] FlareSolverr returned no cf_clearance: {r.json().get('status')}")
        except Exception as e:
            logger.error(f"[cloudflare] FlareSolverr solve failed: {e}")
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


BASE_DATA_DIR = Path(__file__).parent / "skillsmp_data"


def get_output_dir():
    today = datetime.utcnow().strftime("%Y-%m-%d")
    output_dir = BASE_DATA_DIR / today
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def fetch_occupations():
    """Parse the /occupations page → sorted list of SOC occupation slugs."""
    try:
        html = _cf_session().get(OCCUPATIONS_URL, timeout=30).text
    except Exception as e:
        logger.error(f"[occupations] fetch failed: {e}")
        return []
    slugs = sorted(set(re.findall(r"/occupations/([a-z0-9\-]+)", html)))
    return slugs


def fetch_with_retry(params, max_retries=8):
    for _ in range(max_retries):
        try:
            resp = _cf_session().get(API_ENDPOINT, params=params, timeout=20)
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 429:
                time.sleep(10)
                continue
            if resp.status_code == 403:
                # cf_clearance expired/invalid — re-solve via FlareSolverr and retry.
                solve_cloudflare(force=True)
                time.sleep(3)
                continue
            time.sleep(2)
        except Exception:
            time.sleep(2)
    return None


def process_occupation(slug, db, output_dir):
    """Collect this occupation's newest skills that aren't already in the DB.

    Returns the number of NEW skills written. Pages newest-first, stopping once a
    page yields nothing new (the rest of the tail is already collected) or the API
    page cap is reached.
    """
    output_file = output_dir / f"{slug}.json"
    if output_file.exists():
        return 0

    new_skills = []
    seen = set()          # (id, updatedAt) seen this run (dedup within occupation)
    empty_pages = 0

    for page in range(1, MAX_PAGES + 1):
        data = fetch_with_retry({
            "occupation": slug,
            "sortBy": "recent",
            "page": page,
            "limit": LIMIT,
        })
        if not data:
            break
        skills = data.get("skills", [])
        if not skills:
            break

        page_new = 0
        for sk in skills:
            sid = sk.get("id")
            ua = sk.get("updatedAt")
            if not sid or ua is None:
                continue
            try:
                ua = int(ua)
            except (TypeError, ValueError):
                continue
            sk["updatedAt"] = ua
            # dedup key as str() to match the stored (string) updated_at_version
            key = (sid, str(ua))
            if key in seen:
                continue
            seen.add(key)
            # Skip anything already in our DB — Phase 1 dedup so we never write
            # (and Phase 2 never re-downloads) the ~975k skills we already hold.
            if db.find_existing(sid, ua):
                continue
            new_skills.append(sk)
            page_new += 1

        if page_new == 0:
            empty_pages += 1
            if empty_pages >= EARLY_STOP_EMPTY_PAGES:
                break
        else:
            empty_pages = 0

        if not data.get("pagination", {}).get("hasNext"):
            break
        time.sleep(0.3)

    if new_skills:
        with open(output_file, "w") as f:
            json.dump(new_skills, f, ensure_ascii=False, indent=2)
    return len(new_skills)


def main():
    output_dir = get_output_dir()
    logger.info(f"SkillsMP occupation sweep → {output_dir}")

    # Solve Cloudflare once upfront so all worker threads share a valid clearance.
    if not solve_cloudflare():
        logger.error("[fatal] could not obtain Cloudflare clearance via FlareSolverr — aborting full scan")
        return

    occupations = fetch_occupations()
    if not occupations:
        logger.error("[fatal] parsed 0 occupations from /occupations — aborting full scan")
        return

    # The clearance cookie does not help when the API itself is blocked: every
    # occupation would then burn 8 retries and the run would end "complete, 0 new".
    # Ask for one page first and fail loudly instead.
    probe = fetch_with_retry({"occupation": occupations[0], "sortBy": "recent", "page": 1, "limit": LIMIT},
                             max_retries=2)
    if probe is None:
        logger.error(f"[fatal] SkillsMP API {API_ENDPOINT} is not answering (blocked?) — full scan FAILED, nothing collected")
        try:
            output_dir.rmdir()            # empty: let the scheduler try again on its next check
        except OSError:
            pass
        sys.exit(1)
    logger.info(f"Parsed {len(occupations)} SOC occupations; sweeping with {MAX_WORKERS} workers...")

    db = get_db_manager()
    total_new = 0
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(process_occupation, occ, db, output_dir): occ
            for occ in occupations
        }
        for future in concurrent.futures.as_completed(futures):
            occ = futures[future]
            done += 1
            try:
                count = future.result()
                total_new += count
                if count:
                    logger.info(f"[{done}/{len(occupations)}] {occ}: +{count} new")
            except Exception as e:
                logger.error(f"[{done}/{len(occupations)}] {occ}: {e}")

    logger.info(f"Full scan complete: {total_new} new skills across {len(occupations)} occupations")
    logger.info(f"Data saved to: {output_dir}/")
    if total_new > 0:
        logger.info("Run batch processing: python batch_process.py")
    else:
        logger.info("No new skills to process.")


if __name__ == "__main__":
    main()
