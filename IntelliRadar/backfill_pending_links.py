#!/usr/bin/env python3
"""Backfill `intelliradar_links` rows stuck in status=pending (link saved, never analysed).

Why they exist: GitHub advisory fetches failed on the unauthenticated 60/h rate limit
(mid-2026) and article pages failed content extraction; the crawlers dedupe by URL, so a
pending link is never revisited. This script re-processes them with the normal storage
functions, so the merger picks the new `verify` records up on its next cycle.

    python backfill_pending_links.py [--sources github,thehackernews] [--limit N] [--older-than-days 30] [--dry]

NOTE: the scheduler runs retry_pending() every cycle for links <= 30 days old, so run this
CLI with --older-than-days 30 to avoid processing the same links twice; and because it writes
concurrently with the scheduled merger, follow it with
    python remerge_verify_records.py --since <start time of this run>

Per source:
  github            -> fetch_advisory_structured (REST API, token from settings) ->
                       save_github_analysis_result + status processed
  article sources   -> <crawler>.extract_content(url) -> save_content ->
                       IntelligenceAnalyzer.analyze_content -> save_analysis_results
  snykdb            -> skipped (needs manager + package name; handled separately)

Links that fail again get `backfill_attempts` / `backfill_error` on the link doc and stay
pending; links whose content has no threat indicators are marked processed (has_analysis
False) so they are not retried forever.
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime, timedelta

sys.path.insert(0, "/app/intelliradar")

from database.mongodb_manager import MongoDBStorageManager as MongoDBManager  # noqa: E402
from database.mongodb_schema import DocumentStatus  # noqa: E402
from crawler.sources.github import fetch_advisory_structured, github_api_token  # noqa: E402
from analysis.intelligence_analyzer import LLM_FAILED  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s - backfill - %(levelname)s - %(message)s",
                    handlers=[logging.StreamHandler(),
                              logging.FileHandler("/app/intelliradar/logs/backfill_pending_links.log")])
log = logging.getLogger("backfill")

SKIP_SOURCES = {"snykdb", "osv", "aikido"}
GITHUB_PAUSE = 0.8          # s between API calls (5000/h with a token)
ARTICLE_PAUSE = 1.0
LLM_DOWN_AFTER = 3          # consecutive failed LLM calls that stop a batch


def _crawler_for(source: str):
    """Instantiate the source's crawler lazily (they may spin up Selenium)."""
    from crawler.pipeline import CrawlerPipeline
    cls = CrawlerPipeline().crawlers.get(source)
    if cls is None:
        return None
    obj = cls()
    return obj if hasattr(obj, "extract_content") else None


def backfill_github(storage: MongoDBManager, link: dict, session, token) -> str:
    data = fetch_advisory_structured(link["url"], token=token, session=session)
    if not data:
        return "no_data"
    storage.save_github_analysis_result(link["url"], link["timestamp"], data)
    storage._update_link_analysis_status(link["url"], True)
    return "ok"


def backfill_article(storage: MongoDBManager, link: dict, crawler, analyzer) -> str:
    # Links whose LLM call failed already have their content stored; analyse that
    # instead of fetching the page again (a second content row would also collide
    # with the unique timestamp index).
    stored = storage.content.find_one({"timestamp": link["timestamp"]}, {"content": 1})
    content = (stored or {}).get("content")
    if not (content and str(content).strip()):
        content = crawler.extract_content(link["url"]) if crawler is not None else None
        if not content or not str(content).strip():
            return "no_content"
        storage.save_content(link["source"], link["timestamp"], content, link["url"], link.get("post_date", ""))
        storage.links.update_one({"url": link["url"]}, {"$set": {"has_content": True}})
    result = analyzer.analyze_content(content)
    if result and result.get("error") == LLM_FAILED:
        return "llm_failed"          # stays pending; retried next cycle (attempts counted)
    if not result or result.get("error") or not any(k in result for k in ("step3_output", "verify_output")):
        # Content fetched but nothing extractable: mark processed so it is not retried forever
        storage.links.update_one({"url": link["url"]},
                                 {"$set": {"status": DocumentStatus.PROCESSED, "has_analysis": False,
                                           "backfill_result": "no_indicators"}})
        return "no_indicators"
    storage.save_analysis_results(link["source"], link["timestamp"], result, link["url"], link.get("post_date", ""))
    storage._update_link_analysis_status(link["url"], True)
    return "ok"


def process_links(storage, links, log_prefix="backfill", github_pause=GITHUB_PAUSE, article_pause=ARTICLE_PAUSE,
                  max_attempts=None, stored_only=False):
    """Process a list of pending link docs; returns outcome counts. Sources are processed
    grouped so at most one crawler/browser is alive at a time.

    stored_only: analyse the content already stored for each link; no crawler/browser.
    The batch stops after LLM_DOWN_AFTER failed LLM calls in a row — the model is down,
    and every further link would only wait out the client's retries."""
    import requests
    links = sorted(links, key=lambda l: (0 if l["source"] == "github" else 1, l["source"], l.get("post_date") or ""))
    session = requests.Session()
    token = github_api_token()
    analyzer = None
    crawlers = {}
    stats = {}
    t0 = time.time()
    prev_src = None
    consecutive_llm_failed = 0
    for i, link in enumerate(links, 1):
        src = link["source"]
        outcome = "skipped"
        if prev_src and src != prev_src and crawlers.get(prev_src) is not None:
            try:
                crawlers[prev_src].cleanup()
            except Exception:
                pass
            crawlers.pop(prev_src, None)
        prev_src = src
        try:
            if src in SKIP_SOURCES:
                outcome = "skipped_source"
            elif src == "github":
                outcome = backfill_github(storage, link, session, token)
                time.sleep(github_pause)
            else:
                if src not in crawlers and not stored_only:
                    try:
                        crawlers[src] = _crawler_for(src)
                    except Exception as e:
                        log.warning(f"[{log_prefix}] cannot build crawler for {src}: {e}")
                        crawlers[src] = None
                if not stored_only and crawlers[src] is None:
                    outcome = "no_crawler"
                else:
                    if analyzer is None:
                        from analysis.intelligence_analyzer import IntelligenceAnalyzer
                        analyzer = IntelligenceAnalyzer()
                    outcome = backfill_article(storage, link, crawlers.get(src), analyzer)
                    time.sleep(article_pause)
        except Exception as e:
            outcome = "error"
            storage.links.update_one({"url": link["url"]},
                                     {"$inc": {"backfill_attempts": 1},
                                      "$set": {"backfill_error": str(e)[:200], "backfill_at": datetime.utcnow()}})
            log.error(f"[{log_prefix}] [{i}/{len(links)}] {src} {link['url']}: {e}")
        if outcome in ("no_data", "no_content"):
            storage.links.update_one({"url": link["url"]},
                                     {"$inc": {"backfill_attempts": 1},
                                      "$set": {"backfill_error": outcome, "backfill_at": datetime.utcnow()}})
        if max_attempts and outcome in ("no_data", "no_content", "error"):
            # give up after max_attempts so the retry step does not loop on dead links
            storage.links.update_one({"url": link["url"], "backfill_attempts": {"$gte": max_attempts}},
                                     {"$set": {"status": DocumentStatus.FAILED}})
        stats[outcome] = stats.get(outcome, 0) + 1
        if i % 50 == 0 or i == len(links):
            log.info(f"[{log_prefix}] [{i}/{len(links)}] {stats} elapsed={int(time.time() - t0)}s")
        # One failed call can be the article (a huge package list the model gives up on);
        # several in a row means the model is down.
        consecutive_llm_failed = consecutive_llm_failed + 1 if outcome == "llm_failed" else 0
        if consecutive_llm_failed >= LLM_DOWN_AFTER:
            stats["stopped_llm_down"] = len(links) - i
            log.warning(f"[{log_prefix}] {LLM_DOWN_AFTER} LLM calls failed in a row; stopping, "
                        f"{len(links) - i} links left for the next run")
            break
    for c in crawlers.values():
        try:
            if c and hasattr(c, "cleanup"):
                c.cleanup()
        except Exception:
            pass
    stats["elapsed_s"] = int(time.time() - t0)
    return stats


def retry_pending(limit=50, max_age_days=30, max_attempts=3, storage=None):
    """Bounded safety net for the scheduled task: re-process recent pending links.

    Picks newest-first pending links (any source except SKIP_SOURCES) collected within
    max_age_days with fewer than max_attempts prior tries. Returns outcome counts."""
    storage = storage or MongoDBManager()
    since = (datetime.utcnow() - timedelta(days=max_age_days)).strftime("%Y-%m-%dT%H:%M:%S")
    q = {"status": DocumentStatus.PENDING, "has_analysis": {"$ne": True},
         "source": {"$nin": list(SKIP_SOURCES)},
         "collected_at": {"$gte": since},
         "$or": [{"backfill_attempts": {"$exists": False}}, {"backfill_attempts": {"$lt": max_attempts}}]}
    links = list(storage.links.find(q, {"url": 1, "timestamp": 1, "source": 1, "post_date": 1, "_id": 0})
                 .sort("collected_at", -1).limit(limit))
    remaining = storage.links.count_documents(q) - len(links)
    if not links:
        return {"selected": 0, "remaining": max(remaining, 0)}
    log.info(f"[retry] {len(links)} pending links selected (remaining eligible={max(remaining,0)})")
    stats = process_links(storage, links, log_prefix="retry", max_attempts=max_attempts)
    stats["selected"] = len(links)
    stats["remaining"] = max(remaining, 0)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="", help="comma-separated source names (default: all pending)")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--older-than-days", type=int, default=0,
                    help="only links collected more than N days ago (use 30 to avoid overlapping the "
                         "scheduled per-cycle retry, which handles the last 30 days)")
    ap.add_argument("--stored-content", action="store_true",
                    help="analyse stored article content that has no analysis record at all (e.g. "
                         "articles marked processed while the LLM was failing), regardless of link status")
    a = ap.parse_args()

    storage = MongoDBManager()
    if a.stored_content:
        analysed = set(storage.analysis.distinct("timestamp", {"source": {"$nin": list(SKIP_SOURCES | {"github"})}}))
        cq = {"source": {"$nin": list(SKIP_SOURCES | {"github"})}}
        if a.sources:
            cq["source"] = {"$in": [s.strip() for s in a.sources.split(",") if s.strip()]}
        stamps = [c["timestamp"] for c in storage.content.find(cq, {"timestamp": 1}) if c["timestamp"] not in analysed]
        links = list(storage.links.find({"timestamp": {"$in": stamps}},
                                        {"url": 1, "timestamp": 1, "source": 1, "post_date": 1, "_id": 0}))
        if a.limit:
            links = links[:a.limit]
        by_src = {}
        for l in links:
            by_src[l["source"]] = by_src.get(l["source"], 0) + 1
        log.info(f"stored content without analysis: {len(stamps)} (with link row: {len(links)}) {by_src} dry={a.dry}")
        if not a.dry:
            log.info(f"done: {process_links(storage, links, log_prefix='stored', article_pause=0, stored_only=True)}")
        return

    q = {"status": DocumentStatus.PENDING, "has_analysis": {"$ne": True}}
    if a.older_than_days:
        q["collected_at"] = {"$lt": (datetime.utcnow() - timedelta(days=a.older_than_days)).strftime("%Y-%m-%dT%H:%M:%S")}
    if a.sources:
        q["source"] = {"$in": [s.strip() for s in a.sources.split(",") if s.strip()]}
    cur = storage.links.find(q, {"url": 1, "timestamp": 1, "source": 1, "post_date": 1, "_id": 0}).sort("collected_at", 1)
    if a.limit:
        cur = cur.limit(a.limit)
    # Group by source so at most ONE crawler (Selenium Chrome) is alive at a time;
    # github (API only) goes first, then the article sources.
    links = sorted(cur, key=lambda l: (0 if l["source"] == "github" else 1, l["source"], l.get("post_date") or ""))
    by_src = {}
    for l in links:
        by_src[l["source"]] = by_src.get(l["source"], 0) + 1
    log.info(f"pending links to backfill: {len(links)} {by_src} dry={a.dry}")
    if a.dry:
        return

    stats = process_links(storage, links)
    log.info(f"done: {stats}")


if __name__ == "__main__":
    main()
