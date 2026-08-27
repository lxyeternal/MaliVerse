"""Backfill github advisory links stuck in status=pending.

Root cause (2026-08): GitHub renamed its Primer CSS utility classes, breaking the
old Selenium selectors; failed extractions were saved as pending links and the
dedup check never retried them (~7k stuck since Feb 2026). This script re-runs
extraction for every pending github link through the official Advisory REST API
(crawler.sources.github.fetch_advisory_structured) and writes the same verify
analysis documents the live pipeline produces, so the next scheduled merger run
picks them up automatically.

Idempotent and resumable: only touches status=pending links, skips links that
already have a verify analysis doc, and paces itself against the API rate limit.

Usage (inside the container, detached):
    docker exec -d MaliVerse-IntelliRadar python3 retry_pending_github.py
    LIMIT=20 python3 retry_pending_github.py          # smoke test
Progress: tail Logs/IntelliRadar/retry_pending_github.log
"""

import os
import sys
import time
from datetime import datetime

import requests
from pymongo import MongoClient

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crawler.sources.github import fetch_advisory_structured, github_api_token  # noqa: E402

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs",
                        "retry_pending_github.log")
PAUSE_SEC = 0.3          # ~5000/h authorized limit; stay well under it
LIMIT = int(os.getenv("LIMIT") or 0)


def log(msg):
    line = f"{datetime.utcnow().isoformat()} | {msg}"
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def main():
    client = MongoClient(os.getenv("MONGODB_URL", "mongodb://localhost:27017"))
    db = client[os.getenv("DATABASE_NAME", "intelliradar")]
    links, analysis = db.intelliradar_links, db.intelliradar_analysis

    token = github_api_token() or os.getenv("GITHUB_TOKEN")
    if not token:
        log("WARNING: no github token (settings.secrets.github_token empty) — "
            "unauthenticated limit is 60 req/h; this will take days. Aborting.")
        return

    query = {"source": "github", "status": "pending"}
    total = links.count_documents(query)
    log(f"start: {total} pending github links, limit={LIMIT or 'none'}")

    session = requests.Session()
    done = failed = gone = skipped = 0
    cursor = links.find(query, {"url": 1, "timestamp": 1, "post_date": 1}).sort("collected_at", 1)
    if LIMIT:
        cursor = cursor.limit(LIMIT)

    for doc in cursor:
        url, ts = doc["url"], doc.get("timestamp")
        now = datetime.utcnow()
        try:
            data = fetch_advisory_structured(url, token=token, session=session)
        except requests.HTTPError as e:
            code = e.response.status_code if e.response is not None else 0
            if code in (403, 429):
                reset = int(e.response.headers.get("X-RateLimit-Reset") or 0)
                wait = max(reset - time.time() + 5, 60)
                log(f"rate limited, sleeping {int(wait)}s")
                time.sleep(wait)
                continue  # retry this doc is skipped; next run catches it
            if code == 404:
                links.update_one({"_id": doc["_id"]},
                                 {"$set": {"status": "failed", "updated_at": now,
                                           "retry_error": "advisory 404 (removed)"}})
                gone += 1
                continue
            links.update_one({"_id": doc["_id"]},
                             {"$set": {"updated_at": now, "retry_error": f"HTTP {code}"}})
            failed += 1
            continue
        except Exception as e:
            links.update_one({"_id": doc["_id"]},
                             {"$set": {"updated_at": now, "retry_error": str(e)[:200]}})
            failed += 1
            continue

        if data is None:
            # advisory exists but carries no package vulnerability info
            links.update_one({"_id": doc["_id"]},
                             {"$set": {"status": "failed", "updated_at": now,
                                       "retry_error": "no package vulnerabilities in advisory"}})
            gone += 1
            continue

        if analysis.find_one({"url": url, "step": "verify"}, {"_id": 1}):
            skipped += 1
        else:
            # mirror MongoDBStorageManager.save_github_analysis_result exactly,
            # reusing the link's existing timestamp so link<->analysis correlate
            analysis.insert_one({
                "timestamp": ts,
                "source": "github",
                "url": url,
                "post_date": data.get("datetime", ""),
                "step": "verify",
                "result": {
                    "Package Name": data.get("package_name"),
                    "Package Manager": data.get("package_manager"),
                    "Package Version": data.get("versions"),
                    "Attack Method": data.get("description"),
                    "GHSA_ID": data.get("ghsa_id"),
                },
                "created_at": now,
            })
        links.update_one({"_id": doc["_id"]},
                         {"$set": {"status": "processed", "has_analysis": True,
                                   "updated_at": now},
                          "$unset": {"retry_error": ""}})
        done += 1
        if done % 100 == 0:
            log(f"progress: {done} done, {failed} failed, {gone} gone, {skipped} had-analysis")
        time.sleep(PAUSE_SEC)

    log(f"finished: {done} recovered, {failed} failed (will retry on next run), "
        f"{gone} permanently gone, {skipped} already had analysis")


if __name__ == "__main__":
    main()
