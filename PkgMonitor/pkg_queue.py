"""Persistent package queue: decouples *discovering* new packages from *processing* them.

Problem this solves
-------------------
The RSS feeds only expose a window (PyPI updates: 100 entries, npm: 50, PyPI new
releases: 40). A processing cycle over that window takes many minutes, and every
package published meanwhile has scrolled out of the feed by the time the next cycle
polls it — those packages were never downloaded or detected.

Design
------
* A cheap **discovery** loop per feed polls the RSS every ~60 s (a few hundred ms) and
  upserts each entry into the `pkg_queue` collection (unique on feed+key), so every
  entry that was ever visible in the feed is captured regardless of processing speed.
* The existing **processing** loop (collector.parse_data → task per cycle → parallel
  download/detect/persist/cleanup) is fed from the queue instead of straight from the
  RSS: it claims a batch of pending entries, hands them to parse_data as if they were
  the feed's entries, then marks them done. If the queue is non-empty it immediately
  claims the next batch; only an empty queue triggers the configured sleep.
* Detection logic, task logging and the per-package pipeline are untouched.
* Crash safety: entries stuck in `processing` (container restart mid-cycle) are put
  back to `pending` on startup / after a max age; `done` rows are purged after a few
  days so the collection stays small.
"""
from __future__ import annotations

import os
import socket
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

from pymongo import ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError

from database import get_db_manager

# RSS entry fields worth keeping (scalar strings only — feedparser entries also carry
# nested *_detail / links structures that the collectors never read).
_KEEP_FIELDS = ("title", "link", "id", "summary", "description", "author",
                "published", "updated", "pubDate")

DONE_RETENTION_DAYS = int(os.getenv("PKG_QUEUE_DONE_RETENTION_DAYS", "7"))
STALE_PROCESSING_MINUTES = int(os.getenv("PKG_QUEUE_STALE_MINUTES", "180"))
MAX_ATTEMPTS = int(os.getenv("PKG_QUEUE_MAX_ATTEMPTS", "3"))
# Backlog policy: newest entries are processed first (a fresh release matters most for a
# threat feed); anything still pending after this many hours is marked "expired" so the
# queue cannot grow without bound. Expired rows are kept (then purged like done rows) so
# the coverage gap is measurable.
MAX_AGE_HOURS = int(os.getenv("QUEUE_MAX_AGE_HOURS", "24"))


class FeedItem(dict):
    """Minimal stand-in for a feedparser entry: supports both item.title and item.get('title')."""

    def __getattr__(self, name: str):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _entry_key(feed: str, entry: Dict[str, Any]) -> str:
    """Stable identity of one feed entry.

    pypi-update titles are "name version" (unique per release); pypi-release titles are
    "name added to PyPI" and npm titles are just the package name, which recur on every
    publish — so those are qualified with the entry's publish timestamp / link."""
    title = (entry.get("title") or "").strip()
    if feed == "pypi-update":
        return title
    stamp = entry.get("published") or entry.get("updated") or entry.get("pubDate") or entry.get("link") or ""
    return f"{title}|{stamp}"


class PackageQueue:
    def __init__(self):
        dbm = get_db_manager()
        self.col = dbm.threats.database["pkg_queue"]
        self.col.create_index([("feed", ASCENDING), ("key", ASCENDING)], unique=True, name="feed_key_unique")
        self.col.create_index([("feed", ASCENDING), ("status", ASCENDING), ("discovered_at", ASCENDING)], name="feed_status_discovered")
        self.col.create_index([("finished_at", ASCENDING)], name="finished_at")
        self.worker = f"{socket.gethostname()}:{os.getpid()}"

    # ---------------------------------------------------------------- discovery

    def enqueue_entries(self, feed: str, entries: Iterable[Any]) -> int:
        """Upsert feed entries; returns how many were new."""
        new = 0
        now = datetime.utcnow()
        for e in entries:
            entry = {k: (e.get(k) if hasattr(e, "get") else getattr(e, k, None)) for k in _KEEP_FIELDS}
            entry = {k: v for k, v in entry.items() if isinstance(v, str)}
            if not entry.get("title"):
                continue
            key = _entry_key(feed, entry)
            try:
                res = self.col.update_one(
                    {"feed": feed, "key": key},
                    {"$setOnInsert": {"feed": feed, "key": key, "entry": entry, "status": "pending",
                                      "discovered_at": now, "attempts": 0}},
                    upsert=True,
                )
                if res.upserted_id is not None:
                    new += 1
            except DuplicateKeyError:
                pass
        return new

    # ---------------------------------------------------------------- processing

    def claim_batch(self, feed: str, limit: int, batch_id: str) -> List[FeedItem]:
        """Atomically move up to `limit` oldest pending entries to processing."""
        items: List[FeedItem] = []
        for _ in range(limit):
            doc = self.col.find_one_and_update(
                {"feed": feed, "status": "pending"},
                {"$set": {"status": "processing", "claimed_at": datetime.utcnow(),
                          "batch_id": batch_id, "worker": self.worker},
                 "$inc": {"attempts": 1}},
                sort=[("discovered_at", DESCENDING)],   # newest first
            )
            if not doc:
                break
            item = FeedItem(doc["entry"])
            item["_queue_id"] = doc["_id"]
            items.append(item)
        return items

    def finish(self, items: Iterable[FeedItem], status: str = "done") -> None:
        ids = [i["_queue_id"] for i in items if "_queue_id" in i]
        if ids:
            self.col.update_many({"_id": {"$in": ids}},
                                 {"$set": {"status": status, "finished_at": datetime.utcnow()}})

    def requeue(self, items: Iterable[FeedItem]) -> None:
        """Put a failed batch back (bounded by MAX_ATTEMPTS)."""
        ids = [i["_queue_id"] for i in items if "_queue_id" in i]
        if not ids:
            return
        self.col.update_many({"_id": {"$in": ids}, "attempts": {"$lt": MAX_ATTEMPTS}},
                             {"$set": {"status": "pending"}, "$unset": {"batch_id": "", "claimed_at": ""}})
        self.col.update_many({"_id": {"$in": ids}, "attempts": {"$gte": MAX_ATTEMPTS}},
                             {"$set": {"status": "failed", "finished_at": datetime.utcnow()}})

    # ---------------------------------------------------------------- housekeeping

    def requeue_stale(self, feed: Optional[str] = None, max_age_minutes: int = STALE_PROCESSING_MINUTES) -> int:
        """Entries left in processing (crash / restart mid-cycle) go back to pending."""
        q: Dict[str, Any] = {"status": "processing",
                             "claimed_at": {"$lt": datetime.utcnow() - timedelta(minutes=max_age_minutes)}}
        if feed:
            q["feed"] = feed
        res = self.col.update_many(q, {"$set": {"status": "pending"}, "$unset": {"batch_id": "", "claimed_at": ""}})
        return res.modified_count

    def requeue_all_processing(self, feed: Optional[str] = None) -> int:
        """On startup nothing can legitimately be processing — reset everything."""
        q: Dict[str, Any] = {"status": "processing"}
        if feed:
            q["feed"] = feed
        res = self.col.update_many(q, {"$set": {"status": "pending"}, "$unset": {"batch_id": "", "claimed_at": ""}})
        return res.modified_count

    def expire_old(self, feed: Optional[str] = None, max_age_hours: int = MAX_AGE_HOURS) -> int:
        """Pending entries older than max_age_hours -> expired (never processed)."""
        q: Dict[str, Any] = {"status": "pending",
                             "discovered_at": {"$lt": datetime.utcnow() - timedelta(hours=max_age_hours)}}
        if feed:
            q["feed"] = feed
        res = self.col.update_many(q, {"$set": {"status": "expired", "finished_at": datetime.utcnow()}})
        return res.modified_count

    def expired_last_hours(self, feed: str, hours: int = 1) -> int:
        return self.col.count_documents({"feed": feed, "status": "expired",
                                         "finished_at": {"$gte": datetime.utcnow() - timedelta(hours=hours)}})

    def purge_done(self, days: int = DONE_RETENTION_DAYS) -> int:
        res = self.col.delete_many({"status": {"$in": ["done", "failed", "expired"]},
                                    "finished_at": {"$lt": datetime.utcnow() - timedelta(days=days)}})
        return res.deleted_count

    def counts(self, feed: str) -> Dict[str, int]:
        out = {"pending": 0, "processing": 0, "done": 0, "failed": 0, "expired": 0}
        for row in self.col.aggregate([{"$match": {"feed": feed}}, {"$group": {"_id": "$status", "n": {"$sum": 1}}}]):
            out[row["_id"]] = row["n"]
        return out
