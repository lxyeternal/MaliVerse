"""Cached platform statistics (stale-while-revalidate).

The /statistics endpoints count millions of rows. Computing them on every page
view made each visit scan pyguard_details (125 GB) for ~1 hour, evicting the
working set from Mongo's cache. Now:

- a result is served from memory, or from the `stats_cache` collection after a
  backend restart;
- once it is older than `ttl`, the caller still gets the old value immediately
  and ONE background task recomputes it (never two at once for the same key);
- only the very first computation for a key is waited for.
"""

import asyncio
import time
from typing import Any, Awaitable, Callable, Dict

from loguru import logger

DEFAULT_TTL = 600  # seconds

_mem: Dict[str, Dict[str, Any]] = {}       # key -> {"value", "ts"}
_inflight: Dict[str, asyncio.Task] = {}    # key -> running refresh


async def _refresh(db, key: str, compute: Callable[[], Awaitable[Any]]):
    t0 = time.time()
    value = await compute()
    entry = {"value": value, "ts": time.time()}
    _mem[key] = entry
    try:
        await db.stats_cache.replace_one({"_id": key}, {"_id": key, **entry}, upsert=True)
    except Exception as e:  # cache persistence is best effort
        logger.debug(f"stats_cache persist failed for {key}: {e}")
    logger.info(f"stats '{key}' recomputed in {time.time() - t0:.1f}s")
    return value


def _start_refresh(db, key, compute) -> asyncio.Task:
    task = _inflight.get(key)
    if task is None or task.done():
        task = asyncio.create_task(_refresh(db, key, compute))
        _inflight[key] = task

        def _done(t: asyncio.Task):
            if not t.cancelled() and t.exception() is not None:
                logger.error(f"stats '{key}' refresh failed: {t.exception()}")
        task.add_done_callback(_done)
    return task


async def cached_stats(db, key: str, compute: Callable[[], Awaitable[Any]], ttl: int = DEFAULT_TTL):
    entry = _mem.get(key)
    if entry is None:
        try:
            doc = await db.stats_cache.find_one({"_id": key})
            if doc:
                entry = {"value": doc["value"], "ts": doc["ts"]}
                _mem[key] = entry
        except Exception as e:
            logger.debug(f"stats_cache load failed for {key}: {e}")

    if entry is None:
        # Nothing to serve yet: wait for the (shared) first computation.
        return await asyncio.shield(_start_refresh(db, key, compute))

    if time.time() - entry["ts"] > ttl:
        _start_refresh(db, key, compute)
    return entry["value"]
