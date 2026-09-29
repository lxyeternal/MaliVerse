"""Runtime config reader — reads the platform `settings` collection from Mongo.

Lets the service pick up admin config changes (scheduler interval / pause, etc.)
WITHOUT a container rebuild. Values are cached for a short TTL and always fall
back to a provided default (or the last good value) if Mongo is unreachable, so
this never becomes a new failure point and never changes behavior unless an admin
explicitly sets a value.

This module is intentionally tiny and self-contained so it can live identically
inside each service container.
"""

import os
import time

from pymongo import MongoClient

try:
    from loguru import logger
except Exception:  # loguru may be absent in some service images
    import logging
    logger = logging.getLogger("runtime_config")

_TTL = int(os.getenv("CONFIG_CACHE_TTL", "30"))  # seconds
_cache = {}   # key -> (value, expiry)
_client = None


def _settings_collection():
    global _client
    if _client is None:
        _client = MongoClient(
            os.getenv("MONGODB_URL", "mongodb://localhost:27017/"),
            serverSelectionTimeoutMS=3000,
        )
    db_name = os.getenv("MONGO_DATABASE") or os.getenv("DATABASE_NAME") or "intelliradar"
    return _client[db_name]["settings"]


def get_section(key, default=None):
    """Return one settings section's value (cached, with fallback)."""
    now = time.time()
    hit = _cache.get(key)
    if hit and now < hit[1]:
        return hit[0]
    try:
        doc = _settings_collection().find_one({"key": key}, {"_id": 0, "value": 1})
        value = doc["value"] if doc and "value" in doc else default
    except Exception as e:
        logger.warning(f"runtime_config: reading '{key}' failed ({e}); using cached/default")
        value = hit[0] if hit else default
    _cache[key] = (value, now + _TTL)
    return value


def get_service_schedule(service, default_interval, default_enabled=True):
    """Convenience for monitors: return (enabled, interval_sec) for a service
    from settings.scheduler.<service>, falling back to current defaults."""
    sched = get_section("scheduler", {}) or {}
    svc = sched.get(service, {}) if isinstance(sched, dict) else {}
    enabled = bool(svc.get("enabled", default_enabled))
    try:
        interval = int(svc.get("interval_sec", default_interval))
    except (TypeError, ValueError):
        interval = default_interval
    if interval < 10:
        interval = default_interval
    return enabled, interval


# Platforms with their own optional credentials, so one platform exhausting a key's
# quota (pyguard, most of all) cannot stop the others. Anything not listed, or a
# platform without its own value, uses the shared settings.secrets.providers keys.
PLATFORMS = ("intelliradar", "pkgguard", "skillguard", "userdetect")


def platform_of(context):
    """Map an LLM context (LLM_CONTEXT / LLM_SERVICE_NAME) to its platform:
    'pkgguard_evolve' -> 'pkgguard', 'userdetect' -> 'userdetect'."""
    base = (context or "").split("_", 1)[0]
    return base if base in PLATFORMS else None


def provider_credentials(platform):
    """Return {"relay": {base_url, api_key}, "openai": {api_key}} for a platform.

    Each field comes from settings.secrets.providers.by_platform.<platform> when set
    there, otherwise from the shared settings.secrets.providers.<relay|openai>."""
    provs = (get_section("secrets", {}) or {}).get("providers", {}) or {}
    own = ((provs.get("by_platform") or {}).get(platform) or {}) if platform else {}
    out = {}
    for name in ("relay", "openai"):
        merged = {k: v for k, v in (provs.get(name) or {}).items() if v}
        merged.update({k: v for k, v in (own.get(name) or {}).items() if v})
        out[name] = merged
    return out


def log_llm_usage(service, provider, model, prompt_tokens, completion_tokens, cached_tokens=0):
    """Best-effort: record one LLM call's token usage into the `llm_usage` collection.
    Never raises (usage logging must not break detection)."""
    try:
        import datetime as _dt
        _settings_collection().database["llm_usage"].insert_one({
            "service": service or "",
            # Detection tool that made the call (set per tool-subprocess via the
            # LLM_TOOL env var); blank for non-tool callers (e.g. IntelliRadar's
            # analyzer). Enables per-detection-tool cost breakdown in the dashboard.
            "tool": os.getenv("LLM_TOOL") or "",
            "provider": provider or "",
            "model": model or "",
            "prompt_tokens": int(prompt_tokens or 0),
            "completion_tokens": int(completion_tokens or 0),
            "cached_tokens": int(cached_tokens or 0),
            "total_tokens": int(prompt_tokens or 0) + int(completion_tokens or 0),
            "ts": _dt.datetime.utcnow(),
        })
    except Exception:
        pass
