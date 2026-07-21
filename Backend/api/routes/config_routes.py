"""Admin config control-plane API.

Reads/writes the `settings` collection (platform config) — admin-only.
Services read these values at runtime, so changes take effect WITHOUT rebuilding
containers. This API never touches detection logic; it only stores config values.
"""

from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from ..auth import get_current_admin_user
from ..models import UserInDB
from ..database import db_manager
from ..config_defaults import DEFAULT_SETTINGS, SECRET_SECTIONS
from loguru import logger

router = APIRouter(prefix="/api/admin/config", tags=["admin-config"])


class SettingUpdate(BaseModel):
    value: Any


def _mask_value(value: Any) -> Any:
    """Mask a secret value for display: keep type/shape, hide content.

    - strings -> "set (••••last4)" or "" if empty
    - dict/list -> recurse
    """
    if isinstance(value, dict):
        return {k: _mask_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_value(v) for v in value]
    if isinstance(value, str):
        if not value:
            return ""
        tail = value[-4:] if len(value) >= 4 else ""
        return f"set (••••{tail})"
    if value in (None, ""):
        return value
    return "set"


def _mask_section(key: str, value: Any) -> Any:
    return _mask_value(value) if key in SECRET_SECTIONS else value


@router.get("")
async def get_all_config(_: UserInDB = Depends(get_current_admin_user)):
    """Return all config sections (secrets masked). Known sections always present."""
    stored = await db_manager.get_all_settings()
    meta = await db_manager.get_all_settings_meta()
    sections = {}
    for key in DEFAULT_SETTINGS:
        value = stored.get(key, DEFAULT_SETTINGS[key])
        sections[key] = _mask_section(key, value)
    # Include any extra stored sections not in defaults
    for key, value in stored.items():
        if key not in sections:
            sections[key] = _mask_section(key, value)
    return {"sections": sections, "secret_sections": sorted(SECRET_SECTIONS), "meta": meta}


@router.get("/llm-usage")
async def get_llm_usage(_: UserInDB = Depends(get_current_admin_user)):
    """Per-service/model LLM token-usage stats for the admin dashboard."""
    rows = await db_manager.get_llm_usage()
    totals = {
        "calls": sum(r["calls"] for r in rows),
        "total_tokens": sum(r["total_tokens"] for r in rows),
        "cached_tokens": sum(r.get("cached_tokens", 0) for r in rows),
        "cost_usd": round(sum(r.get("cost_usd", 0) for r in rows), 4),
    }
    # Cost rolled up per detection tool (what the user wants to watch).
    by_tool = {}
    for r in rows:
        key = r.get("tool") or "—"
        agg = by_tool.setdefault(key, {"tool": key, "calls": 0, "total_tokens": 0, "cost_usd": 0.0})
        agg["calls"] += r["calls"]
        agg["total_tokens"] += r["total_tokens"]
        agg["cost_usd"] += r.get("cost_usd", 0)
    by_tool_list = sorted(by_tool.values(), key=lambda x: x["cost_usd"], reverse=True)
    for t in by_tool_list:
        t["cost_usd"] = round(t["cost_usd"], 4)
    return {"by_service_model": rows, "by_tool": by_tool_list, "totals": totals}


@router.get("/{key}")
async def get_config_section(key: str, _: UserInDB = Depends(get_current_admin_user)):
    """Return one config section (secret sections masked)."""
    value = await db_manager.get_setting(key, DEFAULT_SETTINGS.get(key))
    if value is None and key not in DEFAULT_SETTINGS:
        raise HTTPException(status_code=404, detail=f"Unknown config section '{key}'")
    return {"key": key, "value": _mask_section(key, value)}


@router.put("/secret/{name}")
async def update_secret(
    name: str,
    payload: SettingUpdate,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Set one secret subkey (e.g. aikido_cookies) without clobbering other secrets.
    Use this instead of PUT /secrets (which would overwrite masked values)."""
    await db_manager.set_secret(name, payload.value, updated_by=admin.username)
    logger.info(f"Config: secret '{name}' updated by {admin.username}")
    return {"name": name, "ok": True}


@router.put("/{key}")
async def update_config_section(
    key: str,
    payload: SettingUpdate,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Upsert one config section. The value replaces the section wholesale."""
    await db_manager.set_setting(key, payload.value, updated_by=admin.username)
    logger.info(f"Config: section '{key}' updated by {admin.username}")
    # Echo back masked so secrets are never reflected in the response
    return {"key": key, "value": _mask_section(key, payload.value), "ok": True}
