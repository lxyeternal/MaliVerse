"""Admin log-management API: view per-service log usage, clear logs manually,
and read/update the retention policy used by the scheduled cleanup."""

import asyncio

from fastapi import APIRouter, Depends
from loguru import logger

from ..auth import get_current_admin_user
from ..models import UserInDB
from ..database import db_manager
from .. import log_manager

router = APIRouter(prefix="/api/admin/logs", tags=["admin-logs"])


@router.get("")
async def list_logs(_: UserInDB = Depends(get_current_admin_user)):
    """Per-service log usage + the current retention policy."""
    policy = await db_manager.get_setting("logs", {}) or {}
    # Run the (potentially slow) filesystem walk in a thread so it never blocks
    # the event loop / starves other endpoints (was causing 504s on huge dirs).
    services = await asyncio.to_thread(log_manager.list_services)
    return {
        "services": services,
        "retention_days": policy.get("retention_days", 30),
        "auto_cleanup": policy.get("auto_cleanup", True),
    }


@router.post("/{service}/clear")
async def clear_logs(service: str, _: UserInDB = Depends(get_current_admin_user)):
    """Manually clear one service's logs (keeps its active log)."""
    result = await asyncio.to_thread(log_manager.clear_service, service)
    logger.info(f"Admin cleared logs for {service}: {result}")
    return result


@router.post("/cleanup")
async def run_cleanup(_: UserInDB = Depends(get_current_admin_user)):
    """Run the retention cleanup now (delete logs older than retention_days)."""
    policy = await db_manager.get_setting("logs", {}) or {}
    days = int(policy.get("retention_days", 30))
    result = await asyncio.to_thread(log_manager.cleanup_old, days)
    logger.info(f"Admin ran log retention cleanup ({days}d): {result}")
    return result
