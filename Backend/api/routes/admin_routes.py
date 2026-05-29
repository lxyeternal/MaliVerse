"""
Admin API Routes for Verification System
"""

from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from ..auth import get_current_admin_user
from ..models import UserInDB
from ..database import db_manager
from loguru import logger

router = APIRouter(prefix="/api/admin", tags=["admin"])

VIEW_LIMIT_MAX = 100000
QUOTA_MAX = 100000


# ==================== Request/Response Models ====================

class VerifyRequest(BaseModel):
    """Verification request model"""
    verification_status: str = Field(..., description="pending / confirmed / false_positive / false_negative")
    actual_label: Optional[str] = Field(None, description="malicious / benign")
    verification_note: Optional[str] = Field("", description="Verification note/reason")


class VerifyResponse(BaseModel):
    """Verification response model"""
    success: bool
    message: str
    updated_count: int = 0


class PendingListResponse(BaseModel):
    """Pending list response model"""
    items: List[dict]
    total: int
    page: int
    page_size: int


class StatsResponse(BaseModel):
    """Statistics response model"""
    total_detections: int
    pending: int
    confirmed: int
    false_positive: int
    false_negative: int
    accuracy_rate: Optional[float] = None
    false_positive_rate: Optional[float] = None
    false_negative_rate: Optional[float] = None


# ==================== API Endpoints ====================

@router.get("/pending", response_model=PendingListResponse)
async def get_pending_verifications(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    detection_flag: Optional[str] = Query(None, description="Filter by detection_flag: malicious/benign/error/timeout"),
    package_manager: Optional[str] = Query(None, description="Filter by package_manager: pypi/npm"),
    tool_name: Optional[str] = Query(None, description="Filter by tool_name: pyguard/bandit4mal/etc"),
    verification_status: Optional[str] = Query("pending", description="Filter by verification_status: pending/confirmed/false_positive/false_negative/all"),
    current_user: UserInDB = Depends(get_current_admin_user)
):
    """
    Get list of verifications by status
    Only accessible by admin users
    """
    try:
        # Ensure async connection
        if db_manager.async_db is None:
            await db_manager.connect_async()
        db = db_manager.async_db

        # Build query
        query = {}
        # Handle verification_status filter
        if verification_status and verification_status != "all":
            query["verification_status"] = verification_status

        if detection_flag:
            query["result"] = 1 if detection_flag == "malicious" else 0 if detection_flag == "benign" else {"$in": [2, 3]}
        if package_manager:
            query["package_manager"] = package_manager
        if tool_name:
            query["tool_name"] = tool_name

        # Get paginated results - group by package_name + version to avoid duplicates
        skip = (page - 1) * page_size

        # Aggregate to get unique packages with their detection summary
        pipeline = [
            {"$match": query},
            {"$sort": {"detection_time": -1}},
            {"$group": {
                "_id": {"package_name": "$package_name", "version": "$version", "package_manager": "$package_manager"},
                "id": {"$first": "$id"},
                "package_name": {"$first": "$package_name"},
                "version": {"$first": "$version"},
                "package_manager": {"$first": "$package_manager"},
                "detection_time": {"$first": "$detection_time"},
                "tools": {"$push": {"tool_name": "$tool_name", "result": "$result"}},
                "tool_count": {"$sum": 1},
                "malicious_count": {"$sum": {"$cond": [{"$eq": ["$result", 1]}, 1, 0]}},
                "benign_count": {"$sum": {"$cond": [{"$eq": ["$result", 0]}, 1, 0]}}
            }},
            {"$sort": {"detection_time": -1}},
            {"$skip": skip},
            {"$limit": page_size}
        ]

        cursor = db.pyguard_details.aggregate(pipeline)
        items = await cursor.to_list(length=page_size)

        # Clean up items for response
        for item in items:
            item["_id"] = str(item["_id"]) if item.get("_id") else None
            # Determine overall detection flag
            if item.get("malicious_count", 0) > 0:
                item["detection_flag"] = "malicious"
            else:
                item["detection_flag"] = "benign"

        # Get unique package count for total
        unique_count_pipeline = [
            {"$match": query},
            {"$group": {"_id": {"package_name": "$package_name", "version": "$version"}}},
            {"$count": "total"}
        ]
        unique_cursor = db.pyguard_details.aggregate(unique_count_pipeline)
        unique_result = await unique_cursor.to_list(length=1)
        unique_total = unique_result[0]["total"] if unique_result else 0

        return PendingListResponse(
            items=items,
            total=unique_total,
            page=page,
            page_size=page_size
        )
    except Exception as e:
        logger.error(f"Error getting pending verifications: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/package/{package_id}")
async def get_package_details(
    package_id: str,
    current_user: UserInDB = Depends(get_current_admin_user)
):
    """
    Get detailed detection results for a specific package
    """
    try:
        # Ensure async connection
        if db_manager.async_db is None:
            await db_manager.connect_async()
        db = db_manager.async_db

        # Get all detection details for this package
        cursor = db.pyguard_details.find(
            {"id": package_id},
            {"_id": 0}
        )
        details = await cursor.to_list(length=100)

        if not details:
            raise HTTPException(status_code=404, detail="Package not found")

        # Get package info from threats collection
        package_info = await db.pyguard_threats.find_one(
            {"id": package_id},
            {"_id": 0}
        )

        return {
            "package_info": package_info,
            "detection_details": details
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting package details: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/verify/{package_id}", response_model=VerifyResponse)
async def verify_package(
    package_id: str,
    request: VerifyRequest,
    current_user: UserInDB = Depends(get_current_admin_user)
):
    """
    Verify/review a package detection result
    Updates all detection details for this package
    """
    try:
        # Ensure async connection
        if db_manager.async_db is None:
            await db_manager.connect_async()
        db = db_manager.async_db

        # Validate verification_status
        valid_statuses = ["pending", "confirmed", "false_positive", "false_negative"]
        if request.verification_status not in valid_statuses:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid verification_status. Must be one of: {valid_statuses}"
            )

        # Validate actual_label if provided
        if request.actual_label and request.actual_label not in ["malicious", "benign"]:
            raise HTTPException(
                status_code=400,
                detail="Invalid actual_label. Must be 'malicious' or 'benign'"
            )

        # Update all detection details for this package
        update_data = {
            "verification_status": request.verification_status,
            "verified_by": current_user.email,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "verification_note": request.verification_note or ""
        }

        if request.actual_label:
            update_data["actual_label"] = request.actual_label

        result = await db.pyguard_details.update_many(
            {"id": package_id},
            {"$set": update_data}
        )

        if result.modified_count == 0:
            raise HTTPException(status_code=404, detail="Package not found or no updates made")

        logger.info(f"Admin {current_user.email} verified package {package_id} as {request.verification_status}")

        return VerifyResponse(
            success=True,
            message=f"Package verified as {request.verification_status}",
            updated_count=result.modified_count
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error verifying package: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics", response_model=StatsResponse)
async def get_verification_statistics(
    current_user: UserInDB = Depends(get_current_admin_user)
):
    """
    Get verification statistics
    """
    try:
        # Ensure async connection
        if db_manager.async_db is None:
            await db_manager.connect_async()
        db = db_manager.async_db

        # Count by verification status (unique packages)
        pipeline = [
            {"$group": {
                "_id": {"package_name": "$package_name", "version": "$version", "verification_status": "$verification_status"},
            }},
            {"$group": {
                "_id": "$_id.verification_status",
                "count": {"$sum": 1}
            }}
        ]

        cursor = db.pyguard_details.aggregate(pipeline)
        status_counts = await cursor.to_list(length=10)

        stats = {
            "total_detections": 0,
            "pending": 0,
            "confirmed": 0,
            "false_positive": 0,
            "false_negative": 0
        }

        for item in status_counts:
            status = item["_id"]
            count = item["count"]
            stats["total_detections"] += count
            if status in stats:
                stats[status] = count

        # Calculate rates
        verified_total = stats["confirmed"] + stats["false_positive"] + stats["false_negative"]
        if verified_total > 0:
            stats["accuracy_rate"] = round(stats["confirmed"] / verified_total * 100, 2)
            stats["false_positive_rate"] = round(stats["false_positive"] / verified_total * 100, 2)
            stats["false_negative_rate"] = round(stats["false_negative"] / verified_total * 100, 2)

        return StatsResponse(**stats)
    except Exception as e:
        logger.error(f"Error getting statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/export")
async def export_verified_data(
    verification_status: Optional[str] = Query(None, description="Filter by status"),
    format: str = Query("json", description="Export format: json"),
    current_user: UserInDB = Depends(get_current_admin_user)
):
    """
    Export verified detection data for analysis/training
    """
    try:
        # Ensure async connection
        if db_manager.async_db is None:
            await db_manager.connect_async()
        db = db_manager.async_db

        # Build query
        query = {}
        if verification_status:
            query["verification_status"] = verification_status
        else:
            # By default, export all verified (non-pending) data
            query["verification_status"] = {"$ne": "pending"}

        # Get data grouped by package
        pipeline = [
            {"$match": query},
            {"$group": {
                "_id": {"package_name": "$package_name", "version": "$version", "package_manager": "$package_manager"},
                "package_name": {"$first": "$package_name"},
                "version": {"$first": "$version"},
                "package_manager": {"$first": "$package_manager"},
                "verification_status": {"$first": "$verification_status"},
                "actual_label": {"$first": "$actual_label"},
                "verified_by": {"$first": "$verified_by"},
                "verified_at": {"$first": "$verified_at"},
                "verification_note": {"$first": "$verification_note"},
                "detection_results": {"$push": {
                    "tool_name": "$tool_name",
                    "result": "$result",
                    "report": "$report"
                }}
            }},
            {"$project": {"_id": 0}}
        ]

        cursor = db.pyguard_details.aggregate(pipeline)
        data = await cursor.to_list(length=10000)

        return {
            "total": len(data),
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "exported_by": current_user.email,
            "data": data
        }
    except Exception as e:
        logger.error(f"Error exporting data: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ==================== User Management ====================

class UserUpdateRequest(BaseModel):
    """Admin edit of a user account."""
    full_name: Optional[str] = Field(None, max_length=200)
    view_limit: Optional[int] = Field(None, ge=0, le=VIEW_LIMIT_MAX, description="Max intelligence rows viewable")
    detection_quota: Optional[int] = Field(None, ge=0, le=QUOTA_MAX, description="Remaining detection cases (absolute set)")
    role: Optional[str] = Field(None, description="user / admin")
    is_active: Optional[bool] = Field(None, description="Enable/disable login")


class QuotaTopupRequest(BaseModel):
    """Add (or subtract) detection cases to a user's quota."""
    add: int = Field(..., description="Delta to add; negative to deduct. Result clamped to >= 0")


@router.get("/users/overview")
async def get_users_overview(current_user: UserInDB = Depends(get_current_admin_user)):
    """Platform-wide user + dataset statistics for the admin console."""
    try:
        if db_manager.async_db is None:
            await db_manager.connect_async()
        return await db_manager.get_user_overview()
    except Exception as e:
        logger.error(f"Error getting users overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: Optional[str] = Query(None, description="Match email / name / username"),
    role: Optional[str] = Query(None, description="Filter by role: user / admin"),
    is_active: Optional[bool] = Query(None, description="Filter by active status"),
    current_user: UserInDB = Depends(get_current_admin_user),
):
    """List users with pagination, search and detection-usage join."""
    try:
        if db_manager.async_db is None:
            await db_manager.connect_async()
        skip = (page - 1) * page_size
        users, total = await db_manager.list_users(
            skip=skip, limit=page_size, search=search, role=role, is_active=is_active
        )
        return {
            "users": users,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        }
    except Exception as e:
        logger.error(f"Error listing users: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/users/{user_id}")
async def get_user_detail(
    user_id: str,
    current_user: UserInDB = Depends(get_current_admin_user),
):
    """Get a single user's profile, usage, and recent login history."""
    try:
        if db_manager.async_db is None:
            await db_manager.connect_async()
        user = await db_manager.get_user_by_id(user_id)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")
        history = await db_manager.get_login_history(user["username"], limit=20)
        return {"user": user, "login_history": history}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting user detail: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.patch("/users/{user_id}")
async def update_user(
    user_id: str,
    body: UserUpdateRequest,
    current_user: UserInDB = Depends(get_current_admin_user),
):
    """Update an account's quotas, role, status or name (admin only)."""
    try:
        if db_manager.async_db is None:
            await db_manager.connect_async()

        target = await db_manager.get_user_by_id(user_id)
        if not target:
            raise HTTPException(status_code=404, detail="User not found")

        if body.role is not None and body.role not in ("user", "admin"):
            raise HTTPException(status_code=400, detail="role must be 'user' or 'admin'")

        is_self = (current_user.id == user_id)

        # Guardrails: an admin must not lock themselves out, and the last admin
        # must not be demoted/deactivated (would leave the platform unmanageable).
        demoting = body.role == "user" and target.get("role") == "admin"
        deactivating = body.is_active is False and target.get("is_active", True)

        if is_self and demoting:
            raise HTTPException(status_code=400, detail="You cannot remove your own admin role")
        if is_self and deactivating:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")

        if (demoting or deactivating) and target.get("role") == "admin":
            admin_count = await db_manager.count_admins()
            if admin_count <= 1:
                raise HTTPException(status_code=400, detail="Cannot demote/deactivate the last remaining admin")

        fields = body.model_dump(exclude_none=True)
        if not fields:
            raise HTTPException(status_code=400, detail="No fields to update")

        await db_manager.update_user_fields(user_id, fields)
        updated = await db_manager.get_user_by_id(user_id)
        logger.info(f"Admin {current_user.email} updated user {user_id}: {list(fields.keys())}")
        return {"success": True, "user": updated}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating user: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/users/{user_id}/topup")
async def topup_detection_quota(
    user_id: str,
    body: QuotaTopupRequest,
    current_user: UserInDB = Depends(get_current_admin_user),
):
    """Add detection cases to a user's quota (negative to deduct)."""
    try:
        if db_manager.async_db is None:
            await db_manager.connect_async()
        new_quota = await db_manager.adjust_detection_quota(user_id, body.add)
        if new_quota is None:
            raise HTTPException(status_code=404, detail="User not found")
        logger.info(f"Admin {current_user.email} adjusted quota of {user_id} by {body.add} -> {new_quota}")
        return {"success": True, "detection_quota": new_quota}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error topping up quota: {e}")
        raise HTTPException(status_code=500, detail=str(e))
