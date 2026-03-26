"""
User Detect Routes
Handles user file upload detection - forwards to UserDetect service
"""

import os
import httpx
from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Form, Query
from fastapi.responses import JSONResponse
from typing import Optional
from loguru import logger

from ..auth import get_current_active_user
from ..models import UserInDB
from ..database import db_manager

router = APIRouter(prefix="/api/userdetect", tags=["User Detection"])

# UserDetect service URL
USERDETECT_API_URL = os.getenv("USERDETECT_API_URL", "http://userdetect:8003")
USERDETECT_TIMEOUT = int(os.getenv("USERDETECT_TIMEOUT", 900))  # 15 minutes


@router.post("/upload")
async def upload_file(
    file: UploadFile = File(...),
    package_name: Optional[str] = Form(None),
    package_version: Optional[str] = Form(None),
    package_manager: str = Form("pypi"),
    current_user: UserInDB = Depends(get_current_active_user)
):
    """
    Upload a file for detection
    Requires authentication
    """
    logger.info(f"User {current_user.username} uploading file: {file.filename}")

    try:
        # Check detection quota
        remaining_quota = await db_manager.get_detection_quota(current_user.id)
        if remaining_quota <= 0:
            raise HTTPException(
                status_code=403,
                detail="Detection quota exhausted. You have used all your free detection attempts."
            )

        # Read file content
        file_content = await file.read()

        # Forward to UserDetect service
        async with httpx.AsyncClient(timeout=USERDETECT_TIMEOUT) as client:
            files = {"file": (file.filename, file_content, file.content_type or "application/octet-stream")}
            data = {
                "user_id": current_user.id,
                "username": current_user.username,
                "package_manager": package_manager
            }
            if package_name:
                data["package_name"] = package_name
            if package_version:
                data["package_version"] = package_version

            response = await client.post(
                f"{USERDETECT_API_URL}/detect",
                files=files,
                data=data
            )

            if response.status_code != 200:
                logger.error(f"UserDetect service error: {response.status_code} - {response.text}")
                raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get("detail", "Detection service error")
                )

            # Decrement detection quota on successful upload
            await db_manager.decrement_detection_quota(current_user.id)

            return response.json()

    except httpx.TimeoutException:
        logger.error("UserDetect service timeout")
        raise HTTPException(status_code=504, detail="Detection service timeout")
    except httpx.ConnectError:
        logger.error("UserDetect service unavailable")
        raise HTTPException(status_code=503, detail="Detection service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Upload error: {e}")
        import traceback
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/uploads")
async def get_user_uploads(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = Query(None),
    current_user: UserInDB = Depends(get_current_active_user)
):
    """
    Get list of user's uploads
    Requires authentication
    """
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            params = {
                "user_id": current_user.id,
                "page": page,
                "page_size": page_size
            }
            if status:
                params["status"] = status

            response = await client.get(
                f"{USERDETECT_API_URL}/uploads",
                params=params
            )

            if response.status_code != 200:
                raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get("detail", "Service error")
                )

            return response.json()

    except httpx.ConnectError:
        raise HTTPException(status_code=503, detail="Detection service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get uploads error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/uploads/{upload_id}")
async def get_upload_detail(
    upload_id: str,
    current_user: UserInDB = Depends(get_current_active_user)
):
    """
    Get detailed information about an upload
    Requires authentication
    """
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(f"{USERDETECT_API_URL}/uploads/{upload_id}")

            if response.status_code != 200:
                raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get("detail", "Not found")
                )

            data = response.json()

            # Verify ownership
            if data.get("user_id") != current_user.id:
                raise HTTPException(status_code=403, detail="Not authorized to view this upload")

            return data

    except httpx.ConnectError:
        raise HTTPException(status_code=503, detail="Detection service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get upload detail error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/uploads/{upload_id}")
async def delete_upload(
    upload_id: str,
    current_user: UserInDB = Depends(get_current_active_user)
):
    """
    Delete an upload
    Requires authentication
    """
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.delete(
                f"{USERDETECT_API_URL}/uploads/{upload_id}",
                params={"user_id": current_user.id}
            )

            if response.status_code != 200:
                raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get("detail", "Delete failed")
                )

            return response.json()

    except httpx.ConnectError:
        raise HTTPException(status_code=503, detail="Detection service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete upload error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics")
async def get_user_statistics(
    current_user: UserInDB = Depends(get_current_active_user)
):
    """
    Get user's detection statistics
    Requires authentication
    """
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(
                f"{USERDETECT_API_URL}/statistics",
                params={"user_id": current_user.id}
            )

            if response.status_code != 200:
                raise HTTPException(
                    status_code=response.status_code,
                    detail=response.json().get("detail", "Service error")
                )

            stats = response.json()
            quota = await db_manager.get_detection_quota(current_user.id)
            stats["detection_quota"] = quota
            return stats

    except httpx.ConnectError:
        raise HTTPException(status_code=503, detail="Detection service unavailable")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get statistics error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/health")
async def check_userdetect_health():
    """Check UserDetect service health (no auth required)"""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.get(f"{USERDETECT_API_URL}/health")
            return {
                "status": "healthy" if response.status_code == 200 else "unhealthy",
                "userdetect_service": response.json() if response.status_code == 200 else None
            }
    except Exception as e:
        return {
            "status": "unhealthy",
            "error": str(e)
        }
