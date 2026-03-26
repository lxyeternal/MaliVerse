#!/usr/bin/env python3
"""
UserDetect API Server
Provides file upload and detection service endpoints
"""

import os
import sys
import threading
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any, List

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
from loguru import logger

# Add parent directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

from configs.config import UserDetectConfig
from database.mongo_client import get_db_manager
from utils.file_handler import FileHandler
from pyguard_client import get_pyguard_client
from skillguard_client import get_skillguard_client

# Ensure directories exist
UserDetectConfig.ensure_dirs()

# Setup logging
log_file = UserDetectConfig.LOGS_DIR / "api_server.log"
logger.add(
    log_file,
    rotation="500 MB",
    retention="30 days",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level} | {message}"
)

app = FastAPI(
    title="UserDetect API",
    description="API for user file upload and malicious package detection",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==================== Response Models ====================

class UploadResponse(BaseModel):
    """Response for file upload"""
    success: bool
    upload_id: str
    status: str
    detection_flag: Optional[str] = None
    risk_score: int = 0
    is_duplicate: bool = False
    message: str


class DetectionDetail(BaseModel):
    """Detection detail for a single tool"""
    tool_name: str
    result: int
    report: str
    execution_time: float


class UploadDetailResponse(BaseModel):
    """Response for upload detail"""
    upload_id: str
    user_id: str
    username: str
    original_filename: str
    file_type: str
    file_size: int
    file_hash: str
    package_name: str
    package_version: str
    package_manager: str
    status: str
    detection_flag: Optional[str]
    detection_results: Dict[str, int]
    risk_score: int
    malicious_tool_count: int
    benign_tool_count: int
    timeout_tool_count: int
    error_tool_count: int
    total_tool_count: int
    is_duplicate: bool
    uploaded_at: str
    completed_at: Optional[str]
    details: List[DetectionDetail]


class UploadListItem(BaseModel):
    """Item in upload list"""
    upload_id: str
    original_filename: str
    package_name: str
    package_version: str
    package_manager: str
    status: str
    detection_flag: Optional[str]
    risk_score: int
    is_duplicate: bool
    uploaded_at: str


class UploadListResponse(BaseModel):
    """Response for upload list"""
    uploads: List[UploadListItem]
    total: int
    page: int
    page_size: int


class StatisticsResponse(BaseModel):
    """Response for user statistics"""
    total_uploads: int
    malicious_count: int
    benign_count: int
    pending_count: int
    processing_count: int


# ==================== Endpoints ====================

@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "service": "UserDetect API",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
async def health_check():
    """Detailed health check"""
    pyguard_client = get_pyguard_client()
    pyguard_healthy = pyguard_client.check_health()
    skillguard_client = get_skillguard_client()
    skillguard_healthy = skillguard_client.check_health()

    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "pyguard_api": "available" if pyguard_healthy else "unavailable",
        "skillguard_api": "available" if skillguard_healthy else "unavailable",
        "max_file_size_mb": UserDetectConfig.MAX_FILE_SIZE / (1024 * 1024),
        "allowed_extensions": list(UserDetectConfig.ALLOWED_EXTENSIONS)
    }


def run_detection_task(
    upload_id: str,
    file_hash: str,
    unzip_path: str,
    compressed_path: str,
    package_name: str,
    package_version: str,
    package_manager: str
):
    """
    Background task to run detection
    This runs in a separate thread so the API can return immediately
    """
    logger.info(f"[Background] Starting detection for {upload_id}")

    db_manager = get_db_manager()
    pyguard_client = get_pyguard_client()

    try:
        # Call PyGuard for detection
        success, results = pyguard_client.detect_package(
            package_path=unzip_path,
            compressed_path=compressed_path,
            package_name=package_name,
            version=package_version,
            package_manager=package_manager
        )

        if not success and not results:
            # Detection failed completely
            db_manager.update_upload_status(
                upload_id=upload_id,
                status="failed",
                detection_flag="error"
            )
            logger.error(f"[Background] Detection failed for {upload_id}: PyGuard API unavailable")
            return

        # Process results
        processed = pyguard_client.process_results(results)

        # Save detection details
        for tool_name, tool_result in results.items():
            db_manager.insert_detection_detail(
                upload_id=upload_id,
                file_hash=file_hash,
                tool_name=tool_name,
                result=tool_result.get("flag", 3),
                report=tool_result.get("report", ""),
                execution_time=tool_result.get("execution_time", 0.0)
            )

        # Update upload record with results
        db_manager.update_upload_status(
            upload_id=upload_id,
            status="completed",
            detection_flag=processed["detection_flag"],
            detection_results=processed["detection_results"],
            risk_score=processed["risk_score"],
            malicious_tool_count=processed["malicious_tool_count"],
            benign_tool_count=processed["benign_tool_count"],
            timeout_tool_count=processed["timeout_tool_count"],
            error_tool_count=processed["error_tool_count"],
            total_tool_count=processed["total_tool_count"]
        )

        logger.info(f"[Background] Detection completed for {upload_id}: {processed['detection_flag']}")

    except Exception as e:
        logger.error(f"[Background] Detection error for {upload_id}: {e}")
        import traceback
        logger.error(traceback.format_exc())
        db_manager.update_upload_status(
            upload_id=upload_id,
            status="failed",
            detection_flag="error"
        )


def run_skill_detection_task(
    upload_id: str,
    file_hash: str,
    unzip_path: str,
    skill_name: str
):
    """
    Background task to run SkillGuard detection for MCP skills
    """
    logger.info(f"[Background] Starting skill detection for {upload_id}")

    db_manager = get_db_manager()
    skillguard_client = get_skillguard_client()

    try:
        success, results = skillguard_client.detect_skill(
            skill_path=unzip_path,
            skill_id=skill_name
        )

        if not success and not results:
            db_manager.update_upload_status(
                upload_id=upload_id,
                status="failed",
                detection_flag="error"
            )
            logger.error(f"[Background] Skill detection failed for {upload_id}: SkillGuard API unavailable")
            return

        processed = skillguard_client.process_results(results)

        for tool_name, tool_result in results.items():
            db_manager.insert_detection_detail(
                upload_id=upload_id,
                file_hash=file_hash,
                tool_name=tool_name,
                result=tool_result.get("flag", 3),
                report=tool_result.get("report", ""),
                execution_time=tool_result.get("execution_time", 0.0)
            )

        db_manager.update_upload_status(
            upload_id=upload_id,
            status="completed",
            detection_flag=processed["detection_flag"],
            detection_results=processed["detection_results"],
            risk_score=processed["risk_score"],
            malicious_tool_count=processed["malicious_tool_count"],
            benign_tool_count=processed["benign_tool_count"],
            timeout_tool_count=processed["timeout_tool_count"],
            error_tool_count=processed["error_tool_count"],
            total_tool_count=processed["total_tool_count"]
        )

        logger.info(f"[Background] Skill detection completed for {upload_id}: {processed['detection_flag']}")

    except Exception as e:
        logger.error(f"[Background] Skill detection error for {upload_id}: {e}")
        import traceback
        logger.error(traceback.format_exc())
        db_manager.update_upload_status(
            upload_id=upload_id,
            status="failed",
            detection_flag="error"
        )


@app.post("/detect", response_model=UploadResponse)
async def detect_file(
    file: UploadFile = File(...),
    user_id: str = Form(...),
    username: str = Form(...),
    package_name: Optional[str] = Form(None),
    package_version: Optional[str] = Form(None),
    package_manager: str = Form("pypi")
):
    """
    Upload and detect a file

    Args:
        file: The file to upload and detect
        user_id: User ID (from Backend authentication)
        username: Username
        package_name: Optional package name (auto-detected if not provided)
        package_version: Optional version (auto-detected if not provided)
        package_manager: Package manager type (pypi or npm)
    """
    logger.info(f"Received upload request from user {username} ({user_id})")
    logger.info(f"File: {file.filename}, Size: {file.size}, Package manager: {package_manager}")

    db_manager = get_db_manager()
    pyguard_client = get_pyguard_client()

    try:
        # Validate file
        if not file.filename:
            raise HTTPException(status_code=400, detail="No filename provided")

        if not FileHandler.is_allowed_file(file.filename):
            raise HTTPException(
                status_code=400,
                detail=f"File type not allowed. Allowed types: {UserDetectConfig.ALLOWED_EXTENSIONS}"
            )

        # Read file content
        file_content = await file.read()
        file_size = len(file_content)

        if file_size > UserDetectConfig.MAX_FILE_SIZE:
            raise HTTPException(
                status_code=400,
                detail=f"File too large. Maximum size: {UserDetectConfig.MAX_FILE_SIZE / (1024*1024):.0f}MB"
            )

        if file_size == 0:
            raise HTTPException(status_code=400, detail="Empty file")

        # Calculate file hash
        file_hash = FileHandler.calculate_hash(file_content)
        logger.info(f"File hash: {file_hash}")

        # Get file type
        file_type = FileHandler.get_file_type(file.filename)

        # Parse package info if not provided
        if not package_name or not package_version:
            parsed_name, parsed_version = FileHandler.parse_package_info(file.filename)
            package_name = package_name or parsed_name
            package_version = package_version or parsed_version

        logger.info(f"Package: {package_name} v{package_version} ({package_manager})")

        # Check for duplicate (same hash AND same package manager)
        # Different package managers use different detection tools, so we can't reuse results across them
        existing = db_manager.find_completed_by_hash(file_hash, package_manager)
        if existing:
            logger.info(f"Found existing detection for hash {file_hash} with same package manager ({package_manager}), reusing results")

            # Create duplicate record
            upload_id = db_manager.generate_upload_id(file_hash, package_manager)
            # Make upload_id unique by adding timestamp suffix
            upload_id = f"{upload_id}-{int(datetime.utcnow().timestamp())}"

            # Copy results from existing
            db_manager.create_upload(
                upload_id=upload_id,
                user_id=user_id,
                username=username,
                original_filename=file.filename,
                file_type=file_type,
                file_size=file_size,
                file_hash=file_hash,
                package_name=package_name,
                package_version=package_version,
                package_manager=package_manager,
                compressed_path=existing.get("compressed_path", ""),
                unzip_path=existing.get("unzip_path", ""),
                is_duplicate=True,
                original_upload_id=existing.get("upload_id")
            )

            # Update with existing detection results
            db_manager.update_upload_status(
                upload_id=upload_id,
                status="completed",
                detection_flag=existing.get("detection_flag"),
                detection_results=existing.get("detection_results"),
                risk_score=existing.get("risk_score", 0),
                malicious_tool_count=existing.get("malicious_tool_count", 0),
                benign_tool_count=existing.get("benign_tool_count", 0),
                timeout_tool_count=existing.get("timeout_tool_count", 0),
                error_tool_count=existing.get("error_tool_count", 0),
                total_tool_count=existing.get("total_tool_count", 0)
            )

            return UploadResponse(
                success=True,
                upload_id=upload_id,
                status="completed",
                detection_flag=existing.get("detection_flag"),
                risk_score=existing.get("risk_score", 0),
                is_duplicate=True,
                message="File already analyzed, showing cached results"
            )

        # New file - save and detect
        upload_id = db_manager.generate_upload_id(file_hash, package_manager)

        # Save file
        compressed_path = FileHandler.save_file(
            file_content=file_content,
            filename=file.filename,
            package_name=package_name,
            package_version=package_version,
            package_manager=package_manager
        )

        # Extract file
        unzip_path = FileHandler.extract_file(
            compressed_path=compressed_path,
            package_name=package_name,
            package_version=package_version,
            package_manager=package_manager
        )

        # Create upload record
        db_manager.create_upload(
            upload_id=upload_id,
            user_id=user_id,
            username=username,
            original_filename=file.filename,
            file_type=file_type,
            file_size=file_size,
            file_hash=file_hash,
            package_name=package_name,
            package_version=package_version,
            package_manager=package_manager,
            compressed_path=compressed_path,
            unzip_path=unzip_path,
            is_duplicate=False
        )

        # Update status to processing
        db_manager.update_upload_status(upload_id, "processing")

        # Start background detection task
        if package_manager.lower() == "skill":
            detection_thread = threading.Thread(
                target=run_skill_detection_task,
                args=(upload_id, file_hash, unzip_path, package_name),
                daemon=True
            )
        else:
            detection_thread = threading.Thread(
                target=run_detection_task,
                args=(upload_id, file_hash, unzip_path, compressed_path, package_name, package_version, package_manager),
                daemon=True
            )
        detection_thread.start()

        logger.info(f"Detection task started in background for {upload_id}")

        # Return immediately - detection runs in background
        return UploadResponse(
            success=True,
            upload_id=upload_id,
            status="processing",
            detection_flag=None,
            risk_score=0,
            is_duplicate=False,
            message="File uploaded successfully. Detection is running in background."
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error processing upload: {e}")
        import traceback
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/uploads/{upload_id}", response_model=UploadDetailResponse)
async def get_upload_detail(upload_id: str):
    """Get detailed information about an upload"""
    db_manager = get_db_manager()

    upload = db_manager.get_upload(upload_id)
    if not upload:
        raise HTTPException(status_code=404, detail="Upload not found")

    # Get detection details
    details = db_manager.get_detection_details(upload_id)

    detail_list = [
        DetectionDetail(
            tool_name=d["tool_name"],
            result=d["result"],
            report=d["report"],
            execution_time=d.get("execution_time", 0.0)
        )
        for d in details
    ]

    return UploadDetailResponse(
        upload_id=upload["upload_id"],
        user_id=upload["user_id"],
        username=upload["username"],
        original_filename=upload["original_filename"],
        file_type=upload["file_type"],
        file_size=upload["file_size"],
        file_hash=upload["file_hash"],
        package_name=upload["package_name"],
        package_version=upload["package_version"],
        package_manager=upload["package_manager"],
        status=upload["status"],
        detection_flag=upload.get("detection_flag"),
        detection_results=upload.get("detection_results", {}),
        risk_score=upload.get("risk_score", 0),
        malicious_tool_count=upload.get("malicious_tool_count", 0),
        benign_tool_count=upload.get("benign_tool_count", 0),
        timeout_tool_count=upload.get("timeout_tool_count", 0),
        error_tool_count=upload.get("error_tool_count", 0),
        total_tool_count=upload.get("total_tool_count", 0),
        is_duplicate=upload.get("is_duplicate", False),
        uploaded_at=upload["uploaded_at"].isoformat() if upload.get("uploaded_at") else "",
        completed_at=upload["completed_at"].isoformat() if upload.get("completed_at") else None,
        details=detail_list
    )


@app.get("/uploads", response_model=UploadListResponse)
async def get_user_uploads(
    user_id: str = Query(...),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = Query(None)
):
    """Get list of uploads for a user"""
    db_manager = get_db_manager()

    skip = (page - 1) * page_size
    uploads, total = db_manager.get_user_uploads(
        user_id=user_id,
        skip=skip,
        limit=page_size,
        status=status
    )

    upload_list = [
        UploadListItem(
            upload_id=u["upload_id"],
            original_filename=u["original_filename"],
            package_name=u["package_name"],
            package_version=u["package_version"],
            package_manager=u["package_manager"],
            status=u["status"],
            detection_flag=u.get("detection_flag"),
            risk_score=u.get("risk_score", 0),
            is_duplicate=u.get("is_duplicate", False),
            uploaded_at=u["uploaded_at"].isoformat() if u.get("uploaded_at") else ""
        )
        for u in uploads
    ]

    return UploadListResponse(
        uploads=upload_list,
        total=total,
        page=page,
        page_size=page_size
    )


@app.delete("/uploads/{upload_id}")
async def delete_upload(upload_id: str, user_id: str = Query(...)):
    """Delete an upload (only if belongs to user)"""
    db_manager = get_db_manager()

    # Get upload to check ownership and get file paths
    upload = db_manager.get_upload(upload_id)
    if not upload:
        raise HTTPException(status_code=404, detail="Upload not found")

    if upload["user_id"] != user_id:
        raise HTTPException(status_code=403, detail="Not authorized to delete this upload")

    # Delete from database
    deleted = db_manager.delete_upload(upload_id, user_id)

    if deleted:
        # Only delete files if this is not a duplicate
        if not upload.get("is_duplicate", False):
            FileHandler.delete_package_files(
                package_name=upload["package_name"],
                package_version=upload["package_version"],
                package_manager=upload["package_manager"]
            )

    return {"success": deleted, "message": "Upload deleted" if deleted else "Delete failed"}


@app.get("/statistics", response_model=StatisticsResponse)
async def get_user_statistics(user_id: str = Query(...)):
    """Get detection statistics for a user"""
    db_manager = get_db_manager()
    stats = db_manager.get_user_statistics(user_id)
    return StatisticsResponse(**stats)


def main():
    """Start the API server"""
    host = UserDetectConfig.API_HOST
    port = UserDetectConfig.API_PORT

    logger.info("=" * 80)
    logger.info("UserDetect API Server Starting")
    logger.info(f"Host: {host}")
    logger.info(f"Port: {port}")
    logger.info(f"Environment: {'Docker' if UserDetectConfig.IS_DOCKER else 'Local'}")
    logger.info(f"Max file size: {UserDetectConfig.MAX_FILE_SIZE / (1024*1024):.0f}MB")
    logger.info("=" * 80)

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info"
    )


if __name__ == "__main__":
    main()
