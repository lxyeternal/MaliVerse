"""
PkgGuard API Routes - Query detection results from database
"""

import re
from fastapi import APIRouter, Query, HTTPException
from typing import List, Optional, Dict, Any
from datetime import datetime
from ..database import db_manager
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/pkgguard", tags=["PkgGuard Detection"])


def build_package_manager_filter(value: str) -> Dict[str, Any]:
    """Create a case-insensitive exact match filter for package_manager."""
    return {"$regex": f"^{re.escape(value)}$", "$options": "i"}


# ==================== Response Models ====================

class PackageDetectionSummary(BaseModel):
    """Summary of a package detection"""
    id: str = Field(..., description="PyGuard unique ID (PG-YYYYMMDD-pm-hash8)")
    package_name: str
    version: str
    package_manager: str = "pypi"
    detection_flag: str = Field(..., description="malicious/benign/timeout/error")
    risk_score: int = Field(..., ge=0, le=100)
    malicious_tool_count: int
    benign_tool_count: int
    total_tool_count: int
    detection_time: str
    detection_source: str
    detection_results: Dict[str, int] = Field(default_factory=dict, description="Detection results by tool: 0=benign, 1=malicious, 2=timeout, 3=error")


class DetectionDetail(BaseModel):
    """Detailed detection result from a specific tool"""
    package_name: str
    version: str
    tool_name: str
    result: int = Field(..., description="0=benign, 1=malicious, 2=timeout, 3=error")
    report: str
    detection_time: str
    id: Optional[str] = Field(None, description="PyGuard ID linking to threats")


class PackageFullReport(BaseModel):
    """Complete package detection report"""
    # Basic info
    id: str
    package_name: str
    version: str
    package_manager: str
    
    # Detection summary
    detection_flag: str
    risk_score: int
    malicious_tool_count: int
    benign_tool_count: int
    timeout_tool_count: int
    error_tool_count: int
    total_tool_count: int
    
    # Detection results by tool
    detection_results: Dict[str, int]
    execution_times: Dict[str, float]
    
    # Package metadata
    download_link: Optional[str] = None
    author: Optional[str] = None
    description: Optional[str] = None
    publish_time: Optional[str] = None
    download_time: Optional[str] = None
    
    # Timestamps
    detection_time: str
    detection_source: str
    
    # Detailed reports from each tool
    tool_details: List[DetectionDetail] = []


class StatisticsResponse(BaseModel):
    """PyGuard detection statistics"""
    total_packages: int
    malicious_packages: int
    benign_packages: int
    timeout_packages: int
    error_packages: int
    total_detections: int
    malicious_detections: int
    clean_detections: int
    timeout_detections: int
    error_detections: int


# ==================== API Endpoints ====================

def _facet_count(facet_result: dict, key: str) -> int:
    """Extract count from a $facet sub-pipeline result."""
    arr = facet_result.get(key, [])
    return arr[0]["n"] if arr else 0


@router.get("/statistics", response_model=StatisticsResponse)
async def get_statistics():
    """
    Get overall PyGuard detection statistics

    Returns statistics about:
    - Total packages scanned
    - Malicious/benign/timeout/error counts
    - Total detections across all tools
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Single aggregation for pyguard_threats counts (replaces 5 count_documents)
        threats_facet = await db.pyguard_threats.aggregate([
            {"$facet": {
                "total": [{"$count": "n"}],
                "malicious": [{"$match": {"detection_results.pyguard": 1}}, {"$count": "n"}],
                "benign": [{"$match": {"detection_results.pyguard": 0}}, {"$count": "n"}],
                "timeout": [{"$match": {"detection_results.pyguard": 2}}, {"$count": "n"}],
                "error": [{"$match": {"detection_results.pyguard": 3}}, {"$count": "n"}],
            }}
        ]).to_list(length=1)
        tf = threats_facet[0] if threats_facet else {}

        # Single aggregation for pyguard_details counts (replaces 4 count_documents)
        details_facet = await db.pyguard_details.aggregate([
            {"$facet": {
                "total": [{"$count": "n"}],
                "malicious": [{"$match": {"result": 1}}, {"$count": "n"}],
                "clean": [{"$match": {"result": 0}}, {"$count": "n"}],
                "timeout": [{"$match": {"result": 2}}, {"$count": "n"}],
                "error": [{"$match": {"result": 3}}, {"$count": "n"}],
            }}
        ]).to_list(length=1)
        df = details_facet[0] if details_facet else {}

        stats = {
            "total_packages": _facet_count(tf, "total"),
            "malicious_packages": _facet_count(tf, "malicious"),
            "benign_packages": _facet_count(tf, "benign"),
            "timeout_packages": _facet_count(tf, "timeout"),
            "error_packages": _facet_count(tf, "error"),
            "total_detections": _facet_count(df, "total"),
            "malicious_detections": _facet_count(df, "malicious"),
            "clean_detections": _facet_count(df, "clean"),
            "timeout_detections": _facet_count(df, "timeout"),
            "error_detections": _facet_count(df, "error"),
        }

        return stats

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get statistics: {str(e)}")


@router.get("/packages", response_model=List[PackageDetectionSummary])
async def list_packages(
    pyguard_result: Optional[int] = Query(None, ge=0, le=3, description="Filter by PyGuard result: 0=benign, 1=malicious, 2=timeout, 3=error"),
    package_manager: Optional[str] = Query(None, description="Filter by package manager: pypi/npm/maven"),
    min_risk_score: Optional[int] = Query(None, ge=0, le=100, description="Minimum risk score"),
    tool_filter: Optional[str] = Query(None, description="Filter by specific tool (pyguard/bandit4mal/guarddog/ossgadget/pypiwarehouse), shows only malicious results"),
    limit: int = Query(500, ge=1, le=1000, description="Maximum number of results"),
    skip: int = Query(0, ge=0, description="Number of results to skip (pagination)")
):
    """
    List packages with PyGuard detection results
    
    Query parameters:
    - pyguard_result: Filter by PyGuard detection result (0=benign, 1=malicious, 2=timeout, 3=error)
    - package_manager: Filter by package manager
    - min_risk_score: Filter packages with risk score >= this value
    - tool_filter: Filter by specific tool, shows only packages detected as malicious by that tool
    - limit: Maximum results to return
    - skip: Skip N results (for pagination)
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Build query filter
        query = {}
        if pyguard_result is not None:
            query["detection_results.pyguard"] = pyguard_result
        if package_manager:
            query["package_manager"] = build_package_manager_filter(package_manager)
        if min_risk_score is not None:
            query["risk_score"] = {"$gte": min_risk_score}

        # Tool filter: only show packages detected as malicious by the specified tool
        if tool_filter:
            valid_tools = ["pyguard", "bandit4mal", "guarddog", "ossgadget", "pypiwarehouse"]
            if tool_filter in valid_tools:
                query[f"detection_results.{tool_filter}"] = 1
            else:
                raise HTTPException(status_code=400, detail=f"Invalid tool_filter. Must be one of: {', '.join(valid_tools)}")

        # Query database
        cursor = db.pyguard_threats.find(
            query,
            {
                "_id": 0,
                "id": 1,
                "package_name": 1,
                "version": 1,
                "package_manager": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "detection_time": 1,
                "detection_source": 1,
                "detection_results": 1
            }
        ).sort("detection_time", -1).skip(skip).limit(limit)

        packages = await cursor.to_list(length=limit)
        return packages
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list packages: {str(e)}")


@router.get("/packages/{package_name:path}/{version}", response_model=PackageFullReport)
async def get_package_report(
    package_name: str,
    version: str,
    package_manager: str = Query("pypi", description="Package manager")
):
    """
    Get complete detection report for a specific package version
    
    Returns:
    - Package detection summary
    - Results from all detection tools
    - Detailed reports from each tool
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Get package record from pyguard_threats
        package = await db.pyguard_threats.find_one(
            {
                "package_name": package_name,
                "version": version,
                "package_manager": build_package_manager_filter(package_manager)
            },
            {"_id": 0}
        )

        if not package:
            raise HTTPException(
                status_code=404,
                detail=f"Package {package_name}@{version} not found"
            )

        # Get detailed detection results from pyguard_details
        details_cursor = db.pyguard_details.find(
            {
                "package_name": package_name,
                "version": version
            },
            {"_id": 0}
        )

        tool_details = await details_cursor.to_list(length=100)

        # Sort tool_details: PYGUARD first, then others by tool_name
        def sort_tools(tool):
            if tool.get('tool_name', '').upper() == 'PYGUARD':
                return (0, tool.get('tool_name', ''))  # PYGUARD first
            else:
                return (1, tool.get('tool_name', ''))  # Others alphabetically
        
        tool_details.sort(key=sort_tools)
        
        # Combine into full report
        report = {
            **package,
            "tool_details": tool_details
        }
        
        return report
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get package report: {str(e)}")


@router.get("/packages/{package_name:path}", response_model=List[PackageDetectionSummary])
async def get_package_versions(
    package_name: str,
    package_manager: str = Query("pypi", description="Package manager")
):
    """
    Get all detected versions of a package
    
    Returns list of all versions that have been scanned for this package
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        cursor = db.pyguard_threats.find(
            {
                "package_name": package_name,
                "package_manager": build_package_manager_filter(package_manager)
            },
            {
                "_id": 0,
                "id": 1,
                "package_name": 1,
                "version": 1,
                "package_manager": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "detection_time": 1,
                "detection_source": 1
            }
        ).sort("detection_time", -1)

        versions = await cursor.to_list(length=200)
        
        if not versions:
            raise HTTPException(
                status_code=404,
                detail=f"No detection records found for package {package_name}"
            )
        
        return versions
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get package versions: {str(e)}")


@router.get("/malicious", response_model=List[PackageDetectionSummary])
async def get_malicious_packages(
    limit: int = Query(100, ge=1, le=1000),
    skip: int = Query(0, ge=0),
    min_risk_score: int = Query(0, ge=0, le=100)
):
    """
    Get all malicious packages detected by PyGuard
    
    Returns packages where detection_flag = "malicious"
    Sorted by risk score (highest first)
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        query = {
            "detection_flag": "malicious",
            "risk_score": {"$gte": min_risk_score}
        }

        cursor = db.pyguard_threats.find(
            query,
            {
                "_id": 0,
                "id": 1,
                "package_name": 1,
                "version": 1,
                "package_manager": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "detection_time": 1,
                "detection_source": 1
            }
        ).sort("risk_score", -1).skip(skip).limit(limit)

        packages = await cursor.to_list(length=limit)
        return packages
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get malicious packages: {str(e)}")


@router.get("/search")
async def search_packages(
    q: str = Query(..., min_length=1, description="Search query (package name)"),
    package_manager: Optional[str] = Query(None, description="Filter by package manager"),
    tool_filter: Optional[str] = Query(None, description="Filter by specific tool (pyguard/bandit4mal/guarddog/ossgadget/pypiwarehouse), shows only malicious results"),
    limit: int = Query(50, ge=1, le=500)
):
    """
    Search packages by name
    
    Performs case-insensitive partial match on package names
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Build query with regex for partial matching
        query = {
            "package_name": {"$regex": q, "$options": "i"}
        }

        if package_manager:
            query["package_manager"] = build_package_manager_filter(package_manager)

        # Tool filter: only show packages detected as malicious by the specified tool
        if tool_filter:
            valid_tools = ["pyguard", "bandit4mal", "guarddog", "ossgadget", "pypiwarehouse"]
            if tool_filter in valid_tools:
                query[f"detection_results.{tool_filter}"] = 1
            else:
                raise HTTPException(status_code=400, detail=f"Invalid tool_filter. Must be one of: {', '.join(valid_tools)}")

        cursor = db.pyguard_threats.find(
            query,
            {
                "_id": 0,
                "id": 1,
                "package_name": 1,
                "version": 1,
                "package_manager": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "detection_time": 1,
                "detection_source": 1,
                "detection_results": 1
            }
        ).sort("detection_time", -1).limit(limit)

        results = await cursor.to_list(length=limit)
        return {
            "query": q,
            "total_results": len(results),
            "packages": results
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Search failed: {str(e)}")


@router.get("/tools/{tool_name}/detections")
async def get_tool_detections(
    tool_name: str,
    result: Optional[int] = Query(None, description="Filter by result: 0=benign, 1=malicious, 2=timeout, 3=error"),
    limit: int = Query(100, ge=1, le=1000),
    skip: int = Query(0, ge=0)
):
    """
    Get detection results from a specific tool
    
    Available tools:
    - pyguard
    - bandit4mal
    - pypiwarehouse
    - ossgadget
    - guarddog
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        query = {"tool_name": tool_name}
        if result is not None:
            query["result"] = result

        cursor = db.pyguard_details.find(
            query,
            {"_id": 0}
        ).sort("detection_time", -1).skip(skip).limit(limit)

        detections = await cursor.to_list(length=limit)
        
        return {
            "tool_name": tool_name,
            "total_results": len(detections),
            "detections": detections
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get tool detections: {str(e)}")


@router.get("/recent")
async def get_recent_detections(
    hours: int = Query(24, ge=1, le=168, description="Look back N hours"),
    detection_flag: Optional[str] = Query(None, description="Filter by: malicious/benign/timeout/error"),
    limit: int = Query(100, ge=1, le=1000)
):
    """
    Get recent detections within the last N hours
    
    Useful for monitoring new threats in real-time
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Calculate timestamp for N hours ago
        from datetime import timedelta
        cutoff_time = (datetime.utcnow() - timedelta(hours=hours)).isoformat()

        query = {
            "detection_time": {"$gte": cutoff_time}
        }

        if detection_flag:
            query["detection_flag"] = detection_flag

        cursor = db.pyguard_threats.find(
            query,
            {
                "_id": 0,
                "id": 1,
                "package_name": 1,
                "version": 1,
                "package_manager": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "detection_time": 1,
                "detection_source": 1
            }
        ).sort("detection_time", -1).limit(limit)

        detections = await cursor.to_list(length=limit)
        
        return {
            "time_range_hours": hours,
            "cutoff_time": cutoff_time,
            "total_results": len(detections),
            "detections": detections
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get recent detections: {str(e)}")

