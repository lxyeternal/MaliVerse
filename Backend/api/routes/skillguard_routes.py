"""
SkillGuard API Routes - Query skill detection results from database
"""

from fastapi import APIRouter, Query, HTTPException
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from ..database import db_manager
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/skillguard", tags=["SkillGuard Detection"])


# ==================== Response Models ====================

class SkillDetectionSummary(BaseModel):
    """Summary of a skill detection"""
    sg_id: str = Field(..., description="SkillGuard unique ID (SG-YYYYMMDD-hash8)")
    name: Optional[str] = ""
    author: Optional[str] = ""
    github_url: Optional[str] = ""
    stars: int = 0
    forks: int = 0
    platform: Optional[str] = ""
    detection_flag: Optional[str] = Field(None, description="malicious/benign/timeout/error")
    risk_score: int = Field(0, ge=0, le=100)
    malicious_tool_count: int = 0
    benign_tool_count: int = 0
    total_tool_count: int = 0
    discovered_at: Optional[str] = None
    detected_at: Optional[str] = None
    detection_results: Dict[str, int] = Field(default_factory=dict)


class ToolStats(BaseModel):
    """Per-tool detection statistics"""
    total: int = 0
    malicious: int = 0
    benign: int = 0
    timeout: int = 0
    error: int = 0


class SkillGuardStatisticsResponse(BaseModel):
    """SkillGuard detection statistics"""
    total_skills: int
    malicious_skills: int
    benign_skills: int
    total_detections: int
    malicious_detections: int
    clean_detections: int
    timeout_detections: int
    error_detections: int
    tool_stats: Dict[str, ToolStats] = Field(default_factory=dict)


# ==================== API Endpoints ====================

def _facet_count(facet_result: dict, key: str) -> int:
    """Extract count from a $facet sub-pipeline result."""
    arr = facet_result.get(key, [])
    return arr[0]["n"] if arr else 0


@router.get("/statistics", response_model=SkillGuardStatisticsResponse)
async def get_statistics():
    """
    Get overall SkillGuard detection statistics
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        # Single aggregation for skillguard_threats counts (replaces 3 count_documents)
        threats_facet = await db.skillguard_threats.aggregate([
            {"$facet": {
                "total": [{"$count": "n"}],
                "malicious": [{"$match": {"detection_flag": "malicious"}}, {"$count": "n"}],
                "benign": [{"$match": {"detection_flag": "benign"}}, {"$count": "n"}],
            }}
        ]).to_list(length=1)
        tf = threats_facet[0] if threats_facet else {}

        # Single aggregation for skillguard_details: counts + per-tool stats
        # (replaces 4 count_documents + 1 separate aggregation)
        details_facet = await db.skillguard_details.aggregate([
            {"$facet": {
                "total": [{"$count": "n"}],
                "malicious": [{"$match": {"result": 1}}, {"$count": "n"}],
                "clean": [{"$match": {"result": 0}}, {"$count": "n"}],
                "timeout": [{"$match": {"result": 2}}, {"$count": "n"}],
                "error": [{"$match": {"result": 3}}, {"$count": "n"}],
                "tool_agg": [
                    {"$group": {
                        "_id": {"tool": "$tool_name", "result": "$result"},
                        "count": {"$sum": 1}
                    }}
                ]
            }}
        ]).to_list(length=1)
        df = details_facet[0] if details_facet else {}

        # Build per-tool statistics from the combined aggregation
        tool_stats = {}
        for row in df.get("tool_agg", []):
            tool_name = row["_id"]["tool"]
            result_code = row["_id"]["result"]
            count = row["count"]
            if tool_name not in tool_stats:
                tool_stats[tool_name] = {"total": 0, "malicious": 0, "benign": 0, "timeout": 0, "error": 0}
            tool_stats[tool_name]["total"] += count
            if result_code == 1:
                tool_stats[tool_name]["malicious"] += count
            elif result_code == 0:
                tool_stats[tool_name]["benign"] += count
            elif result_code == 2:
                tool_stats[tool_name]["timeout"] += count
            else:
                tool_stats[tool_name]["error"] += count

        stats = {
            "total_skills": _facet_count(tf, "total"),
            "malicious_skills": _facet_count(tf, "malicious"),
            "benign_skills": _facet_count(tf, "benign"),
            "total_detections": _facet_count(df, "total"),
            "malicious_detections": _facet_count(df, "malicious"),
            "clean_detections": _facet_count(df, "clean"),
            "timeout_detections": _facet_count(df, "timeout"),
            "error_detections": _facet_count(df, "error"),
            "tool_stats": tool_stats,
        }

        return stats

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get statistics: {str(e)}")


@router.get("/skills", response_model=List[SkillDetectionSummary])
async def list_skills(
    detection_result: Optional[str] = Query(None, description="Filter by detection result: malicious/benign"),
    platform: Optional[str] = Query(None, description="Filter by platform: SkillsMP/ClawHub"),
    tool_filter: Optional[str] = Query(None, description="Filter by specific tool, shows only malicious results"),
    min_risk_score: Optional[int] = Query(None, ge=0, le=100, description="Minimum risk score"),
    limit: int = Query(500, ge=1, le=1000, description="Maximum number of results"),
    skip: int = Query(0, ge=0, description="Number of results to skip (pagination)")
):
    """
    List skills with SkillGuard detection results
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        query = {}
        if detection_result:
            query["detection_flag"] = detection_result
        if platform:
            query["platform"] = platform
        if min_risk_score is not None:
            query["risk_score"] = {"$gte": min_risk_score}
        if tool_filter:
            query[f"detection_results.{tool_filter}"] = 1

        cursor = db.skillguard_threats.find(
            query,
            {
                "_id": 0,
                "sg_id": 1,
                "name": 1,
                "author": 1,
                "platform": 1,
                "github_url": 1,
                "stars": 1,
                "forks": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "discovered_at": 1,
                "detected_at": 1,
                "detection_results": 1
            }
        ).sort("discovered_at", -1).skip(skip).limit(limit)

        skills = await cursor.to_list(length=limit)
        return skills

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list skills: {str(e)}")


@router.get("/search")
async def search_skills(
    q: str = Query(..., min_length=1, description="Search query (skill name)"),
    tool_filter: Optional[str] = Query(None, description="Filter by specific tool"),
    limit: int = Query(50, ge=1, le=500)
):
    """
    Search skills by name
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        query = {
            "name": {"$regex": q, "$options": "i"}
        }

        if tool_filter:
            query[f"detection_results.{tool_filter}"] = 1

        cursor = db.skillguard_threats.find(
            query,
            {
                "_id": 0,
                "sg_id": 1,
                "name": 1,
                "author": 1,
                "platform": 1,
                "github_url": 1,
                "stars": 1,
                "forks": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "discovered_at": 1,
                "detected_at": 1,
                "detection_results": 1
            }
        ).sort("discovered_at", -1).limit(limit)

        results = await cursor.to_list(length=limit)
        return {
            "query": q,
            "total_results": len(results),
            "skills": results
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Search failed: {str(e)}")


@router.get("/malicious", response_model=List[SkillDetectionSummary])
async def get_malicious_skills(
    limit: int = Query(100, ge=1, le=1000),
    skip: int = Query(0, ge=0),
    min_risk_score: int = Query(0, ge=0, le=100)
):
    """
    Get all malicious skills detected by SkillGuard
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

        cursor = db.skillguard_threats.find(
            query,
            {
                "_id": 0,
                "sg_id": 1,
                "name": 1,
                "author": 1,
                "platform": 1,
                "github_url": 1,
                "stars": 1,
                "forks": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "discovered_at": 1,
                "detected_at": 1,
                "detection_results": 1
            }
        ).sort("risk_score", -1).skip(skip).limit(limit)

        skills = await cursor.to_list(length=limit)
        return skills

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get malicious skills: {str(e)}")


@router.get("/recent")
async def get_recent_detections(
    hours: int = Query(24, ge=1, le=168, description="Look back N hours"),
    detection_flag: Optional[str] = Query(None, description="Filter by: malicious/benign"),
    limit: int = Query(100, ge=1, le=1000)
):
    """
    Get recent detections within the last N hours
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        cutoff_time = (datetime.utcnow() - timedelta(hours=hours)).isoformat()

        query = {
            "discovered_at": {"$gte": cutoff_time}
        }

        if detection_flag:
            query["detection_flag"] = detection_flag

        cursor = db.skillguard_threats.find(
            query,
            {
                "_id": 0,
                "sg_id": 1,
                "name": 1,
                "author": 1,
                "platform": 1,
                "github_url": 1,
                "stars": 1,
                "forks": 1,
                "detection_flag": 1,
                "risk_score": 1,
                "malicious_tool_count": 1,
                "benign_tool_count": 1,
                "total_tool_count": 1,
                "discovered_at": 1,
                "detected_at": 1,
                "detection_results": 1
            }
        ).sort("discovered_at", -1).limit(limit)

        detections = await cursor.to_list(length=limit)

        return {
            "time_range_hours": hours,
            "cutoff_time": cutoff_time,
            "total_results": len(detections),
            "detections": detections
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get recent detections: {str(e)}")


@router.get("/skills/{sg_id}")
async def get_skill_detail(sg_id: str):
    """
    Get complete detection report for a specific skill
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        skill = await db.skillguard_threats.find_one(
            {"sg_id": sg_id},
            {"_id": 0}
        )

        if not skill:
            raise HTTPException(
                status_code=404,
                detail=f"Skill {sg_id} not found"
            )

        # Get detailed detection results from skillguard_details
        details_cursor = db.skillguard_details.find(
            {"sg_id": sg_id},
            {"_id": 0}
        )

        tool_details = await details_cursor.to_list(length=100)

        report = {
            **skill,
            "tool_details": tool_details
        }

        return report

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get skill detail: {str(e)}")
