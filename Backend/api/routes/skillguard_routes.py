"""
SkillGuard API Routes - Query skill detection results from database
"""

import asyncio
from fastapi import APIRouter, Query, HTTPException
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta
from ..database import db_manager
from ..stats_cache import cached_stats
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

        async def compute():
            # Counts on indexed fields (COUNT_SCAN) instead of one $facet, which cannot
            # use an index and scanned all of skillguard_threats / skillguard_details.
            t, d = db.skillguard_threats, db.skillguard_details
            n = lambda coll, q: coll.count_documents(q)
            (t_total, t_mal, t_ben,
             d_total, d_mal, d_clean, d_to, d_err) = await asyncio.gather(
                t.estimated_document_count(),
                n(t, {"detection_flag": "malicious"}), n(t, {"detection_flag": "benign"}),
                d.estimated_document_count(),
                n(d, {"result": 1}), n(d, {"result": 0}), n(d, {"result": 2}), n(d, {"result": 3}),
            )

            # Per-tool counts via the (tool_name, result) index; anything that is not
            # 0/1/2 counts as error, as before.
            tool_stats = {}
            for tool_name in await d.distinct("tool_name"):
                total, mal, ben, to = await asyncio.gather(
                    n(d, {"tool_name": tool_name}),
                    n(d, {"tool_name": tool_name, "result": 1}),
                    n(d, {"tool_name": tool_name, "result": 0}),
                    n(d, {"tool_name": tool_name, "result": 2}),
                )
                tool_stats[tool_name] = {"total": total, "malicious": mal, "benign": ben,
                                         "timeout": to, "error": total - mal - ben - to}

            return {
                "total_skills": t_total,
                "malicious_skills": t_mal,
                "benign_skills": t_ben,
                "total_detections": d_total,
                "malicious_detections": d_mal,
                "clean_detections": d_clean,
                "timeout_detections": d_to,
                "error_detections": d_err,
                "tool_stats": tool_stats,
            }

        return await cached_stats(db, "skillguard_statistics", compute)

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get statistics: {str(e)}")


def _skill_list_query(detection_result, platform, min_risk_score, tool_filter):
    query = {}
    if detection_result:
        query["detection_flag"] = detection_result
    if platform:
        query["platform"] = platform
    if min_risk_score is not None:
        query["risk_score"] = {"$gte": min_risk_score}
    if tool_filter:
        query[f"detection_results.{tool_filter}"] = 1
    return query


# Public endpoint: every distinct filter set starts a (possibly full-scan) count,
# so only known values are accepted (bounded number of cache keys), at most two
# counts run at once, and each one is cut off by the server after 5 minutes.
_COUNT_RESULTS = {"malicious", "benign", "timeout", "error"}
_COUNT_PLATFORMS = {"SkillsMP", "ClawHub", "SkillHub", "skills.sh"}
_COUNT_TOOLS = {"skill_security_scan", "cisco_skill_scanner", "clawdex", "skillguard_scan", "llm_guard"}
_COUNT_SLOTS = asyncio.Semaphore(2)


@router.get("/skills_count")
async def count_skills(
    detection_result: Optional[str] = Query(None),
    platform: Optional[str] = Query(None),
    tool_filter: Optional[str] = Query(None),
):
    """Total rows for the list filters, for server-side paging (cached per filter set)."""
    if detection_result and detection_result not in _COUNT_RESULTS:
        raise HTTPException(status_code=400, detail="Invalid detection_result")
    if platform and platform not in _COUNT_PLATFORMS:
        raise HTTPException(status_code=400, detail="Invalid platform")
    if tool_filter and tool_filter not in _COUNT_TOOLS:
        raise HTTPException(status_code=400, detail="Invalid tool_filter")
    db = db_manager.async_db
    if db is None:
        await db_manager.connect_async()
        db = db_manager.async_db
    query = _skill_list_query(detection_result, platform, None, tool_filter)

    async def compute():
        if not query:
            return await db.skillguard_threats.estimated_document_count()
        async with _COUNT_SLOTS:
            return await db.skillguard_threats.count_documents(query, maxTimeMS=300000)

    key = f"skillguard_count:{detection_result}:{platform}:{tool_filter}"
    try:
        # a first count over millions of rows can take minutes; it keeps running in
        # the background and is cached, but the page only waits 5 s for it
        return {"total": await asyncio.wait_for(asyncio.shield(cached_stats(db, key, compute)), 5)}
    except asyncio.TimeoutError:
        return {"total": None, "counting": True}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to count skills: {str(e)}")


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

        query = _skill_list_query(detection_result, platform, min_risk_score, tool_filter)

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


@router.get("/clawhub/statistics")
async def get_clawhub_statistics():
    """ClawHub page statistics, cached (the computation takes ~1.5 min)."""
    db = db_manager.async_db
    if db is None:
        await db_manager.connect_async()
        db = db_manager.async_db
    try:
        return await cached_stats(db, "clawhub_statistics", _compute_clawhub_statistics, ttl=1800)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get ClawHub statistics: {str(e)}")


async def _compute_clawhub_statistics():
    """
    Get ClawHub statistics focused on skillguard_scan (our own tool).
    Other tools (skill_security_scan, clawdex) have high false
    positive rates, so the primary view shows skillguard_scan results only.
    """
    try:
        db = db_manager.async_db
        if db is None:
            await db_manager.connect_async()
            db = db_manager.async_db

        platform_filter = {"platform": "ClawHub"}

        # Deduplicate by skill id (keep latest version per skill)
        dedup_stage = [
            {"$sort": {"updated_at_version": -1}},
            {"$group": {
                "_id": "$id",
                "doc": {"$first": "$$ROOT"},
            }},
            {"$replaceRoot": {"newRoot": "$doc"}},
        ]

        # 1. Overall ClawHub counts + skillguard_scan-focused breakdowns
        threats_facet = await db.skillguard_threats.aggregate([
            {"$match": platform_filter},
            *dedup_stage,
            {"$facet": {
                "total": [{"$count": "n"}],
                # Skills that have skillguard_scan results
                "scanned": [
                    {"$match": {"detection_results.skillguard_scan": {"$exists": True}}},
                    {"$count": "n"}
                ],
                # skillguard_scan result breakdown
                "sg_malicious": [
                    {"$match": {"detection_results.skillguard_scan": 1}},
                    {"$count": "n"}
                ],
                "sg_benign": [
                    {"$match": {"detection_results.skillguard_scan": 0}},
                    {"$count": "n"}
                ],
                "sg_error": [
                    {"$match": {"detection_results.skillguard_scan": 3}},
                    {"$count": "n"}
                ],
                "sg_timeout": [
                    {"$match": {"detection_results.skillguard_scan": 2}},
                    {"$count": "n"}
                ],
                # Not yet scanned by skillguard_scan
                "not_scanned": [
                    {"$match": {"detection_results.skillguard_scan": {"$exists": False}}},
                    {"$count": "n"}
                ],
                # Download failed (never downloadable)
                "download_failed": [
                    {"$match": {"download_status": "failed"}},
                    {"$count": "n"}
                ],
                # Top malicious authors by skillguard_scan
                "top_malicious_authors": [
                    {"$match": {"detection_results.skillguard_scan": 1}},
                    {"$group": {"_id": "$author", "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}},
                    {"$limit": 15}
                ],
            }}
        ]).to_list(length=1)
        tf = threats_facet[0] if threats_facet else {}

        # 2. skillguard_scan detail records: risk score distribution + report analysis
        sg_details_facet = await db.skillguard_details.aggregate([
            {"$match": {"id": {"$regex": "^clawhub-"}, "tool_name": "skillguard_scan"}},
            {"$facet": {
                "total": [{"$count": "n"}],
                "result_breakdown": [
                    {"$group": {"_id": "$result", "count": {"$sum": 1}}}
                ],
            }}
        ]).to_list(length=1)
        sf = sg_details_facet[0] if sg_details_facet else {}

        # 3. Risk score distribution for skillguard_scan-scanned skills (deduplicated)
        risk_facet = await db.skillguard_threats.aggregate([
            {"$match": {
                "platform": "ClawHub",
                "detection_results.skillguard_scan": {"$exists": True},
            }},
            *dedup_stage,
            {"$facet": {
                "risk_distribution": [
                    {"$bucket": {
                        "groupBy": "$risk_score",
                        "boundaries": [0, 1, 20, 40, 60, 80, 101],
                        "default": "other",
                        "output": {"count": {"$sum": 1}}
                    }}
                ],
            }}
        ]).to_list(length=1)
        rf = risk_facet[0] if risk_facet else {}

        # Build risk distribution
        risk_labels = {0: "0 (Safe)", 1: "1-19 (Low)", 20: "20-39 (Medium)",
                       40: "40-59 (High)", 60: "60-79 (Critical)", 80: "80-100 (Severe)"}
        risk_distribution = []
        for bucket in rf.get("risk_distribution", []):
            label = risk_labels.get(bucket["_id"], str(bucket["_id"]))
            risk_distribution.append({"range": label, "count": bucket["count"]})

        # Top malicious authors
        top_authors = [{"author": r["_id"] or "unknown", "count": r["count"]}
                       for r in tf.get("top_malicious_authors", [])]

        return {
            # Overall ClawHub
            "total_skills": _facet_count(tf, "total"),
            "download_failed": _facet_count(tf, "download_failed"),
            # SkillGuard Scan specific
            "scanned": _facet_count(tf, "scanned"),
            "not_scanned": _facet_count(tf, "not_scanned"),
            "sg_malicious": _facet_count(tf, "sg_malicious"),
            "sg_benign": _facet_count(tf, "sg_benign"),
            "sg_error": _facet_count(tf, "sg_error"),
            "sg_timeout": _facet_count(tf, "sg_timeout"),
            # Analysis
            "risk_distribution": risk_distribution,
            "top_malicious_authors": top_authors,
            "total_sg_detections": _facet_count(sf, "total"),
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get ClawHub statistics: {str(e)}")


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
