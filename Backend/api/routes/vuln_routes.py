"""Vulnerability advisory browse API (over the vuln_advisories collection).

Public, read-only, paginated search — the data backing the /vulnerabilities page.
Kept entirely separate from the malware threat DB (/api/threats).
"""

import re
from fastapi import APIRouter, HTTPException, Query

from ..database import db_manager
from ..stats_cache import cached_stats

router = APIRouter(prefix="/api/vuln", tags=["Vulnerabilities"])


def _coll():
    if db_manager.async_db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    return db_manager.async_db.vuln_advisories


def _clean(doc):
    if doc and "_id" in doc:
        doc["_id"] = str(doc["_id"])
    return doc


@router.get("/advisories")
async def list_advisories(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    ecosystem: str = Query(None),
    source: str = Query(None),
    package: str = Query(None),
    q: str = Query(None),
):
    """Paginated vulnerability list with filters (ecosystem/source/package/text)."""
    try:
        coll = _coll()
        query = {}
        if ecosystem:
            query["ecosystems"] = ecosystem
        if source:
            query["source"] = source
        if package:
            # exact-ish package match (case-insensitive) on the multikey field
            query["package_names"] = {"$regex": f"^{re.escape(package)}$", "$options": "i"}
        if q:
            rx = re.escape(q)
            query["$or"] = [
                {"vuln_id": {"$regex": rx, "$options": "i"}},
                {"aliases": {"$regex": rx, "$options": "i"}},
                {"package_names": {"$regex": rx, "$options": "i"}},
                {"summary": {"$regex": rx, "$options": "i"}},
            ]

        total = await coll.count_documents(query)
        skip = (page - 1) * page_size
        proj = {"details": 0}  # trim the big field from list rows
        cursor = coll.find(query, proj).sort("published", -1).skip(skip).limit(page_size)
        items = [_clean(d) async for d in cursor]
        return {
            "success": True,
            "data": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size if total else 0,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics")
async def statistics():
    """Totals + breakdown by source and ecosystem for the page header."""
    try:
        coll = _coll()

        async def compute():
            total = await coll.estimated_document_count()
            osv = await coll.count_documents({"source": "osv"})
            snyk = await coll.count_documents({"source": "snyk"})
            by_eco = await coll.aggregate([
                {"$unwind": "$ecosystems"},
                {"$group": {"_id": "$ecosystems", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}},
            ]).to_list(30)
            return {
                "total": total,
                "by_source": {"osv": osv, "snyk": snyk},
                "by_ecosystem": [{"ecosystem": e["_id"], "count": e["count"]} for e in by_eco],
            }

        # the $unwind walks the whole collection; serve a cached copy (10 min)
        return {"success": True, "data": await cached_stats(db_manager.async_db, "vuln_statistics", compute)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/advisories/{vuln_id}")
async def advisory_detail(vuln_id: str):
    try:
        doc = await _coll().find_one({"vuln_id": vuln_id})
        if not doc:
            raise HTTPException(status_code=404, detail="Advisory not found")
        return {"success": True, "data": _clean(doc)}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
