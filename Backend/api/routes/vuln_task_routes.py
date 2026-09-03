"""Vulnerability Pipeline Task Monitoring API.

Read-only views over the `vuln_tasks` collection (one doc per OSV+Snyk collection
run), mirroring the intelliradar/pkgmonitor task routes.
"""

from fastapi import APIRouter, HTTPException, Query
from datetime import datetime, timedelta

from ..database import db_manager

router = APIRouter(prefix="/api/vuln/tasks", tags=["Vulnerability Tasks"])


def _coll():
    if db_manager.async_db is None:
        raise HTTPException(status_code=503, detail="Database not connected")
    return db_manager.async_db.vuln_tasks


def _clean(doc):
    if doc and "_id" in doc:
        doc["_id"] = str(doc["_id"])
    return doc


@router.get("/dashboard/summary")
async def dashboard_summary():
    """Totals for today / this week + latest run + current advisory-table size."""
    try:
        coll = _coll()
        now = datetime.utcnow()
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week = today - timedelta(days=7)

        today_tasks = await coll.find({"start_time": {"$gte": today}}).to_list(500)
        week_tasks = await coll.find({"start_time": {"$gte": week}}).to_list(500)

        def summ(tasks):
            return {
                "total": len(tasks),
                "completed": len([t for t in tasks if t.get("status") == "completed"]),
                "failed": len([t for t in tasks if t.get("status") == "failed"]),
                "running": len([t for t in tasks if t.get("status") == "running"]),
            }

        latest = await coll.find_one({}, sort=[("start_time", -1)])
        vuln_total = 0
        osv_total = snyk_total = 0
        if db_manager.async_db is not None:
            va = db_manager.async_db.vuln_advisories
            vuln_total = await va.estimated_document_count()
            osv_total = await va.count_documents({"source": "osv"})
            snyk_total = await va.count_documents({"source": "snyk"})

        return {"success": True, "data": {
            "today": summ(today_tasks),
            "this_week": summ(week_tasks),
            "latest_task": _clean(latest),
            "advisory_totals": {"total": vuln_total, "osv": osv_total, "snyk": snyk_total},
        }}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/latest")
async def latest_tasks(limit: int = Query(10, ge=1, le=100)):
    try:
        tasks = await _coll().find({}).sort("start_time", -1).to_list(limit)
        return {"success": True, "data": [_clean(t) for t in tasks]}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/running/current")
async def running_tasks():
    try:
        tasks = await _coll().find({"status": "running"}).sort("start_time", -1).to_list(50)
        return {"success": True, "data": [_clean(t) for t in tasks]}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics/overview")
async def statistics_overview(days: int = Query(30, ge=1, le=180)):
    try:
        coll = _coll()
        since = datetime.utcnow() - timedelta(days=days)
        tasks = await coll.find({"start_time": {"$gte": since}}).to_list(2000)
        completed = [t for t in tasks if t.get("status") == "completed"]
        total_new = sum(t.get("total_new_vulns", 0) for t in tasks)
        avg_dur = round(sum(t.get("total_duration", 0) for t in completed) / len(completed), 1) if completed else 0
        return {
            "days": days,
            "runs": len(tasks),
            "completed": len(completed),
            "failed": len([t for t in tasks if t.get("status") == "failed"]),
            "total_new_vulns": total_new,
            "avg_duration_sec": avg_dur,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{task_id}")
async def task_detail(task_id: str):
    try:
        doc = await _coll().find_one({"task_id": task_id})
        if not doc:
            raise HTTPException(status_code=404, detail="Task not found")
        return _clean(doc)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
