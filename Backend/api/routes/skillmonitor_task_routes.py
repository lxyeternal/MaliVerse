"""
SkillMonitor Task API Routes
Provides task execution history and status queries for skill monitoring pipeline
"""

from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from ..database import db_manager

# Task lists and summaries only show counts. Per-item results can reach ~600 KB per task
# (one SkillMonitor run: 588 KB), which made the Pipeline page download megabytes and
# time out through the tunnel; the detail endpoint still returns them.
_LIST_PROJECTION = {"metadata.skill_results": 0, "metadata.package_results": 0}

router = APIRouter(prefix="/api/skillmonitor/tasks", tags=["SkillMonitor Tasks"])


@router.get("/dashboard/summary")
async def get_skillguard_dashboard_summary():
    """Get SkillGuard monitor dashboard summary (today, yesterday, this week)"""
    try:
        now = datetime.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        yesterday_start = today_start - timedelta(days=1)
        week_start = today_start - timedelta(days=7)

        today_start_str = today_start.isoformat()
        yesterday_start_str = yesterday_start.isoformat()
        week_start_str = week_start.isoformat()

        skillguard_tasks_collection = await db_manager.get_skillguard_tasks_collection()

        # Get today's tasks
        cursor = skillguard_tasks_collection.find({
            "task_type": "skill_monitor",
            "timestamp": {"$gte": today_start_str}
        }, _LIST_PROJECTION)
        today_tasks = await cursor.to_list(length=500)

        # Get yesterday's tasks
        cursor = skillguard_tasks_collection.find({
            "task_type": "skill_monitor",
            "timestamp": {"$gte": yesterday_start_str, "$lt": today_start_str}
        }, _LIST_PROJECTION)
        yesterday_tasks = await cursor.to_list(length=500)

        # Get week's tasks
        cursor = skillguard_tasks_collection.find({
            "task_type": "skill_monitor",
            "timestamp": {"$gte": week_start_str}
        }, _LIST_PROJECTION)
        week_tasks = await cursor.to_list(length=500)

        def calculate_summary(tasks):
            """Calculate statistics from skill_monitor tasks"""
            total = len(tasks)
            completed = len([t for t in tasks if t.get('status') in ['success', 'completed']])
            failed = len([t for t in tasks if t.get('status') in ['failed', 'error']])
            # SkillMonitor records in-progress tasks as "running" (accept "started" too)
            running = len([t for t in tasks if t.get('status') in ['running', 'started']])

            total_skills = sum(t.get('metadata', {}).get('total_skills', 0) for t in tasks)
            success_skills = sum(t.get('metadata', {}).get('success_skills', 0) for t in tasks)
            total_malicious = sum(t.get('metadata', {}).get('total_malicious_detected', 0) for t in tasks)

            return {
                "total_tasks": total,
                "completed_tasks": completed,
                "failed_tasks": failed,
                "running_tasks": running,
                "success_rate": round(completed / total * 100, 2) if total > 0 else 0,
                "total_skills": total_skills,
                "success_skills": success_skills,
                "skill_success_rate": round(success_skills / total_skills * 100, 2) if total_skills > 0 else 0,
                "total_malicious_detected": total_malicious
            }

        return {
            "success": True,
            "data": {
                "today": calculate_summary(today_tasks),
                "yesterday": calculate_summary(yesterday_tasks),
                "week": calculate_summary(week_tasks),
                "current_running": len([t for t in today_tasks if t.get('status') in ['running', 'started']]) > 0
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/latest")
async def get_latest_skillguard_tasks(limit: int = Query(10, ge=1, le=100)):
    """Get recent SkillGuard monitor task list"""
    try:
        skillguard_tasks_collection = await db_manager.get_skillguard_tasks_collection()

        cursor = skillguard_tasks_collection.find(
            {"task_type": "skill_monitor"}, _LIST_PROJECTION
        ).sort("metadata.start_time", -1).limit(limit)

        tasks = await cursor.to_list(length=500)

        for task in tasks:
            if '_id' in task:
                task['_id'] = str(task['_id'])

        return {
            "success": True,
            "data": tasks,
            "count": len(tasks)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/running/current")
async def get_running_skillguard_tasks():
    """Get currently running SkillGuard monitor tasks"""
    try:
        skillguard_tasks_collection = await db_manager.get_skillguard_tasks_collection()

        cursor = skillguard_tasks_collection.find({
            "task_type": "skill_monitor",
            "status": {"$in": ["running", "started"]}
        }, _LIST_PROJECTION).sort("metadata.start_time", -1)

        tasks = await cursor.to_list(length=500)

        for task in tasks:
            if '_id' in task:
                task['_id'] = str(task['_id'])

        return {
            "success": True,
            "data": tasks,
            "count": len(tasks),
            "has_running": len(tasks) > 0
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{task_id}")
async def get_skillguard_task_detail(task_id: str):
    """Get detailed SkillGuard monitor task information"""
    try:
        skillguard_tasks_collection = await db_manager.get_skillguard_tasks_collection()

        task = await skillguard_tasks_collection.find_one({
            "task_type": "skill_monitor",
            "metadata.task_id": task_id
        })

        if not task:
            raise HTTPException(status_code=404, detail=f"Task {task_id} not found")

        if '_id' in task:
            task['_id'] = str(task['_id'])

        return {
            "success": True,
            "data": task
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
