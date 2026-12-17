"""
PkgMonitor Task API Routes
Provides task execution history and status queries for PyPI package monitoring pipeline
"""

from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from ..database import db_manager

# Task lists and summaries only show counts. Per-item results can reach ~600 KB per task
# (one SkillMonitor run: 588 KB), which made the Pipeline page download megabytes and
# time out through the tunnel; the detail endpoint still returns them.
_LIST_PROJECTION = {"metadata.skill_results": 0, "metadata.package_results": 0}

router = APIRouter(prefix="/api/pkgmonitor/tasks", tags=["PkgMonitor Tasks"])


@router.get("/dashboard/summary")
async def get_monitor_dashboard_summary():
    """Get PyGuard monitor dashboard summary (today, yesterday, this week)"""
    try:
        from datetime import timezone
        
        # Use naive datetime (no timezone) to match database format
        now = datetime.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        yesterday_start = today_start - timedelta(days=1)
        week_start = today_start - timedelta(days=7)
        
        # Convert to ISO format strings for comparison (timestamps are stored as strings without timezone)
        today_start_str = today_start.isoformat()
        yesterday_start_str = yesterday_start.isoformat()
        week_start_str = week_start.isoformat()
        
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        # Get today's tasks (timestamp is stored as string)
        cursor = pyguard_tasks_collection.find({
            "timestamp": {"$gte": today_start_str}
        }, _LIST_PROJECTION)
        today_tasks = await cursor.to_list(length=500)
        
        # Get yesterday's tasks
        cursor = pyguard_tasks_collection.find({
            "timestamp": {"$gte": yesterday_start_str, "$lt": today_start_str}
        }, _LIST_PROJECTION)
        yesterday_tasks = await cursor.to_list(length=500)
        
        # Get week's tasks
        cursor = pyguard_tasks_collection.find({
            "timestamp": {"$gte": week_start_str}
        }, _LIST_PROJECTION)
        week_tasks = await cursor.to_list(length=500)
        
        def calculate_summary(tasks):
            """Calculate statistics from release_monitor tasks"""
            total = len(tasks)
            completed = len([t for t in tasks if t.get('status') in ['success', 'completed']])
            failed = len([t for t in tasks if t.get('status') in ['failed', 'error']])
            running = len([t for t in tasks if t.get('status') == 'started'])
            
            # Sum total_packages from all tasks (includes all package statuses)
            total_packages = sum(t.get('metadata', {}).get('total_packages', 0) for t in tasks)
            success_packages = sum(t.get('metadata', {}).get('success_packages', 0) for t in tasks)
            
            # Count total malicious packages using pyguard tool statistics only
            # This represents the malicious packages detected by PyGuard tool
            total_malicious = 0
            for t in tasks:
                metadata = t.get('metadata', {})
                tool_statistics = metadata.get('tool_statistics', {})
                pyguard_stats = tool_statistics.get('pyguard', {})
                # Only count malicious packages detected by pyguard
                total_malicious += pyguard_stats.get('malicious_count', 0)
            
            return {
                "total_tasks": total,
                "completed_tasks": completed,
                "failed_tasks": failed,
                "running_tasks": running,
                "success_rate": round(completed / total * 100, 2) if total > 0 else 0,
                "total_packages": total_packages,
                "success_packages": success_packages,
                "package_success_rate": round(success_packages / total_packages * 100, 2) if total_packages > 0 else 0,
                "total_malicious_detected": total_malicious
            }
        
        return {
            "success": True,
            "data": {
                "today": calculate_summary(today_tasks),
                "yesterday": calculate_summary(yesterday_tasks),
                "week": calculate_summary(week_tasks),
                "current_running": len([t for t in today_tasks if t.get('status') == 'started']) > 0
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/latest")
async def get_latest_monitor_tasks(limit: int = Query(10, ge=1, le=100)):
    """Get recent PyGuard monitor task list"""
    try:
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        cursor = pyguard_tasks_collection.find(
            {}, _LIST_PROJECTION
        ).sort("metadata.start_time", -1).limit(limit)
        
        tasks = await cursor.to_list(length=500)
        
        # Convert MongoDB _id to string for JSON serialization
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
async def get_running_monitor_tasks():
    """Get currently running PyGuard monitor tasks"""
    try:
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        cursor = pyguard_tasks_collection.find({
            "status": "started"
        }, _LIST_PROJECTION).sort("metadata.start_time", -1)
        
        tasks = await cursor.to_list(length=500)
        
        # Convert MongoDB _id to string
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
async def get_monitor_task_detail(task_id: str):
    """Get detailed PyGuard monitor task information"""
    try:
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        task = await pyguard_tasks_collection.find_one({
            "metadata.task_id": task_id
        })
        
        if not task:
            raise HTTPException(status_code=404, detail=f"Task {task_id} not found")
        
        # Convert MongoDB _id to string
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


@router.get("/package-logs/{task_id}")
async def get_package_detection_logs(task_id: str):
    """Get individual package detection logs for a specific monitor task"""
    try:
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        # Find all release logs (individual package detections) for this task
        cursor = pyguard_tasks_collection.find({
            "task_type": "release",
            "metadata.end_time": {
                "$exists": True,
                "$ne": None
            }
        }).sort("metadata.start_time", -1)
        
        logs = await cursor.to_list(length=500)
        
        # Filter logs that belong to the time range of the task
        # (This is a simple implementation - you may want to add task_id reference in release logs)
        for log in logs:
            if '_id' in log:
                log['_id'] = str(log['_id'])
        
        return {
            "success": True,
            "data": logs,
            "count": len(logs)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics/tools")
async def get_tool_statistics(days: int = Query(7, ge=1, le=90)):
    """Get detection tool performance statistics"""
    try:
        now = datetime.now()
        start_date = now - timedelta(days=days)
        
        pyguard_tasks_collection = await db_manager.get_pyguard_tasks_collection()
        
        # metadata.start_time is stored as ISODate, so we can compare directly
        # No need to convert to string - MongoDB handles datetime object comparison
        cursor = pyguard_tasks_collection.find({
            "metadata.start_time": {"$gte": start_date}
        }, _LIST_PROJECTION)
        
        tasks = await cursor.to_list(length=1000)

        # Aggregate tool statistics
        tool_stats = {}
        
        for task in tasks:
            metadata = task.get('metadata', {})
            task_tool_stats = metadata.get('tool_statistics', {})
            
            for tool_name, stats in task_tool_stats.items():
                if tool_name not in tool_stats:
                    tool_stats[tool_name] = {
                        "malicious_count": 0,
                        "benign_count": 0,
                        "total_count": 0
                    }
                
                tool_stats[tool_name]["malicious_count"] += stats.get("malicious_count", 0)
                tool_stats[tool_name]["benign_count"] += stats.get("benign_count", 0)
                tool_stats[tool_name]["total_count"] = (
                    tool_stats[tool_name]["malicious_count"] + 
                    tool_stats[tool_name]["benign_count"]
                )
        
        return {
            "success": True,
            "data": tool_stats,
            "period_days": days
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

