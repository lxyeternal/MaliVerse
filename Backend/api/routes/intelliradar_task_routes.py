"""
IntelliRadar Task Monitoring API
Provides task execution history, status queries for frontend visualization
"""

from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from ..database import db_manager

router = APIRouter(prefix="/api/intelliradar/tasks", tags=["IntelliRadar Tasks"])


@router.get("/dashboard/summary")
async def get_dashboard_summary():
    """Get dashboard summary (today, yesterday, this week)"""
    try:
        now = datetime.now()
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        yesterday_start = today_start - timedelta(days=1)
        week_start = today_start - timedelta(days=7)
        
        collection = await db_manager.get_tasks_collection()
        
        cursor = collection.find({"start_time": {"$gte": today_start}})
        today_tasks = await cursor.to_list(length=None)
        
        cursor = collection.find({"start_time": {"$gte": yesterday_start, "$lt": today_start}})
        yesterday_tasks = await cursor.to_list(length=None)
        
        cursor = collection.find({"start_time": {"$gte": week_start}})
        week_tasks = await cursor.to_list(length=None)
        
        def get_task_timestamp(task):
            return (
                task.get('end_time') or
                task.get('start_time') or
                datetime.min
            )
        
        def calculate_summary(tasks):
            total = len(tasks)
            completed = len([t for t in tasks if t['status'] == 'completed'])
            failed = len([t for t in tasks if t['status'] == 'failed'])
            running = len([t for t in tasks if t['status'] == 'running'])
            
            latest_task = max(tasks, key=get_task_timestamp) if tasks else None
            
            if latest_task:
                total_sources = latest_task.get('total_sources', 0)
                success_sources = latest_task.get('success_sources', 0)
                total_intelligence = latest_task.get('merger_result', {}).get('merged_count', 0)
            else:
                total_sources = 0
                success_sources = 0
                total_intelligence = 0
            
            total_links = 0
            total_content = 0
            for task in tasks:
                for sr in task.get('source_results', []):
                    total_links += sr.get('links_discovered', 0)
                    total_content += sr.get('content_saved', 0)
            
            completed_tasks = [t for t in tasks if t['status'] == 'completed']
            last_completed = None
            if completed_tasks:
                last_completed = max(completed_tasks, key=lambda x: x.get('end_time', x['start_time']))
            
            return {
                "total_tasks": total,
                "completed_tasks": completed,
                "failed_tasks": failed,
                "running_tasks": running,
                "success_rate": round(completed / total * 100, 2) if total > 0 else 0,
                "total_sources": total_sources,
                "success_sources": success_sources,
                "source_success_rate": round(success_sources / total_sources * 100, 2) if total_sources > 0 else 0,
                "total_intelligence": total_intelligence,
                "total_links": total_links,
                "total_content": total_content,
                "last_completed_task": {
                    "task_id": last_completed.get('task_id'),
                    "end_time": last_completed.get('end_time').isoformat() if last_completed.get('end_time') else None,
                    "duration": last_completed.get('total_duration', 0)
                } if last_completed else None
            }
        
        return {
            "success": True,
            "data": {
                "today": calculate_summary(today_tasks),
                "yesterday": calculate_summary(yesterday_tasks),
                "week": calculate_summary(week_tasks),
                "current_running": len([t for t in today_tasks if t['status'] == 'running']) > 0
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/latest")
async def get_latest_tasks(limit: int = Query(10, ge=1, le=100)):
    """Get recent task list"""
    try:
        tasks = await db_manager.get_latest_tasks(limit=limit)
        return {
            "success": True,
            "data": tasks,
            "count": len(tasks)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/running/current")
async def get_running_tasks():
    """Get currently running tasks"""
    try:
        tasks = await db_manager.get_running_tasks()
        return {
            "success": True,
            "data": tasks,
            "count": len(tasks),
            "has_running": len(tasks) > 0
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics/sources")
async def get_source_performance(days: int = Query(30, ge=1, le=90)):
    """Get performance statistics for each source"""
    try:
        performance = await db_manager.get_source_performance(days=days)
        return {
            "success": True,
            "data": performance,
            "count": len(performance)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{task_id}")
async def get_task_detail(task_id: str):
    """Get detailed task information"""
    try:
        task = await db_manager.get_task(task_id)
        if not task:
            raise HTTPException(status_code=404, detail=f"Task {task_id} not found")
        
        return {
            "success": True,
            "data": task
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/by-date/{date}")
async def get_tasks_by_date(date: str):
    """Get all tasks for specific date (YYYY-MM-DD format)"""
    try:
        try:
            datetime.strptime(date, '%Y-%m-%d')
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD")
        
        tasks = await db_manager.get_tasks_by_date(date)
        return {
            "success": True,
            "date": date,
            "data": tasks,
            "count": len(tasks)
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics/overview")
async def get_task_statistics(days: int = Query(7, ge=1, le=90)):
    """Get task statistics for recent days"""
    try:
        stats = await db_manager.get_task_statistics(days=days)
        return {
            "success": True,
            "data": stats
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
