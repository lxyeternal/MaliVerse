"""
Task logger for recording and tracking Pipeline execution.
Records task execution status during data collection for Backend API queries.
"""

import os
from datetime import datetime
from typing import Dict, List
from pymongo import MongoClient
import uuid


class TaskLogger:
    """Pipeline task execution logger"""
    
    def __init__(self, connection_string: str = None):
        if connection_string is None:
            connection_string = os.getenv('MONGODB_URL', 'mongodb://localhost:27017/')
        
        self.client = MongoClient(connection_string)
        self.db = self.client.intelliradar
        self.tasks = self.db.intelliradar_tasks
        self._create_indexes()
    
    def _create_indexes(self):
        self.tasks.create_index([("start_time", -1)])
        self.tasks.create_index([("status", 1)])
        self.tasks.create_index([("task_type", 1)])
        self.tasks.create_index([("task_id", 1)], unique=True)


    def create_task(self, task_type: str = "manual", trigger_source: str = "manual", 
                    sources: List[str] = None, workers: int = 3) -> str:
        """
        Create a new task record
        
        Args:
            task_type: Task type (scheduled/manual/full)
            trigger_source: Trigger source (cron/api/manual/cli)
            sources: List of sources to collect, None means all
            workers: Number of concurrent workers
            
        Returns:
            task_id: Task ID
        """
        task_id = f"task_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        
        task_doc = {
            "task_id": task_id,
            "task_type": task_type,
            "trigger_source": trigger_source,
            "start_time": datetime.now(),
            "end_time": None,
            "status": "running",
            "workers": workers,
            "sources_to_run": sources,
            "total_sources": 0,
            "success_sources": 0,
            "failed_sources": 0,
            "total_duration": 0,
            "source_results": [],
            "merger_result": None,
            "collector_result": None,
            "download_logs": [],
            "created_at": datetime.now(),
            "updated_at": datetime.now()
        }
        
        self.tasks.insert_one(task_doc)
        print(f"📝 Task log created: {task_id}")
        return task_id


    def update_crawler_results(self, task_id: str, results: List[Dict]):
        """
        Update crawler execution results
        
        Args:
            task_id: Task ID
            results: List of crawler execution results
        """
        source_results = []
        success_count = 0
        failed_count = 0
        
        for result in results:
            source_result = {
                "source": result.get('source', 'unknown'),
                "status": result.get('status', 'unknown'),
                "start_time": None,
                "end_time": None,
                "links_discovered": result.get('links_discovered', 0),
                "links_processed": result.get('links_processed', 0),
                "content_saved": result.get('content_saved', 0),
                "links_failed": result.get('links_failed', 0),
                "duration": result.get('duration', 0),
                "error": result.get('error', None),
                "pipeline_mode": result.get('pipeline_mode', True)
            }
            source_results.append(source_result)
            
            if result.get('status') == 'success':
                success_count += 1
            else:
                failed_count += 1
        
        self.tasks.update_one(
            {"task_id": task_id},
            {
                "$set": {
                    "source_results": source_results,
                    "total_sources": len(results),
                    "success_sources": success_count,
                    "failed_sources": failed_count,
                    "updated_at": datetime.now()
                }
            }
        )
        print(f"📝 Task {task_id} crawler results updated: {success_count}/{len(results)} success")


    def update_merger_result(self, task_id: str, merged_count: int, 
                            confidence_stats: Dict = None, error: str = None):
        """
        Update merger task result
        
        Args:
            task_id: Task ID
            merged_count: Number of merged intelligence packages
            confidence_stats: Confidence statistics
            error: Error message if any
        """
        merger_result = {
            "status": "success" if error is None else "failed",
            "merged_count": merged_count,
            "confidence_stats": confidence_stats or {},
            "error": error,
            "timestamp": datetime.now()
        }
        
        self.tasks.update_one(
            {"task_id": task_id},
            {
                "$set": {
                    "merger_result": merger_result,
                    "updated_at": datetime.now()
                }
            }
        )
        print(f"📝 Task {task_id} merger result updated: {merged_count} packages")


    def update_collector_result(self, task_id: str, stats: Dict, error: str = None):
        """
        Update source code collection result
        
        Args:
            task_id: Task ID
            stats: Collection statistics
            error: Error message if any
        """
        collector_result = {
            "status": "success" if error is None else "failed",
            "total_packages": stats.get('total_in_db', 0),
            "pypi_npm_count": stats.get('pypi_npm_count', 0),
            "already_collected": stats.get('already_collected', 0),
            "need_collect": stats.get('need_collect', 0),
            "collect_success": stats.get('collect_success', 0),
            "collect_failed": stats.get('collect_failed', 0),
            "other_managers": stats.get('other_managers', 0),
            "error": error,
            "timestamp": datetime.now()
        }
        
        self.tasks.update_one(
            {"task_id": task_id},
            {
                "$set": {
                    "collector_result": collector_result,
                    "updated_at": datetime.now()
                }
            }
        )
        
        success_count = stats.get('collect_success', 0)
        total_count = stats.get('need_collect', 0)
        print(f"📝 Task {task_id} collector result updated: {success_count}/{total_count} success")


    def add_download_log(self, task_id: str, package_manager: str, package_name: str, 
                        version: str, status: str, file_path: str = None, 
                        mirror: str = None, error: str = None):
        """
        Add a single package download log
        
        Args:
            task_id: Task ID
            package_manager: Package manager (pypi/npm)
            package_name: Package name
            version: Version number
            status: Download status (success/failed/skipped)
            file_path: Downloaded file path
            mirror: Mirror source used
            error: Error message if any
        """
        log_entry = {
            "package_manager": package_manager,
            "package_name": package_name,
            "version": version,
            "status": status,
            "file_path": file_path,
            "mirror": mirror,
            "error": error,
            "timestamp": datetime.now()
        }
        
        self.tasks.update_one(
            {"task_id": task_id},
            {
                "$push": {"download_logs": log_entry},
                "$set": {"updated_at": datetime.now()}
            }
        )


    def complete_task(self, task_id: str, status: str = "completed"):
        """
        Mark task as completed
        
        Args:
            task_id: Task ID
            status: Final status (completed/failed)
        """
        task = self.tasks.find_one({"task_id": task_id})
        if task:
            end_time = datetime.now()
            duration = (end_time - task['start_time']).total_seconds()
            
            self.tasks.update_one(
                {"task_id": task_id},
                {
                    "$set": {
                        "status": status,
                        "end_time": end_time,
                        "total_duration": duration,
                        "updated_at": end_time
                    }
                }
            )
            print(f"✅ Task {task_id} completed, duration {duration:.2f}s")


    def fail_task(self, task_id: str, error: str):
        """
        Mark task as failed
        
        Args:
            task_id: Task ID
            error: Error message
        """
        self.tasks.update_one(
            {"task_id": task_id},
            {
                "$set": {
                    "status": "failed",
                    "end_time": datetime.now(),
                    "error": error,
                    "updated_at": datetime.now()
                }
            }
        )
        print(f"❌ Task {task_id} failed: {error}")


    def close(self):
        """Close database connection"""
        if self.client:
            self.client.close()
