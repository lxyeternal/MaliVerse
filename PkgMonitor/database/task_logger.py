from datetime import datetime
from typing import Dict, List, Optional
from .mongo_client import get_db_manager
import uuid


class PyGuardTaskLogger:

    def __init__(self, task_type: str = "pypi-release"):
        self.db_manager = get_db_manager()
        self.task_type = task_type  # pypi-release, pypi-update, npm-update

    def create_task(self, trigger_source: str = "cron") -> str:
        task_id = f"{self.task_type}_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

        metadata = {
            "task_id": task_id,
            "task_type": self.task_type,
            "trigger_source": trigger_source,
            "start_time": datetime.now(),
            "end_time": None,
            "workers": 1,
            "total_packages": 0,
            "success_packages": 0,
            "failed_packages": 0,
            "skipped_packages": 0,
            "total_duration": 0,
            "tool_statistics": {
                "bandit4mal": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "pypiwarehouse": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "ossgadget": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "guarddog": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "pyguard": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []}
            },
            "total_malicious_detected": 0,
            "malicious_packages": [],
            "package_results": [],
            "errors": []
        }
        
        self.db_manager.insert_task_log(
            task_type=self.task_type,
            status="started",
            message=f"Monitoring cycle started: {task_id}",
            metadata=metadata
        )
        
        print(f"Task created: {task_id}")
        return task_id
    
    def update_total_packages(self, task_id: str, total_count: int):
        from pymongo import ReturnDocument
        result = self.db_manager.tasks.find_one_and_update(
            {"metadata.task_id": task_id, "task_type": self.task_type},
            {"$set": {"metadata.total_packages": total_count}},
            return_document=ReturnDocument.AFTER
        )
    
    def add_package_result(self, task_id: str, package_name: str, version: str, 
                          status: str, download_link: str = None, 
                          detection_results: Dict = None, 
                          start_time: datetime = None,
                          end_time: datetime = None,
                          duration: float = 0,
                          error: str = None):
        package_result = {
            "package": package_name,
            "version": version,
            "status": status,
            "download_link": download_link,
            "start_time": start_time,
            "end_time": end_time,
            "duration": duration,
            "detection_results": detection_results or {},
            "error": error
        }
        
        # Cap the per-package log at the newest N entries. Unbounded $push let a
        # long/interrupted cycle grow one task doc past MongoDB's 16MB BSON limit
        # (observed 79MB) and then every later update on the doc failed. Counters
        # ($inc) stay exact; the list is a bounded recent-history sample.
        update_ops = {"$push": {"metadata.package_results": {
            "$each": [package_result], "$slice": -500}}}
        inc_ops = {}

        if status == "success":
            inc_ops["metadata.success_packages"] = 1
        elif status == "failed":
            inc_ops["metadata.failed_packages"] = 1
        elif status == "skipped":
            inc_ops["metadata.skipped_packages"] = 1

        if inc_ops:
            update_ops["$inc"] = inc_ops

        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": self.task_type},
            update_ops
        )

        if detection_results and status == "success":
            self._update_tool_statistics(task_id, package_name, version, detection_results)
    
    def _update_tool_statistics(self, task_id: str, package_name: str, version: str,
                               detection_results: Dict):
        """Record per-tool stats for one package as a SINGLE atomic update.

        The old implementation read the whole task doc, mutated tool_statistics
        in Python and $set the entire subtree back for EVERY package. With the
        unbounded benign/malicious package lists this made the doc grow without
        limit until updates hit MongoDB's 16MB BSON cap (a 79MB write was
        observed), and cost O(doc size) traffic per package.

        Now: counters are $inc'd (exact — each package is processed once per
        cycle) and the per-tool package lists are capped recent samples via
        $push/$slice. The dashboards read the counters, so their numbers are
        unchanged; only the (previously unbounded) lists are now bounded.
        """
        package_info = {"package": package_name, "version": version}
        inc_ops = {}
        push_ops = {}
        any_malicious = False

        for tool_name, result_code in detection_results.items():
            base = f"metadata.tool_statistics.{tool_name}"
            if result_code == 1:
                inc_ops[f"{base}.malicious_count"] = 1
                push_ops[f"{base}.malicious_packages"] = {
                    "$each": [package_info], "$slice": -1000}
                any_malicious = True
            elif result_code == 0:
                inc_ops[f"{base}.benign_count"] = 1
                push_ops[f"{base}.benign_packages"] = {
                    "$each": [package_info], "$slice": -100}

        if not inc_ops:
            return

        query = {"metadata.task_id": task_id, "task_type": self.task_type}

        if any_malicious:
            # cycle-level malicious list first, alone: $addToSet dedups the exact
            # {package, version} doc and modified_count tells us whether it was
            # genuinely new, which keeps total_malicious_detected exact and live.
            r = self.db_manager.tasks.update_one(
                query, {"$addToSet": {"metadata.malicious_packages": package_info}})
            if r.modified_count == 1:
                inc_ops["metadata.total_malicious_detected"] = 1

        self.db_manager.tasks.update_one(query, {"$inc": inc_ops, "$push": push_ops})
    
    def add_error(self, task_id: str, error_type: str, message: str, package_name: str = None):
        error_entry = {
            "error_type": error_type,
            "message": message,
            "package": package_name,
            "timestamp": datetime.now()
        }
        
        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": self.task_type},
            {"$push": {"metadata.errors": {"$each": [error_entry], "$slice": -200}}}
        )
    
    def complete_task(self, task_id: str, status: str = "completed"):
        task = self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": self.task_type})
        if task:
            metadata = task.get('metadata', {})
            end_time = datetime.now()
            duration = (end_time - metadata['start_time']).total_seconds()
            
            self.db_manager.tasks.update_one(
                {"metadata.task_id": task_id, "task_type": self.task_type},
                {
                    "$set": {
                        "status": "success" if status == "completed" else "error",
                        "metadata.end_time": end_time,
                        "metadata.total_duration": duration
                    }
                }
            )
            
            updated_task = self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": self.task_type})
            if updated_task:
                meta = updated_task.get('metadata', {})
                print(f"\n{'='*60}")
                print(f"Task completed: {task_id}")
                print(f"{'='*60}")
                print(f"Duration: {duration:.2f}s")
                print(f"Packages:")
                print(f"   - RSS found: {meta.get('total_packages', 0)}")
                print(f"   - Success: {meta.get('success_packages', 0)}")
                print(f"   - Skipped: {meta.get('skipped_packages', 0)}")
                print(f"   - Failed: {meta.get('failed_packages', 0)}")
                print(f"Detection:")
                print(f"   - Malicious: {meta.get('total_malicious_detected', 0)}")
                
                tool_stats = meta.get('tool_statistics', {})
                if any(ts.get('malicious_count', 0) > 0 for ts in tool_stats.values()):
                    print(f"Tool statistics:")
                    for tool_name, stats in tool_stats.items():
                        mal_count = stats.get('malicious_count', 0)
                        ben_count = stats.get('benign_count', 0)
                        if mal_count > 0 or ben_count > 0:
                            print(f"   - {tool_name}: malicious {mal_count} / benign {ben_count}")
                
                print(f"{'='*60}\n")
    
    def fail_task(self, task_id: str, error: str):
        self.add_error(task_id, "system", error)
        self.complete_task(task_id, status="failed")


    def get_task(self, task_id: str) -> Optional[Dict]:
        return self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": self.task_type}, {"_id": 0})


    def get_latest_tasks(self, limit: int = 20) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": self.task_type},
            {"_id": 0}
        ).sort("timestamp", DESCENDING).limit(limit))


    def get_running_tasks(self) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": self.task_type, "status": "started"},
            {"_id": 0}
        ).sort("timestamp", DESCENDING))

