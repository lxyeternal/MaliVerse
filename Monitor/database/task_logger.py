from datetime import datetime
from typing import Dict, List, Optional
from .mongo_client import get_db_manager
import uuid


class PyGuardTaskLogger:

    def __init__(self):
        self.db_manager = get_db_manager()
    
    def create_task(self, task_type: str = "scheduled", trigger_source: str = "cron") -> str:
        task_id = f"pyguard_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        
        metadata = {
            "task_id": task_id,
            "task_type": task_type,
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
                "oss_detect_backdoor": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "yara": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "package_typosquatting": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "code_similarity": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []},
                "rag_llm": {"malicious_count": 0, "benign_count": 0, "malicious_packages": [], "benign_packages": []}
            },
            "total_malicious_detected": 0,
            "malicious_packages": [],
            "package_results": [],
            "errors": []
        }
        
        self.db_manager.insert_task_log(
            task_type="release_monitor",
            status="started",
            message=f"Monitoring cycle started: {task_id}",
            metadata=metadata
        )
        
        print(f"Task created: {task_id}")
        return task_id
    
    def update_total_packages(self, task_id: str, total_count: int):
        from pymongo import ReturnDocument
        result = self.db_manager.tasks.find_one_and_update(
            {"metadata.task_id": task_id, "task_type": "release_monitor"},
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
        
        update_ops = {"$push": {"metadata.package_results": package_result}}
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
            {"metadata.task_id": task_id, "task_type": "release_monitor"},
            update_ops
        )
        
        if detection_results and status == "success":
            self._update_tool_statistics(task_id, package_name, version, detection_results)
    
    def _update_tool_statistics(self, task_id: str, package_name: str, version: str, 
                               detection_results: Dict):
        task = self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": "release_monitor"})
        if not task:
            return
        
        metadata = task.get('metadata', {})
        tool_stats = metadata.get('tool_statistics', {})
        malicious_packages_set = set()
        package_info = {"package": package_name, "version": version}
        
        for tool_name, result_code in detection_results.items():
            if tool_name not in tool_stats:
                tool_stats[tool_name] = {
                    "malicious_count": 0,
                    "benign_count": 0,
                    "malicious_packages": [],
                    "benign_packages": []
                }
            
            if result_code == 1:
                if package_info not in tool_stats[tool_name]["malicious_packages"]:
                    tool_stats[tool_name]["malicious_packages"].append(package_info)
                    tool_stats[tool_name]["malicious_count"] = len(tool_stats[tool_name]["malicious_packages"])
                malicious_packages_set.add(f"{package_name}@{version}")
            elif result_code == 0:
                if package_info not in tool_stats[tool_name]["benign_packages"]:
                    tool_stats[tool_name]["benign_packages"].append(package_info)
                    tool_stats[tool_name]["benign_count"] = len(tool_stats[tool_name]["benign_packages"])
        
        current_malicious = metadata.get('malicious_packages', [])
        current_malicious_set = {f"{p['package']}@{p['version']}" for p in current_malicious}
        
        for pkg_ver in malicious_packages_set:
            if pkg_ver not in current_malicious_set:
                pkg_name, pkg_version = pkg_ver.split('@')
                current_malicious.append({"package": pkg_name, "version": pkg_version})
        
        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": "release_monitor"},
            {
                "$set": {
                    "metadata.tool_statistics": tool_stats,
                    "metadata.malicious_packages": current_malicious,
                    "metadata.total_malicious_detected": len(current_malicious)
                }
            }
        )
    
    def add_error(self, task_id: str, error_type: str, message: str, package_name: str = None):
        error_entry = {
            "error_type": error_type,
            "message": message,
            "package": package_name,
            "timestamp": datetime.now()
        }
        
        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": "release_monitor"},
            {"$push": {"metadata.errors": error_entry}}
        )
    
    def complete_task(self, task_id: str, status: str = "completed"):
        task = self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": "release_monitor"})
        if task:
            metadata = task.get('metadata', {})
            end_time = datetime.now()
            duration = (end_time - metadata['start_time']).total_seconds()
            
            self.db_manager.tasks.update_one(
                {"metadata.task_id": task_id, "task_type": "release_monitor"},
                {
                    "$set": {
                        "status": "success" if status == "completed" else "error",
                        "metadata.end_time": end_time,
                        "metadata.total_duration": duration
                    }
                }
            )
            
            updated_task = self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": "release_monitor"})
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
        return self.db_manager.tasks.find_one({"metadata.task_id": task_id, "task_type": "release_monitor"}, {"_id": 0})


    def get_latest_tasks(self, limit: int = 20) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": "release_monitor"},
            {"_id": 0}
        ).sort("timestamp", DESCENDING).limit(limit))


    def get_running_tasks(self) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": "release_monitor", "status": "started"},
            {"_id": 0}
        ).sort("timestamp", DESCENDING))

