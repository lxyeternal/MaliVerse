from datetime import datetime
from typing import Dict, List, Optional
from .mongo_client import get_db_manager
import uuid


class SkillGuardTaskLogger:

    def __init__(self):
        self.db_manager = get_db_manager()

    def create_task(self, task_type: str = "scan", trigger_source: str = "cron") -> str:
        task_id = f"skillguard_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

        metadata = {
            "task_id": task_id,
            "task_type": task_type,
            "trigger_source": trigger_source,
            "start_time": datetime.now(),
            "end_time": None,
            "workers": 1,
            "total_duration": 0,
            # Scan stats
            "api_pages_scanned": 0,
            "total_skills": 0,
            "success_skills": 0,
            "failed_skills": 0,
            "skipped_skills": 0,
            # Detection stats
            "total_malicious_detected": 0,
            "malicious_skills": [],
            "tool_statistics": {},
            # Results
            "skill_results": [],
            "errors": [],
        }

        self.db_manager.tasks.insert_one({
            "task_type": "skill_monitor",
            "status": "running",
            "message": f"Monitoring cycle started: {task_id}",
            "timestamp": datetime.utcnow().isoformat(),
            "metadata": metadata,
        })

        print(f"Task created: {task_id}")
        return task_id

    def update_total_skills(self, task_id: str, total_count: int):
        self.db_manager.tasks.find_one_and_update(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {"$set": {"metadata.total_skills": total_count}}
        )

    def update_pages_scanned(self, task_id: str, pages: int):
        self.db_manager.tasks.find_one_and_update(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {"$set": {"metadata.api_pages_scanned": pages}}
        )

    def add_skill_result(self, task_id: str, skill_id: str, name: str,
                         version: int, status: str,
                         github_url: str = None,
                         detection_results: Dict = None,
                         start_time: datetime = None,
                         end_time: datetime = None,
                         duration: float = 0,
                         error: str = None):
        skill_result = {
            "skill_id": skill_id,
            "name": name,
            "version": version,
            "status": status,
            "github_url": github_url,
            "start_time": start_time,
            "end_time": end_time,
            "duration": duration,
            "detection_results": detection_results or {},
            "error": error,
        }

        update_ops = {"$push": {"metadata.skill_results": skill_result}}
        inc_ops = {}

        if status == "success":
            inc_ops["metadata.success_skills"] = 1
        elif status == "failed":
            inc_ops["metadata.failed_skills"] = 1
        elif status == "skipped":
            inc_ops["metadata.skipped_skills"] = 1

        if inc_ops:
            update_ops["$inc"] = inc_ops

        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            update_ops
        )

        # Update tool statistics if detection was successful
        if detection_results and status == "success":
            self._update_tool_statistics(task_id, skill_id, name, version, detection_results)

    def _update_tool_statistics(self, task_id: str, skill_id: str, name: str,
                                version: int, detection_results: Dict):
        task = self.db_manager.tasks.find_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"}
        )
        if not task:
            return

        metadata = task.get('metadata', {})
        tool_stats = metadata.get('tool_statistics', {})
        skill_info = {"skill_id": skill_id, "name": name, "version": version}

        malicious_set = set()

        for tool_name, result_code in detection_results.items():
            if tool_name not in tool_stats:
                tool_stats[tool_name] = {
                    "malicious_count": 0,
                    "benign_count": 0,
                    "malicious_skills": [],
                    "benign_skills": [],
                }

            if result_code == 1:
                if skill_info not in tool_stats[tool_name]["malicious_skills"]:
                    tool_stats[tool_name]["malicious_skills"].append(skill_info)
                    tool_stats[tool_name]["malicious_count"] = len(tool_stats[tool_name]["malicious_skills"])
                malicious_set.add(skill_id)
            elif result_code == 0:
                if skill_info not in tool_stats[tool_name]["benign_skills"]:
                    tool_stats[tool_name]["benign_skills"].append(skill_info)
                    tool_stats[tool_name]["benign_count"] = len(tool_stats[tool_name]["benign_skills"])

        current_malicious = metadata.get('malicious_skills', [])
        current_ids = {s['skill_id'] for s in current_malicious}

        for sid in malicious_set:
            if sid not in current_ids:
                current_malicious.append({"skill_id": sid, "name": name, "version": version})

        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {
                "$set": {
                    "metadata.tool_statistics": tool_stats,
                    "metadata.malicious_skills": current_malicious,
                    "metadata.total_malicious_detected": len(current_malicious),
                }
            }
        )

    def add_error(self, task_id: str, error_type: str, message: str, skill_id: str = None):
        error_entry = {
            "error_type": error_type,
            "message": message,
            "skill_id": skill_id,
            "timestamp": datetime.now(),
        }
        self.db_manager.tasks.update_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {"$push": {"metadata.errors": error_entry}}
        )

    def complete_task(self, task_id: str, status: str = "completed"):
        task = self.db_manager.tasks.find_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"}
        )
        if task:
            metadata = task.get('metadata', {})
            end_time = datetime.now()
            duration = (end_time - metadata['start_time']).total_seconds()

            self.db_manager.tasks.update_one(
                {"metadata.task_id": task_id, "task_type": "skill_monitor"},
                {
                    "$set": {
                        "status": status,
                        "metadata.end_time": end_time,
                        "metadata.total_duration": duration,
                    }
                }
            )

            updated_task = self.db_manager.tasks.find_one(
                {"metadata.task_id": task_id, "task_type": "skill_monitor"}
            )
            if updated_task:
                meta = updated_task.get('metadata', {})
                print(f"\n{'=' * 60}")
                print(f"Task completed: {task_id}")
                print(f"{'=' * 60}")
                print(f"Duration: {duration:.2f}s")
                print(f"API pages scanned: {meta.get('api_pages_scanned', 0)}")
                print(f"Skills:")
                print(f"   - Total found: {meta.get('total_skills', 0)}")
                print(f"   - Success: {meta.get('success_skills', 0)}")
                print(f"   - Skipped: {meta.get('skipped_skills', 0)}")
                print(f"   - Failed: {meta.get('failed_skills', 0)}")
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

                print(f"{'=' * 60}\n")

    def fail_task(self, task_id: str, error: str):
        self.add_error(task_id, "system", error)
        self.complete_task(task_id, status="failed")

    def update_fetch_result(self, task_id: str, pages_scanned: int,
                            total_skills: int):
        """Update API fetch phase results"""
        self.db_manager.tasks.find_one_and_update(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {"$set": {
                "metadata.api_pages_scanned": pages_scanned,
                "metadata.total_skills": total_skills,
            }}
        )

    def get_task(self, task_id: str) -> Optional[Dict]:
        return self.db_manager.tasks.find_one(
            {"metadata.task_id": task_id, "task_type": "skill_monitor"},
            {"_id": 0}
        )

    def get_latest_tasks(self, limit: int = 20) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": "skill_monitor"},
            {"_id": 0}
        ).sort("timestamp", DESCENDING).limit(limit))

    def get_running_tasks(self) -> List[Dict]:
        from pymongo import DESCENDING
        return list(self.db_manager.tasks.find(
            {"task_type": "skill_monitor", "status": "running"},
            {"_id": 0}
        ).sort("timestamp", DESCENDING))
