"""Task/run logger for the vulnerability pipeline → `vuln_tasks` collection.

One document per collection run (OSV + Snyk), mirroring the intelliradar_tasks /
pyguard_tasks convention so the Backend task routes and the pipeline monitor can
surface it the same way.
"""

import os
import uuid
from datetime import datetime

from pymongo import MongoClient, ASCENDING, DESCENDING


class VulnTaskLogger:
    def __init__(self, connection_string: str = None):
        connection_string = connection_string or os.getenv(
            "MONGODB_URL", "mongodb://localhost:27017/")
        db_name = os.getenv("MONGO_DATABASE") or os.getenv("DATABASE_NAME") or "intelliradar"
        self.client = MongoClient(connection_string)
        self.db = self.client[db_name]
        self.tasks = self.db["vuln_tasks"]
        self._create_indexes()

    def _create_indexes(self):
        self.tasks.create_index([("task_id", ASCENDING)], unique=True)
        self.tasks.create_index([("start_time", DESCENDING)])
        self.tasks.create_index([("status", ASCENDING)])
        self.tasks.create_index([("task_type", ASCENDING)])

    def create_task(self, trigger_source: str = "cron") -> str:
        task_id = f"vuln_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        now = datetime.utcnow()
        self.tasks.insert_one({
            "task_id": task_id,
            "task_type": "vuln_collect",
            "trigger_source": trigger_source,
            "start_time": now,
            "end_time": None,
            "status": "running",
            "total_duration": 0,
            "osv": None,
            "snyk": None,
            "total_new_vulns": 0,
            "collection_size": 0,
            "errors": [],
            "created_at": now,
            "updated_at": now,
        })
        return task_id

    def set_osv_result(self, task_id: str, stats: dict, duration: float, error: str = None):
        by_eco = stats.get("by_ecosystem", []) if stats else []
        self.tasks.update_one({"task_id": task_id}, {"$set": {
            "osv": {
                "status": "failed" if error else "completed",
                "duration": round(duration, 1),
                "total_vulns": (stats or {}).get("total_vulns", 0),
                "by_ecosystem": by_eco,
                "error": error,
            },
            "updated_at": datetime.utcnow(),
        }})

    def set_snyk_result(self, task_id: str, stats: dict, duration: float, error: str = None):
        new_by_slug = (stats or {}).get("new_by_slug", {})
        by_slug = [{"slug": k, "new": v} for k, v in new_by_slug.items()]
        self.tasks.update_one({"task_id": task_id}, {"$set": {
            "snyk": {
                "status": "failed" if error else "completed",
                "duration": round(duration, 1),
                "total_new": sum(new_by_slug.values()) if new_by_slug else 0,
                "snyk_total": (stats or {}).get("snyk_total", 0),
                "by_slug": by_slug,
                "error": error,
            },
            "updated_at": datetime.utcnow(),
        }})

    def complete_task(self, task_id: str, collection_size: int, errors: list = None):
        doc = self.tasks.find_one({"task_id": task_id})
        start = doc.get("start_time") if doc else None
        now = datetime.utcnow()
        duration = (now - start).total_seconds() if start else 0
        osv_new = ((doc or {}).get("osv") or {}).get("total_vulns", 0)
        snyk_new = ((doc or {}).get("snyk") or {}).get("total_new", 0)
        errs = errors or []
        for part in ("osv", "snyk"):
            e = ((doc or {}).get(part) or {}).get("error")
            if e:
                errs.append({"source": part, "message": e})
        self.tasks.update_one({"task_id": task_id}, {"$set": {
            "end_time": now,
            "status": "failed" if errs else "completed",
            "total_duration": round(duration, 1),
            "total_new_vulns": snyk_new,   # OSV upserts all; Snyk tracks net-new
            "collection_size": collection_size,
            "errors": errs,
            "updated_at": now,
        }})

    def fail_task(self, task_id: str, message: str):
        now = datetime.utcnow()
        self.tasks.update_one({"task_id": task_id}, {"$set": {
            "end_time": now, "status": "failed",
            "errors": [{"source": "task", "message": str(message)}],
            "updated_at": now,
        }})
