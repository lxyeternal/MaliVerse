from pymongo import MongoClient, ASCENDING, DESCENDING
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
import hashlib


class SkillGuardDBManager:

    def __init__(self, connection_string=None, database=None):
        import os
        if connection_string is None:
            connection_string = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
        if database is None:
            database = os.getenv("MONGO_DATABASE", "intelliradar")

        self.client = MongoClient(connection_string)
        self.db = self.client[database]

        self.threats = self.db['skillguard_threats']
        self.details = self.db['skillguard_details']
        self.tasks = self.db['skillguard_tasks']
        # Where a skill is listed besides the row we hold (mirrors on other registries)
        self.listings = self.db['skill_listings']
        # Per-source collection state (e.g. the ETag of a repo tarball)
        self.source_state = self.db['skill_source_state']

        self._create_indexes()

    def _create_indexes(self):
        """Create indexes for all collections (idempotent)"""
        # Threats collection indexes
        self.threats.create_index([("sg_id", ASCENDING)], unique=True)
        self.threats.create_index([("id", ASCENDING), ("updated_at_version", ASCENDING)], unique=True)
        self.threats.create_index([("id", ASCENDING)])
        self.threats.create_index([("name", ASCENDING)])
        self.threats.create_index([("author", ASCENDING)])
        self.threats.create_index([("detection_flag", ASCENDING)])
        self.threats.create_index([("risk_score", DESCENDING)])
        self.threats.create_index([("discovered_at", DESCENDING)])
        self.threats.create_index([("download_status", ASCENDING)])
        self.threats.create_index([("detection_status", ASCENDING)])
        self.threats.create_index([("platform", ASCENDING)])
        self.threats.create_index([("category", ASCENDING)])
        # Detection pipeline claim: pending + downloaded, newest first (detect_worker.py)
        self.threats.create_index(
            [("detection_status", ASCENDING), ("download_status", ASCENDING), ("_id", DESCENDING)],
            name="detect_claim",
        )

        # Details collection indexes
        self.details.create_index([("sg_id", ASCENDING)])
        self.details.create_index([("id", ASCENDING), ("updated_at_version", ASCENDING)])
        self.details.create_index([("tool_name", ASCENDING)])
        self.details.create_index([("result", ASCENDING)])
        self.details.create_index([("detection_time", DESCENDING)])

        # Tasks collection indexes
        self.tasks.create_index([("task_type", ASCENDING)])
        self.tasks.create_index([("status", ASCENDING)])
        self.tasks.create_index([("timestamp", DESCENDING)])
        self.tasks.create_index([("metadata.task_id", ASCENDING)])

        self.listings.create_index([("canonical_id", ASCENDING)])

    # ==================== ID Generation ====================

    def _generate_sg_id(self, skill_id: str, updated_at_version=None) -> str:
        """
        Generate unique SG ID for a skill version.
        Format: SG-{YYYYMMDD}-{md5(skill_id:version)[:8]}

        The version MUST be part of the hash: hashing skill_id alone made two
        versions of the same skill released on the same UTC day collide on the
        unique sg_id index, silently dropping the second version.
        """
        date_str = datetime.utcnow().strftime("%Y%m%d")
        hash_input = f"{skill_id}:{self._norm_ver(updated_at_version)}"
        hash_part = hashlib.md5(hash_input.encode()).hexdigest()[:8]
        return f"SG-{date_str}-{hash_part}"

    # ==================== Threats Collection Methods ====================

    @staticmethod
    def _norm_ver(v):
        """Normalize the dedup-key version to a string.

        `updated_at_version` is an opaque equality-only key holding heterogeneous
        values across platforms (SkillsMP unix timestamps, ClawHub semver like
        "1.0.0"). It is stored as STRING everywhere; numeric inputs are coerced via
        str(int(x)) so they match the DB's $toString form exactly. None passes through.
        """
        if v is None:
            return None
        if isinstance(v, str):
            return v
        if isinstance(v, bool):  # guard: bool is an int subclass
            return str(v)
        if isinstance(v, int):
            return str(v)
        try:
            return str(int(v))  # float/Decimal timestamp -> integer string
        except (TypeError, ValueError):
            return str(v)

    def find_existing(self, skill_id: str, updated_at_version) -> Optional[Dict]:
        """Check if a skill version already exists (for dedup)"""
        return self.threats.find_one(
            {"id": skill_id, "updated_at_version": self._norm_ver(updated_at_version)},
            {"_id": 0}
        )

    def insert_threat(self, skill_data: Dict) -> Tuple[str, str]:
        """
        Insert a new skill version record into threats collection.

        Args:
            skill_data: Dict containing all API fields plus download/detection info

        Returns:
            Tuple of (sg_id, document_id)
        """
        skill_id = skill_data["id"]
        sg_id = self._generate_sg_id(skill_id, skill_data.get("updatedAt"))
        now = datetime.utcnow().isoformat()

        doc = {
            # Identifiers
            "sg_id": sg_id,
            "id": skill_id,
            "updated_at_version": self._norm_ver(skill_data["updatedAt"]),

            # Basic info from API
            "name": skill_data.get("name", ""),
            "author": skill_data.get("author", ""),
            "author_avatar": skill_data.get("authorAvatar", ""),
            "description": skill_data.get("description", ""),
            "github_url": skill_data.get("githubUrl", ""),
            "path": skill_data.get("path", ""),
            "branch": skill_data.get("branch", "main"),
            "stars": skill_data.get("stars", 0),
            "forks": skill_data.get("forks", 0),

            # Source info
            "platform": skill_data.get("platform", "SkillsMP"),
            "category": skill_data.get("category", ""),

            # Download info
            "download_status": "pending",
            "local_path": "",
            "host_path": "",
            "file_count": 0,
            "total_size": 0,
            "download_error": None,
            "downloaded_at": None,

            # Detection info (placeholder)
            "detection_status": "pending",
            "detection_flag": None,
            "detection_results": {},
            "malicious_tool_count": 0,
            "benign_tool_count": 0,
            "timeout_tool_count": 0,
            "error_tool_count": 0,
            "total_tool_count": 0,
            "risk_score": 0,
            "execution_times": {},
            "detected_at": None,

            # Timestamps
            "discovered_at": now,
            "created_at": now,
            "updated_at": now,
        }

        result = self.threats.insert_one(doc)
        return sg_id, str(result.inserted_id)

    def fail_stale_downloads(self, max_age_min: int) -> int:
        """Mark downloads that recorded no result for ``max_age_min`` as failed.

        A row is set to ``downloading`` right before its download starts and gets its
        result when the download ends. One still ``downloading`` long after any
        download would have ended was cut off (restart, crash, database outage)
        and would otherwise read "downloading" for ever.
        """
        now = datetime.utcnow()
        cutoff = (now - timedelta(minutes=max_age_min)).isoformat()
        res = self.threats.update_many(
            {"download_status": "downloading", "updated_at": {"$lt": cutoff}},
            {"$set": {"download_status": "failed",
                      "download_error": "interrupted (no result recorded)",
                      "updated_at": now.isoformat()}},
            hint=[("download_status", ASCENDING)],
        )
        return res.modified_count

    def update_threat(self, sg_id: str, update_fields: Dict) -> bool:
        """
        Update a threat record by sg_id.

        Args:
            sg_id: The SG ID of the record
            update_fields: Dict of fields to update

        Returns:
            True if updated successfully
        """
        update_fields["updated_at"] = datetime.utcnow().isoformat()
        # ClawHub overwrites updated_at_version with its semver here — keep it string.
        if "updated_at_version" in update_fields:
            update_fields["updated_at_version"] = self._norm_ver(update_fields["updated_at_version"])
        result = self.threats.update_one(
            {"sg_id": sg_id},
            {"$set": update_fields}
        )
        return result.modified_count > 0

    def get_threat(self, sg_id: str) -> Optional[Dict]:
        """Get a single threat record by sg_id"""
        return self.threats.find_one({"sg_id": sg_id}, {"_id": 0})

    def get_threat_by_skill(self, skill_id: str, updated_at_version) -> Optional[Dict]:
        """Get a threat record by skill id and version"""
        return self.threats.find_one(
            {"id": skill_id, "updated_at_version": self._norm_ver(updated_at_version)},
            {"_id": 0}
        )

    def get_skill_versions(self, skill_id: str) -> List[Dict]:
        """Get all versions of a skill"""
        return list(self.threats.find(
            {"id": skill_id},
            {"_id": 0}
        ).sort("updated_at_version", DESCENDING))

    # ==================== Details Collection Methods ====================

    def insert_detail(self, sg_id: str, skill_id: str, updated_at_version: int,
                      tool_name: str, result: int, report: str,
                      execution_time: float = 0.0) -> str:
        """
        Insert a detection detail record for a specific tool.

        Args:
            sg_id: Links to threats table
            skill_id: Skill ID
            updated_at_version: Version (updatedAt)
            tool_name: Detection tool name
            result: 0=clean, 1=malicious, 2=timeout, 3=error
            report: Full tool output
            execution_time: Seconds

        Returns:
            Inserted document ID
        """
        now = datetime.utcnow().isoformat()
        doc = {
            "sg_id": sg_id,
            "id": skill_id,
            "updated_at_version": self._norm_ver(updated_at_version),
            "tool_name": tool_name,
            "result": result,
            "report": report,
            "execution_time": execution_time,
            "detection_time": now,
            "created_at": now,
            # Verification fields
            "verification_status": "pending",
            "verified_by": None,
            "verified_at": None,
            "verification_note": "",
            "actual_label": None,
        }
        result_obj = self.details.insert_one(doc)
        return str(result_obj.inserted_id)

    def get_details_by_sg_id(self, sg_id: str) -> List[Dict]:
        """Get all detection details for a skill version"""
        return list(self.details.find(
            {"sg_id": sg_id},
            {"_id": 0}
        ).sort("detection_time", ASCENDING))

    # ==================== Statistics ====================

    def get_statistics(self) -> Dict[str, Any]:
        """Get overall SkillGuard statistics"""
        return {
            "total_skills": self.threats.count_documents({}),
            "malicious_skills": self.threats.count_documents({"detection_flag": "malicious"}),
            "benign_skills": self.threats.count_documents({"detection_flag": "benign"}),
            "timeout_skills": self.threats.count_documents({"detection_flag": "timeout"}),
            "error_skills": self.threats.count_documents({"detection_flag": "error"}),
            "pending_skills": self.threats.count_documents({"detection_status": "pending"}),
            "total_detections": self.details.count_documents({}),
            "total_tasks": self.tasks.count_documents({}),
        }

    def get_packages_by_flag(self, detection_flag: str, limit: int = 100,
                             skip: int = 0) -> List[Dict]:
        """Get skills filtered by detection flag"""
        return list(self.threats.find(
            {"detection_flag": detection_flag},
            {"_id": 0}
        ).sort("discovered_at", DESCENDING).skip(skip).limit(limit))

    def close(self):
        """Close database connection"""
        self.client.close()


# Singleton instance
_db_manager = None


def get_db_manager() -> SkillGuardDBManager:
    """Get or create singleton database manager instance"""
    global _db_manager
    if _db_manager is None:
        _db_manager = SkillGuardDBManager()
    return _db_manager
