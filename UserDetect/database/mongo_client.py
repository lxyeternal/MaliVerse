"""
MongoDB Client for UserDetect Service
Handles userdetect_uploads and userdetect_details collections
"""

from pymongo import MongoClient, ASCENDING, DESCENDING
from datetime import datetime
from typing import Dict, List, Optional, Any, Tuple
import hashlib
import os


class UserDetectDBManager:
    """Database manager for UserDetect service"""

    def __init__(self, connection_string: str = None, database: str = None):
        if connection_string is None:
            connection_string = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
        if database is None:
            database = os.getenv("MONGO_DATABASE", "intelliradar")

        self.client = MongoClient(connection_string)
        self.db = self.client[database]

        self.uploads = self.db['userdetect_uploads']
        self.details = self.db['userdetect_details']

        self._create_indexes()

    def _create_indexes(self):
        """Create indexes for all collections"""
        # userdetect_uploads collection indexes
        self.uploads.create_index([("upload_id", ASCENDING)], unique=True)
        self.uploads.create_index([("user_id", ASCENDING), ("uploaded_at", DESCENDING)])
        self.uploads.create_index([("file_hash", ASCENDING)])
        self.uploads.create_index([("status", ASCENDING)])
        self.uploads.create_index([("package_name", ASCENDING), ("package_version", ASCENDING)])

        # userdetect_details collection indexes
        self.details.create_index([("upload_id", ASCENDING)])
        self.details.create_index([("file_hash", ASCENDING)])
        self.details.create_index([("tool_name", ASCENDING)])

    # ==================== ID Generation ====================

    def generate_upload_id(self, file_hash: str, package_manager: str = "pypi") -> str:
        """
        Generate unique upload ID
        Format: UD-{YYYYMMDD}-{pm}-{hash8}
        """
        date_str = datetime.utcnow().strftime("%Y%m%d")
        hash_part = file_hash[:8]
        pm = package_manager.lower()[:5]
        return f"UD-{date_str}-{pm}-{hash_part}"

    # ==================== Hash Duplicate Check ====================

    def find_by_hash(self, file_hash: str, package_manager: str = None) -> Optional[Dict]:
        """
        Find existing upload by file hash (deduplication within same package manager)
        Returns the original upload record if exists
        """
        query = {
            "file_hash": file_hash,
            "is_duplicate": {"$ne": True},  # Find the original, not duplicates
            "status": "completed"  # Only completed detections
        }
        # Only deduplicate within the same package manager (pypi vs npm use different tools)
        if package_manager:
            query["package_manager"] = package_manager
        return self.uploads.find_one(query, {"_id": 0})

    def find_completed_by_hash(self, file_hash: str, package_manager: str = None) -> Optional[Dict]:
        """Find any completed upload with same hash and package manager"""
        query = {
            "file_hash": file_hash,
            "status": "completed"
        }
        # Only deduplicate within the same package manager (pypi vs npm use different tools)
        if package_manager:
            query["package_manager"] = package_manager
        return self.uploads.find_one(query, {"_id": 0})

    # ==================== Upload Record Operations ====================

    def create_upload(
        self,
        upload_id: str,
        user_id: str,
        username: str,
        original_filename: str,
        file_type: str,
        file_size: int,
        file_hash: str,
        package_name: str,
        package_version: str,
        package_manager: str,
        compressed_path: str,
        unzip_path: str,
        is_duplicate: bool = False,
        original_upload_id: str = None
    ) -> str:
        """Create a new upload record"""
        now = datetime.utcnow()
        doc = {
            "upload_id": upload_id,
            "user_id": user_id,
            "username": username,
            "original_filename": original_filename,
            "file_type": file_type,
            "file_size": file_size,
            "file_hash": file_hash,
            "package_name": package_name,
            "package_version": package_version,
            "package_manager": package_manager,
            "compressed_path": compressed_path,
            "unzip_path": unzip_path,
            "status": "completed" if is_duplicate else "pending",
            "detection_flag": None,
            "detection_results": {},
            "risk_score": 0,
            "malicious_tool_count": 0,
            "benign_tool_count": 0,
            "timeout_tool_count": 0,
            "error_tool_count": 0,
            "total_tool_count": 0,
            "is_duplicate": is_duplicate,
            "original_upload_id": original_upload_id,
            "uploaded_at": now,
            "completed_at": now if is_duplicate else None,
            "created_at": now,
            "updated_at": now
        }

        result = self.uploads.insert_one(doc)
        return str(result.inserted_id)

    def update_upload_status(
        self,
        upload_id: str,
        status: str,
        detection_flag: str = None,
        detection_results: Dict[str, int] = None,
        risk_score: int = None,
        malicious_tool_count: int = None,
        benign_tool_count: int = None,
        timeout_tool_count: int = None,
        error_tool_count: int = None,
        total_tool_count: int = None
    ):
        """Update upload status and detection results"""
        update_doc = {
            "status": status,
            "updated_at": datetime.utcnow()
        }

        if detection_flag is not None:
            update_doc["detection_flag"] = detection_flag
        if detection_results is not None:
            update_doc["detection_results"] = detection_results
        if risk_score is not None:
            update_doc["risk_score"] = risk_score
        if malicious_tool_count is not None:
            update_doc["malicious_tool_count"] = malicious_tool_count
        if benign_tool_count is not None:
            update_doc["benign_tool_count"] = benign_tool_count
        if timeout_tool_count is not None:
            update_doc["timeout_tool_count"] = timeout_tool_count
        if error_tool_count is not None:
            update_doc["error_tool_count"] = error_tool_count
        if total_tool_count is not None:
            update_doc["total_tool_count"] = total_tool_count

        if status == "completed":
            update_doc["completed_at"] = datetime.utcnow()

        self.uploads.update_one(
            {"upload_id": upload_id},
            {"$set": update_doc}
        )

    def get_upload(self, upload_id: str) -> Optional[Dict]:
        """Get upload record by upload_id"""
        return self.uploads.find_one(
            {"upload_id": upload_id},
            {"_id": 0}
        )

    def get_user_uploads(
        self,
        user_id: str,
        skip: int = 0,
        limit: int = 20,
        status: str = None
    ) -> Tuple[List[Dict], int]:
        """Get uploads for a specific user with pagination"""
        query = {"user_id": user_id}
        if status:
            query["status"] = status

        total = self.uploads.count_documents(query)
        cursor = self.uploads.find(
            query,
            {"_id": 0}
        ).sort("uploaded_at", DESCENDING).skip(skip).limit(limit)

        return list(cursor), total

    def delete_upload(self, upload_id: str, user_id: str) -> bool:
        """Delete upload record (only if belongs to user)"""
        result = self.uploads.delete_one({
            "upload_id": upload_id,
            "user_id": user_id
        })
        # Also delete related detection details
        self.details.delete_many({"upload_id": upload_id})
        return result.deleted_count > 0

    # ==================== Detection Details Operations ====================

    def insert_detection_detail(
        self,
        upload_id: str,
        file_hash: str,
        tool_name: str,
        result: int,
        report: str,
        execution_time: float
    ) -> str:
        """Insert detection detail for a tool"""
        doc = {
            "upload_id": upload_id,
            "file_hash": file_hash,
            "tool_name": tool_name,
            "result": result,
            "report": report,
            "execution_time": execution_time,
            "detection_time": datetime.utcnow().isoformat(),
            "created_at": datetime.utcnow()
        }

        result_obj = self.details.insert_one(doc)
        return str(result_obj.inserted_id)

    def get_detection_details(self, upload_id: str) -> List[Dict]:
        """Get all detection details for an upload"""
        # First get the upload to check if it's a duplicate
        upload = self.get_upload(upload_id)
        if not upload:
            return []

        # If it's a duplicate, get details from original upload
        if upload.get("is_duplicate") and upload.get("original_upload_id"):
            query_id = upload["original_upload_id"]
        else:
            query_id = upload_id

        return list(self.details.find(
            {"upload_id": query_id},
            {"_id": 0}
        ).sort("tool_name", ASCENDING))

    def get_details_by_hash(self, file_hash: str) -> List[Dict]:
        """Get detection details by file hash"""
        return list(self.details.find(
            {"file_hash": file_hash},
            {"_id": 0}
        ).sort("tool_name", ASCENDING))

    # ==================== Statistics ====================

    def get_user_statistics(self, user_id: str) -> Dict[str, Any]:
        """Get detection statistics for a user"""
        pipeline = [
            {"$match": {"user_id": user_id}},
            {"$group": {
                "_id": None,
                "total_uploads": {"$sum": 1},
                "malicious_count": {
                    "$sum": {"$cond": [{"$eq": ["$detection_flag", "malicious"]}, 1, 0]}
                },
                "benign_count": {
                    "$sum": {"$cond": [{"$eq": ["$detection_flag", "benign"]}, 1, 0]}
                },
                "pending_count": {
                    "$sum": {"$cond": [{"$eq": ["$status", "pending"]}, 1, 0]}
                },
                "processing_count": {
                    "$sum": {"$cond": [{"$eq": ["$status", "processing"]}, 1, 0]}
                }
            }}
        ]

        result = list(self.uploads.aggregate(pipeline))
        if result:
            stats = result[0]
            del stats["_id"]
            return stats
        return {
            "total_uploads": 0,
            "malicious_count": 0,
            "benign_count": 0,
            "pending_count": 0,
            "processing_count": 0
        }

    def get_global_statistics(self) -> Dict[str, Any]:
        """Get global detection statistics"""
        return {
            "total_uploads": self.uploads.count_documents({}),
            "unique_files": len(self.uploads.distinct("file_hash")),
            "malicious_files": self.uploads.count_documents({
                "detection_flag": "malicious",
                "is_duplicate": {"$ne": True}
            }),
            "benign_files": self.uploads.count_documents({
                "detection_flag": "benign",
                "is_duplicate": {"$ne": True}
            }),
            "total_detections": self.details.count_documents({})
        }

    def close(self):
        """Close database connection"""
        self.client.close()


# Singleton instance
_db_manager = None


def get_db_manager() -> UserDetectDBManager:
    """Get or create singleton database manager instance"""
    global _db_manager
    if _db_manager is None:
        _db_manager = UserDetectDBManager()
    return _db_manager
