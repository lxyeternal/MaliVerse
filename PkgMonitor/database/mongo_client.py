from pymongo import MongoClient, ASCENDING, DESCENDING
from datetime import datetime
from typing import Dict, List, Optional, Any
import hashlib
import json



# MongoDB documents are capped at 16 MB; bandit4mal / ossgadget dumps on large packages
# have exceeded that ("'update' command document too large"). Keep the head of the report
# and mark the cut so the detail page still renders and the verdict is never lost.
MAX_REPORT_BYTES = 4 * 1024 * 1024


def cap_report(report):
    if not isinstance(report, str):
        return report
    raw = report.encode("utf-8", "ignore")
    if len(raw) <= MAX_REPORT_BYTES:
        return report
    head = raw[:MAX_REPORT_BYTES].decode("utf-8", "ignore")
    return head + f"\n\n[... report truncated: {len(raw)} bytes total, first {MAX_REPORT_BYTES} kept ...]"


def _analyst_marker(tool_name: str, report: str) -> Dict:
    """`analyst_ran` / `slice_count` for a pyguard report, so judged packages are findable.

    Cheap and best-effort: a report that will not parse simply gets no marker rather than
    failing the write. Only judged slices count — one the judge skipped (empty modelling,
    failed call) proves nothing and must not look like an opinion.
    """
    if tool_name != "pyguard" or not report:
        return {}
    try:
        rep = json.loads(report)
    except Exception:
        return {}
    files = rep.get("file_results") or []
    n = 0
    for fr in files:
        for sa in (fr.get("slice_analyses") or []):
            if sa.get("judged", True):
                n += 1
    # `analyst_files` separates "never went to the analyst" (an ALLOW package: no files at
    # all) from "went, and the judge was shown nothing" (files analysed, zero judged
    # slices). Without it both look identical and the second — the defect that cleared
    # gmgn-trading-kit and three others — cannot be queried for.
    return {"analyst_ran": n > 0, "slice_count": n, "analyst_files": len(files)}


class PyGuardDBManager:
    
    def __init__(self, connection_string=None, database=None):
        # Import config here to avoid circular imports
        import os
        if connection_string is None:
            connection_string = os.getenv("MONGODB_URL", "mongodb://localhost:27017/")
        if database is None:
            database = os.getenv("MONGO_DATABASE", "intelliradar")
        
        self.client = MongoClient(connection_string)
        self.db = self.client[database]
        
        self.tasks = self.db['pyguard_tasks']
        self.threats = self.db['pyguard_threats']
        self.details = self.db['pyguard_details']
        
        self._create_indexes()
    
    def _create_indexes(self):
        """Create indexes for all collections"""
        # Tasks collection indexes
        self.tasks.create_index([("timestamp", DESCENDING)])
        self.tasks.create_index([("task_type", ASCENDING)])
        self.tasks.create_index([("status", ASCENDING)])
        
        # Threats collection indexes (now stores ALL packages)
        self.threats.create_index([("package_name", ASCENDING), ("package_manager", ASCENDING)])
        self.threats.create_index([("package_name", ASCENDING), ("version", ASCENDING), ("package_manager", ASCENDING)], unique=True)
        self.threats.create_index([("detection_time", DESCENDING)])
        self.threats.create_index([("detection_flag", ASCENDING)])
        self.threats.create_index([("risk_score", DESCENDING)])
        self.threats.create_index([("detection_source", ASCENDING)])
        self.threats.create_index([("id", ASCENDING)], unique=True)  # Index for package ID

        # Details collection indexes
        self.details.create_index([("package_name", ASCENDING), ("version", ASCENDING)])
        self.details.create_index([("detection_time", DESCENDING)])
        self.details.create_index([("tool_name", ASCENDING)])
        self.details.create_index([("result", ASCENDING)])
        self.details.create_index([("id", ASCENDING)])  # Index for package ID
        # NOT created here. The index that finds judged packages cheaply is worth having
        # (see _analyst_marker), but `details` holds 2.5M documents whose `report` field
        # carries the slice code, and even a partial index scans every one of them to
        # decide membership — ~35 minutes. `create_index` is synchronous, so building it
        # at client init stopped package processing for the whole build on 2026-09-21.
        # The marker field is written regardless; create the index once, by hand, in a
        # quiet window:
        #   docker exec MaliVerse-Database mongosh intelliradar --eval \
        #     'db.pyguard_details.createIndex({analyst_ran:1,_id:-1},
        #       {partialFilterExpression:{analyst_ran:true}, name:"analyst_ran_1__id_-1"})'
        # Index builds do not block reads or writes; only this call did.
    
    # ==================== ID Generation Method ====================
    
    def _generate_package_id(self, package_name: str, version: str, package_manager: str, detection_time: str) -> str:
        """
        Generate unique ID for PyGuard package detections
        Format: PG-{YYYYMMDD}-{package_manager}-{hash8}
        
        This ID is shared between threats and details collections for the same package+version.
        
        Args:
            package_name: Package name
            version: Package version
            package_manager: Package manager (e.g., "pypi", "npm")
            detection_time: Detection time in ISO format
            
        Returns:
            Unique package ID string (e.g., "PG-20241024-pypi-7f3e8a92")
        """
        # Extract date part from detection_time (YYYY-MM-DD -> YYYYMMDD)
        try:
            if 'T' in detection_time:
                date_part = detection_time.split('T')[0]  # Extract date part
            else:
                date_part = detection_time.split(' ')[0]  # Handle other formats
            date_formatted = date_part.replace('-', '')  # YYYY-MM-DD -> YYYYMMDD
        except:
            date_formatted = datetime.utcnow().strftime("%Y%m%d")
        
        # Generate hash from package_name:version (ensures uniqueness per version)
        package_key = f"{package_name}:{version}"
        package_hash = hashlib.md5(package_key.encode()).hexdigest()[:8]
        
        return f"PG-{date_formatted}-{package_manager}-{package_hash}"
    
    # ==================== Tasks Collection Methods ====================
    
    def insert_task_log(self, task_type: str, status: str,
                       message: str, metadata: Optional[Dict] = None) -> str:
        """
        Insert a task log entry (Legacy method - use PyGuardTaskLogger instead)
        
        Note: This method is deprecated for direct use. Use PyGuardTaskLogger for 
        structured task management with monitoring cycles and package results.
        
        Args:
            task_type: Type of task (e.g., "release", "update", "detection")
            status: Task status ("started", "success", "error", "warning", "info")
            message: Log message
            metadata: Optional additional metadata
            
        Returns:
            Inserted document ID as string
        """
        doc = {
            "task_type": task_type,
            "status": status,
            "message": message,
            "timestamp": datetime.utcnow().isoformat(),
            "metadata": metadata or {}
        }
        
        result = self.tasks.insert_one(doc)
        return str(result.inserted_id)
    
    def get_recent_task_logs(self, task_type: Optional[str] = None, 
                            limit: int = 100) -> List[Dict]:
        """Get recent task logs, optionally filtered by task type"""
        query = {}
        if task_type:
            query["task_type"] = task_type
            
        return list(self.tasks.find(
            query,
            {"_id": 0}
        ).sort("timestamp", DESCENDING).limit(limit))
    
    # ==================== Package Records Collection Methods ====================
    
    def insert_package_record(self, package_name: str, version: str, package_manager: str = "pypi",
                             download_link: Optional[str] = None, author: Optional[str] = None,
                             description: Optional[str] = None, publish_time: Optional[str] = None,
                             download_time: Optional[str] = None, local_path: Optional[str] = None,
                             unzip_path: Optional[str] = None, detection_flag: str = "benign",
                             flag_rule: Optional[str] = None,
                             detection_results: Optional[Dict[str, int]] = None,
                             malicious_tool_count: int = 0, benign_tool_count: int = 0,
                             timeout_tool_count: int = 0, error_tool_count: int = 0,
                             total_tool_count: int = 0, risk_score: int = 0,
                             detection_source: str = "monitor_rss",
                             execution_times: Optional[Dict[str, float]] = None) -> str:
        """
        Insert or update a package detection record (for ALL packages)
        
        Args:
            package_name: Package name
            version: Package version
            package_manager: Package manager (default: "pypi")
            download_link: Download URL
            author: Package author
            description: Package description
            publish_time: PyPI publish time
            download_time: Our download time
            local_path: Local file path
            unzip_path: Unzipped directory path
            detection_flag: Detection status (malicious/benign/timeout/error)
            detection_results: Dict of tool_name -> result_code (0/1/2/3)
            malicious_tool_count: Count of tools that detected as malicious (result=1)
            benign_tool_count: Count of tools that detected as benign (result=0)
            timeout_tool_count: Count of tools that timed out (result=2)
            error_tool_count: Count of tools that errored (result=3)
            total_tool_count: Total number of tools run
            risk_score: Risk score (0-100)
            detection_source: Source of detection (monitor_rss, monitor_update)
            execution_times: Dict of tool_name -> execution_time_seconds
            
        Returns:
            Tuple of (id, document_id) - id is the unique PyGuard ID, document_id is MongoDB _id
        """
        # Check if record already exists
        existing = self.threats.find_one({
            "package_name": package_name,
            "version": version,
            "package_manager": package_manager
        })
        
        detection_time = datetime.utcnow().isoformat()
        
        # Generate unique ID for this package version (shared with details)
        package_id = self._generate_package_id(package_name, version, package_manager, detection_time)
        
        doc = {
            "id": package_id,
            "package_name": package_name,
            "version": version,
            "package_manager": package_manager,
            "download_link": download_link,
            "author": author,
            "description": description,
            "publish_time": publish_time,
            "download_time": download_time,
            "local_path": local_path,
            "unzip_path": unzip_path,
            "detection_flag": detection_flag,
            "flag_rule": flag_rule,
            "detection_results": detection_results or {},
            "malicious_tool_count": malicious_tool_count,
            "benign_tool_count": benign_tool_count,
            "timeout_tool_count": timeout_tool_count,
            "error_tool_count": error_tool_count,
            "total_tool_count": total_tool_count,
            "risk_score": risk_score,
            "detection_source": detection_source,
            "execution_times": execution_times or {},
            "detection_time": detection_time,
            "created_at": detection_time,
            "updated_at": detection_time
        }
        
        # Upsert on the unique key (package_name, version, package_manager). The previous
        # check-then-insert raced when the release and update feeds picked the same package
        # at the same time (DuplicateKeyError -> lost result). With upsert the second writer
        # just overwrites with equivalent data. Keep the original id/created_at if present.
        if existing:
            doc["id"] = existing.get("id", package_id)
            doc["created_at"] = existing.get("created_at", detection_time)
            package_id = doc["id"]
        doc["updated_at"] = detection_time
        res = self.threats.update_one(
            {"package_name": package_name, "version": version, "package_manager": package_manager},
            {"$set": doc},
            upsert=True,
        )
        doc_id = res.upserted_id if res.upserted_id is not None else (existing["_id"] if existing else
                 self.threats.find_one({"package_name": package_name, "version": version, "package_manager": package_manager}, {"_id": 1})["_id"])
        return package_id, str(doc_id)
    
    # ==================== Threats Collection Methods (Legacy - kept for compatibility) ====================
    
    def insert_threat(self, package_name: str, version: str, package_manager: str = "pypi",
                     download_link: Optional[str] = None, author: Optional[str] = None,
                     description: Optional[str] = None, publish_time: Optional[str] = None,
                     download_time: Optional[str] = None, risk_score: int = 0,
                     metadata: Optional[Dict] = None) -> str:
        """
        Insert or update a malicious package threat
        
        Args:
            package_name: Name of the malicious package
            version: Package version
            package_manager: Package manager (default: "pypi")
            download_link: Download URL for the package
            author: Package author
            description: Package description
            publish_time: When package was published (from RSS)
            download_time: When we downloaded the package
            risk_score: Risk score (0-100)
            metadata: Additional threat information
            
        Returns:
            Inserted/Updated document ID as string
        """
        # Check if threat already exists
        existing = self.threats.find_one({
            "package_name": package_name,
            "package_manager": package_manager
        })
        
        # Build version info object
        version_info = {
            "version": version,
            "download_link": download_link,
            "publish_time": publish_time,
            "download_time": download_time or datetime.utcnow().isoformat(),
            "detected_time": datetime.utcnow().isoformat(),
            "risk_score": risk_score
        }
        
        if existing:
            # Update existing threat by adding new version
            existing_versions = existing.get("versions", [])
            
            # Check if this version already exists
            version_exists = False
            for v in existing_versions:
                if v["version"] == version:
                    # Update the existing version entry
                    v.update(version_info)
                    version_exists = True
                    break
            
            if not version_exists:
                existing_versions.append(version_info)
            
            update_doc = {
                "versions": existing_versions,
                "updated_at": datetime.utcnow().isoformat()
            }
            
            # Update metadata if provided
            if metadata:
                update_doc["metadata"] = {**existing.get("metadata", {}), **metadata}
            
            self.threats.update_one(
                {"package_name": package_name, "package_manager": package_manager},
                {"$set": update_doc}
            )
            
            return str(existing["_id"])
        else:
            # Insert new threat
            doc = {
                "package_name": package_name,
                "package_manager": package_manager,
                "author": author,
                "description": description,
                "versions": [version_info],
                "first_detected": datetime.utcnow().isoformat(),
                "created_at": datetime.utcnow().isoformat(),
                "updated_at": datetime.utcnow().isoformat(),
                "metadata": metadata or {}
            }
            
            result = self.threats.insert_one(doc)
            return str(result.inserted_id)
    
    def get_threat(self, package_name: str, package_manager: str = "pypi") -> Optional[Dict]:
        """Get threat information for a specific package"""
        return self.threats.find_one(
            {"package_name": package_name, "package_manager": package_manager},
            {"_id": 0}
        )
    
    def get_all_threats(self, limit: int = 100, sort_by_risk: bool = True) -> List[Dict]:
        """Get all malicious packages"""
        sort_field = "risk_score" if sort_by_risk else "detected_time"
        return list(self.threats.find(
            {},
            {"_id": 0}
        ).sort(sort_field, DESCENDING).limit(limit))
    
    def threat_exists(self, package_name: str, package_manager: str = "pypi") -> bool:
        """Check if a package is marked as threat"""
        return self.threats.count_documents(
            {"package_name": package_name, "package_manager": package_manager}
        ) > 0
    
    # ==================== Details Collection Methods ====================
    
    def insert_detection_detail(self, package_name: str, version: str,
                                tool_name: str, result: int,
                                report: str, id: Optional[str] = None,
                                metadata: Optional[Dict] = None,
                                package_manager: str = "pypi") -> str:
        """
        Insert detailed detection result from a specific tool

        Args:
            package_name: Package name
            version: Package version
            tool_name: Detection tool name (bandit, aura, warehouse, ossgadget, guarddog, rag)
            result: Detection result (0=clean, 1=malicious, -1=error)
            report: Detailed output/report from the tool
            id: PyGuard ID (PG-YYYYMMDD-pm-hash8) for linking to pyguard_threats, same as in threats table
            metadata: Optional additional metadata
            package_manager: Package ecosystem for the package (pypi or npm)

        Returns:
            Inserted document ID as string
        """
        report = cap_report(report)

        doc = {
            # Indexed marker for "the tier-3 analyst actually judged this package".
            # Only ~5% of packages reach it, and its slices live inside `report`, a blob
            # too large to scan: mining the judge's own history for a knowledge-base
            # rebuild had to read the whole collection to find them, which starved the
            # live pipeline for IO. `slice_count` makes that a few hundred indexed reads.
            **_analyst_marker(tool_name, report),
            "package_name": package_name,
            "version": version,
            "package_manager": package_manager,
            "tool_name": tool_name,
            "result": result,
            "report": report,
            "id": id,
            "detection_time": datetime.utcnow().isoformat(),
            "metadata": metadata or {},
            "created_at": datetime.utcnow().isoformat(),
            # Verification fields (for admin review)
            "verification_status": "pending",  # pending / confirmed / false_positive / false_negative
            "verified_by": None,               # User ID or username of the verifier
            "verified_at": None,               # Verification timestamp
            "verification_note": "",           # Reason/comment for the verification
            "actual_label": None               # Human-confirmed label: malicious / benign
        }

        # One row per (package, version, manager, tool): upsert so a package processed by
        # two feeds concurrently does not leave duplicate detail rows. Preserve any existing
        # admin verification fields.
        key = {"package_name": package_name, "version": version, "package_manager": package_manager, "tool_name": tool_name}
        for k in ("verification_status", "verified_by", "verified_at", "verification_note", "actual_label"):
            doc.pop(k, None)
        res = self.details.update_one(key, {"$set": doc, "$setOnInsert": {
            "verification_status": "pending", "verified_by": None, "verified_at": None,
            "verification_note": "", "actual_label": None}}, upsert=True)
        if res.upserted_id is not None:
            return str(res.upserted_id)
        found = self.details.find_one(key, {"_id": 1})
        return str(found["_id"]) if found else ""
    
    def get_detection_details(self, package_name: str, version: str) -> List[Dict]:
        """Get all detection details for a specific package version"""
        return list(self.details.find(
            {"package_name": package_name, "version": version},
            {"_id": 0}
        ).sort("detection_time", ASCENDING))
    
    def get_detection_by_tool(self, package_name: str, version: str, 
                             tool_name: str) -> Optional[Dict]:
        """Get detection result from a specific tool"""
        return self.details.find_one(
            {"package_name": package_name, "version": version, "tool_name": tool_name},
            {"_id": 0}
        )
    
    def get_tool_summary(self, package_name: str, version: str) -> Dict[str, int]:
        """
        Get summary of all tool results for a package version
        
        Returns:
            Dictionary mapping tool names to results
        """
        details = self.get_detection_details(package_name, version)
        return {d["tool_name"]: d["result"] for d in details}
    
    def is_version_malicious(self, package_name: str, version: str) -> bool:
        """Check if a specific version is detected as malicious by any tool"""
        count = self.details.count_documents({
            "package_name": package_name,
            "version": version,
            "result": 1
        })
        return count > 0
    
    def calculate_risk_score(self, package_name: str, version: str) -> int:
        """
        Calculate risk score for a package version
        
        Returns:
            Risk score (0-100) based on ratio of malicious detections
        """
        details = self.get_detection_details(package_name, version)
        if not details:
            return 0
        
        malicious_count = sum(1 for d in details if d["result"] == 1)
        total_tools = len(details)
        
        return int((malicious_count / total_tools * 100) if total_tools > 0 else 0)
    
    # ==================== Helper Methods ====================
    
    def process_detection_results(self, package_name: str, version: str,
                                 tool_results: Dict[str, tuple],
                                 package_metadata: Optional[Dict] = None,
                                 id: Optional[str] = None,
                                 package_manager: str = "pypi") -> None:
        """
        Process detection results from cascade detection
        
        Args:
            package_name: Package name
            version: Package version
            tool_results: Dict mapping tool name to (result, report) tuple
            package_metadata: Package metadata (download_link, author, description, etc.)
            id: PyGuard package ID for linking details to threats
            package_manager: Package ecosystem (pypi or npm)
        """
        # Insert all detection details with the same package ID
        for tool_name, (result, report) in tool_results.items():
            self.insert_detection_detail(
                package_name,
                version,
                tool_name,
                result,
                report,
                id=id,
                package_manager=package_manager
            )
        
        # If any tool detected malicious, add to threats
        if any(result == 1 for result, _ in tool_results.values()):
            risk_score = self.calculate_risk_score(package_name, version)
            
            # Extract metadata fields
            meta = package_metadata or {}
            self.insert_threat(
                package_name=package_name,
                version=version,
                package_manager=package_manager,
                download_link=meta.get("download_link"),
                author=meta.get("author"),
                description=meta.get("description"),
                publish_time=meta.get("publish_time"),
                download_time=meta.get("download_time"),
                risk_score=risk_score
            )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get overall statistics"""
        stats = {
            # Package statistics (from pyguard_threats)
            "total_packages": self.threats.count_documents({}),
            "malicious_packages": self.threats.count_documents({"detection_flag": "malicious"}),
            "benign_packages": self.threats.count_documents({"detection_flag": "benign"}),
            "timeout_packages": self.threats.count_documents({"detection_flag": "timeout"}),
            "error_packages": self.threats.count_documents({"detection_flag": "error"}),
            
            # Detection details statistics (from pyguard_details)
            "total_detections": self.details.count_documents({}),
            "malicious_detections": self.details.count_documents({"result": 1}),
            "clean_detections": self.details.count_documents({"result": 0}),
            "timeout_detections": self.details.count_documents({"result": 2}),
            "error_detections": self.details.count_documents({"result": 3}),
            
            # Task log statistics (from pyguard_tasks)
            "total_task_logs": self.tasks.count_documents({}),
            "error_tasks": self.tasks.count_documents({"status": "error"}),
        }
        return stats
    
    def get_packages_by_flag(self, detection_flag: str, limit: int = 100, 
                            skip: int = 0) -> List[Dict]:
        """
        Get packages filtered by detection flag
        
        Args:
            detection_flag: "malicious", "benign", "timeout", "error"
            limit: Maximum number of results
            skip: Number of results to skip (for pagination)
        """
        return list(self.threats.find(
            {"detection_flag": detection_flag},
            {"_id": 0}
        ).sort("detection_time", DESCENDING).skip(skip).limit(limit))
    
    def get_malicious_packages(self, limit: int = 100, skip: int = 0) -> List[Dict]:
        """Get all malicious packages"""
        return self.get_packages_by_flag("malicious", limit, skip)
    
    def get_benign_packages(self, limit: int = 100, skip: int = 0) -> List[Dict]:
        """Get all benign packages"""
        return self.get_packages_by_flag("benign", limit, skip)
    
    def get_package_record(self, package_name: str, version: str, 
                          package_manager: str = "pypi") -> Optional[Dict]:
        """Get complete package record"""
        return self.threats.find_one(
            {
                "package_name": package_name,
                "version": version,
                "package_manager": package_manager
            },
            {"_id": 0}
        )
    
    def close(self):
        """Close database connection"""
        self.client.close()


# Singleton instance
_db_manager = None

def get_db_manager() -> PyGuardDBManager:
    """Get or create singleton database manager instance"""
    global _db_manager
    if _db_manager is None:
        _db_manager = PyGuardDBManager()
    return _db_manager
