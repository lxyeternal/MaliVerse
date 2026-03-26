"""Database connection and management"""

import os
import time
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import DESCENDING
from typing import Optional, Dict, List
from loguru import logger
from datetime import datetime, timedelta
from collections import defaultdict


# Simple TTL cache for statistics
class _TTLCache:
    """Lightweight in-memory cache with per-key TTL."""
    def __init__(self, default_ttl: int = 300):
        self._store: Dict[str, tuple] = {}  # key -> (value, expire_time)
        self._default_ttl = default_ttl

    def get(self, key: str):
        entry = self._store.get(key)
        if entry and time.time() < entry[1]:
            return entry[0]
        self._store.pop(key, None)
        return None

    def set(self, key: str, value, ttl: int = None):
        self._store[key] = (value, time.time() + (ttl or self._default_ttl))

    def invalidate(self, key: str = None):
        if key:
            self._store.pop(key, None)
        else:
            self._store.clear()


class DatabaseManager:
    """Database manager"""

    def __init__(self):
        self.mongodb_url = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
        self.database_name = os.getenv("DATABASE_NAME", "intelliradar")
        default_user_db = self.database_name
        self.user_database_name = os.getenv("USER_DATABASE_NAME", default_user_db)

        self.async_client: Optional[AsyncIOMotorClient] = None
        self.async_db = None
        self.async_user_db = None

        self._cache = _TTLCache(default_ttl=300)  # 5-minute default


    async def connect_async(self):
        """Establish async connection"""
        try:
            self.async_client = AsyncIOMotorClient(self.mongodb_url)
            self.async_db = self.async_client[self.database_name]
            self.async_user_db = self.async_client[self.user_database_name]

            await self.async_client.admin.command('ping')
            logger.info(f"Async MongoDB connected successfully: {self.mongodb_url}")

        except Exception as e:
            logger.error(f"Async MongoDB connection failed: {e}")
            raise


    async def ensure_indexes(self):
        """Create indexes for frequently queried fields"""
        try:
            db = self.async_db
            # intelliradar_threat indexes
            threat_col = db.intelliradar_threat
            await threat_col.create_index("id", unique=True, sparse=True)
            await threat_col.create_index("package_name")
            await threat_col.create_index("package_manager")
            await threat_col.create_index([("metadata.last_updated", DESCENDING)])
            await threat_col.create_index([("metadata.created_at", DESCENDING)])

            # intelliradar_tasks indexes
            tasks_col = db.intelliradar_tasks
            await tasks_col.create_index("task_id", unique=True)
            await tasks_col.create_index([("start_time", DESCENDING)])
            await tasks_col.create_index("status")

            # pyguard_tasks indexes
            pyguard_tasks = db.pyguard_tasks
            await pyguard_tasks.create_index("task_id", unique=True, sparse=True)
            await pyguard_tasks.create_index([("start_time", DESCENDING)])
            await pyguard_tasks.create_index("status")

            # pyguard_threats indexes
            pyguard_threats = db.pyguard_threats
            await pyguard_threats.create_index("package_name")
            await pyguard_threats.create_index("package_manager")
            await pyguard_threats.create_index([("detection_time", DESCENDING)])

            # pyguard_details indexes
            pyguard_details = db.pyguard_details
            await pyguard_details.create_index("package_name")
            await pyguard_details.create_index("package_manager")
            await pyguard_details.create_index("id")
            await pyguard_details.create_index([("package_name", 1), ("version", 1)])

            # skillguard_tasks indexes
            sg_tasks = db.skillguard_tasks
            await sg_tasks.create_index("task_id", unique=True, sparse=True)
            await sg_tasks.create_index([("start_time", DESCENDING)])
            await sg_tasks.create_index("status")

            # pyguard_threats compound index
            pyguard_threats_col = db.pyguard_threats
            await pyguard_threats_col.create_index([("package_name", 1), ("version", 1), ("package_manager", 1)])
            await pyguard_threats_col.create_index("detection_flag")

            # skillguard_threats index
            sg_threats = db.skillguard_threats
            await sg_threats.create_index("detection_flag")

            # skillguard_details indexes
            sg_details = db.skillguard_details
            await sg_details.create_index("sg_id")
            await sg_details.create_index("name")
            await sg_details.create_index("tool_name")

            # users indexes
            user_db = self.async_user_db
            users_col = user_db.users
            await users_col.create_index("username", unique=True)
            await users_col.create_index("email", unique=True)
            await users_col.create_index("google_id", unique=True, sparse=True)

            # articles indexes
            articles_col = db.articles
            await articles_col.create_index("slug", unique=True)
            await articles_col.create_index("status")
            await articles_col.create_index([("created_at", DESCENDING)])
            await articles_col.create_index("category")

            # login_history indexes
            login_col = db.login_history
            await login_col.create_index("username")
            await login_col.create_index([("login_time", DESCENDING)])

            logger.info("Database indexes ensured successfully")
        except Exception as e:
            logger.warning(f"Index creation warning (non-fatal): {e}")

    async def close_async(self):
        """Close async connection"""
        if self.async_client:
            self.async_client.close()
            logger.info("Async MongoDB connection closed")


    async def get_threats_collection(self):
        """Get threats collection (async)"""
        if self.async_db is None:
            await self.connect_async()
        return self.async_db.intelliradar_threat


    async def get_threat_by_id(self, threat_id: str):
        """Get threat intelligence by ID"""
        collection = await self.get_threats_collection()
        
        threat = await collection.find_one({"id": threat_id})
        
        if not threat:
            try:
                from bson import ObjectId
                if ObjectId.is_valid(threat_id):
                    threat = await collection.find_one({"_id": ObjectId(threat_id)})
            except Exception as e:
                logger.debug(f"Failed to query by ObjectId: {e}")
        
        if threat:
            if '_id' in threat:
                if 'id' not in threat or not threat['id']:
                    threat['id'] = str(threat['_id'])
                threat['mongo_id'] = str(threat['_id'])
                del threat['_id']
            
            if 'package_versions' in threat:
                if isinstance(threat['package_versions'], str):
                    try:
                        import json
                        parsed = json.loads(threat['package_versions'])
                        if isinstance(parsed, list):
                            threat['package_versions'] = parsed
                        else:
                            threat['package_versions'] = [str(parsed)]
                    except (json.JSONDecodeError, TypeError):
                        threat['package_versions'] = [threat['package_versions']]
                elif threat['package_versions'] is None:
                    threat['package_versions'] = []
        
        return threat


    async def get_threats_paginated(self, skip: int = 0, limit: int = 20, filter_dict: dict = None, sort_dict: dict = None):
        """Get threats with pagination"""
        collection = await self.get_threats_collection()
        
        if filter_dict is None:
            filter_dict = {}
        
        if sort_dict is None:
            sort_dict = {"metadata.last_updated": -1}
        
        cursor = collection.find(filter_dict).sort(list(sort_dict.items())).skip(skip).limit(limit)
        threats = await cursor.to_list(length=limit)
        total = await collection.count_documents(filter_dict)
        
        processed_threats = []
        for threat in threats:
            if '_id' in threat:
                if 'id' not in threat or not threat['id']:
                    threat['id'] = str(threat['_id'])
                threat['mongo_id'] = str(threat['_id'])
                del threat['_id']
            
            if 'package_versions' in threat:
                if isinstance(threat['package_versions'], str):
                    try:
                        import json
                        parsed = json.loads(threat['package_versions'])
                        if isinstance(parsed, list):
                            threat['package_versions'] = parsed
                        else:
                            threat['package_versions'] = [str(parsed)]
                    except (json.JSONDecodeError, TypeError):
                        threat['package_versions'] = [threat['package_versions']]
                elif threat['package_versions'] is None:
                    threat['package_versions'] = []
            
            processed_threats.append(threat)
        
        return processed_threats, total


    async def search_threats(self, query: str, filters: dict = None):
        """Search threats"""
        collection = await self.get_threats_collection()
        
        search_filter = {}
        
        if query:
            search_filter["$or"] = [
                {"package_name": {"$regex": query, "$options": "i"}},
                {"threat_info.attack_methods": {"$regex": query, "$options": "i"}},
                {"threat_info.attack_vectors": {"$regex": query, "$options": "i"}},
                {"indicators_of_compromise": {"$regex": query, "$options": "i"}}
            ]
        
        if filters:
            search_filter.update(filters)
        
        return await collection.find(search_filter).limit(500).to_list(length=500)

    async def get_latest_threats(self, limit: int = 10):
        """Get latest threats"""
        collection = await self.get_threats_collection()
        
        pipeline = [
            {
                "$addFields": {
                    "sort_date": {
                        "$ifNull": [
                            "$metadata.last_updated",
                            "$metadata.created_at"
                        ]
                    }
                }
            },
            {"$sort": {"sort_date": -1}},
            {"$limit": limit}
        ]
        
        threats = await collection.aggregate(pipeline).to_list(length=limit)

        processed_threats = []
        for threat in threats:
            if threat.get('_id'):
                threat['_id'] = str(threat['_id'])
            processed_threats.append(threat)

        return processed_threats


    async def query_package_details(self, package_name: str, package_manager: str, package_versions: str = None):
        """Query package details by name, manager and version"""
        collection = await self.get_threats_collection()
        
        query = {
            "package_name": {"$regex": f"^{package_name}$", "$options": "i"},
            "package_manager": {"$regex": f"^{package_manager}$", "$options": "i"}
        }
        
        logger.info(f"Querying package: {package_name} ({package_manager}) version: {package_versions}")
        
        all_records = await collection.find(query).limit(500).to_list(length=500)
        
        if not all_records:
            logger.info(f"No matching package found: {package_name} ({package_manager})")
            return []
        
        if not package_versions:
            logger.info(f"No version specified, returning all {len(all_records)} records")
            return self._process_package_records(all_records)
        
        matched_records = []
        target_version = str(package_versions).strip().lower()
        
        for record in all_records:
            db_versions = record.get('package_versions', [])
            
            if isinstance(db_versions, list):
                db_versions_str = str(db_versions).lower()
            else:
                db_versions_str = str(db_versions).lower()
            
            version_matched = False
            
            if self._is_wildcard_version(db_versions_str):
                version_matched = True
                logger.info(f"Matched wildcard version: '{db_versions_str}' contains wildcard")
            elif target_version in db_versions_str:
                version_matched = True
                logger.info(f"Version matched: '{target_version}' found in '{db_versions_str}'")
            
            if version_matched:
                matched_records.append(record)
        
        logger.info(f"Version matching complete, found {len(matched_records)} matching records")
        return self._process_package_records(matched_records)
    

    def _is_wildcard_version(self, version_str: str) -> bool:
        """Check if version is a wildcard (matches all versions)"""
        all_version_patterns = {
            "*", ">= 0", "", "[0,)", ">=0", "> 0", 
            "[0,∞)", "all", "[0,]", "[*]"
        }
        
        additional_patterns = [
            "any", "*.*.*", "latest", "x.x.x"
        ]
        
        version_clean = version_str.strip().lower()
        
        if version_clean in all_version_patterns:
            return True
            
        return any(pattern in version_clean for pattern in additional_patterns)
    

    def _process_package_records(self, records):
        """Process package records to ensure correct format"""
        processed_records = []
        for record in records:
            if '_id' in record:
                if 'id' not in record or not record['id']:
                    record['id'] = str(record['_id'])
                record['mongo_id'] = str(record['_id'])
                del record['_id']
            
            if 'package_versions' in record:
                if isinstance(record['package_versions'], str):
                    try:
                        import json
                        parsed = json.loads(record['package_versions'])
                        if isinstance(parsed, list):
                            record['package_versions'] = parsed
                        else:
                            record['package_versions'] = [str(parsed)]
                    except (json.JSONDecodeError, TypeError):
                        record['package_versions'] = [record['package_versions']]
                elif record['package_versions'] is None:
                    record['package_versions'] = []
            
            processed_records.append(record)
        
        return processed_records


    async def get_statistics(self):
        """Get statistics information (cached for 5 minutes)"""
        cached = self._cache.get("intelliradar_statistics")
        if cached is not None:
            return cached

        collection = await self.get_threats_collection()

        total_threats = await collection.count_documents({})
        
        package_managers_pipeline = [
            {"$group": {"_id": "$package_manager", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 15}
        ]
        package_managers = await collection.aggregate(package_managers_pipeline).to_list(length=50)
        
        confidence_pipeline = [
            {"$group": {"_id": "$metadata.confidence_level", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}}
        ]
        confidence_dist = await collection.aggregate(confidence_pipeline).to_list(length=20)
        confidence_distribution = {item["_id"]: item["count"] for item in confidence_dist}
        
        data_sources_pipeline = [
            {"$unwind": "$credit.sources"},
            {"$group": {"_id": "$credit.sources.data_source", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}}
        ]
        data_sources = await collection.aggregate(data_sources_pipeline).to_list(length=50)
        
        recent_updates_cursor = collection.find(
            {},
            {"id": 1, "package_name": 1, "package_manager": 1, 
             "package_versions": 1, "metadata.last_updated": 1, "metadata.confidence_level": 1}
        ).sort("metadata.last_updated", -1).limit(10)
        recent_updates = await recent_updates_cursor.to_list(length=10)
        
        for update in recent_updates:
            if '_id' in update:
                update['_id'] = str(update['_id'])
            
            if 'package_versions' in update:
                update['package_versions'] = []
            
            if 'metadata' in update and 'last_updated' in update['metadata']:
                if hasattr(update['metadata']['last_updated'], 'isoformat'):
                    update['metadata']['last_updated'] = update['metadata']['last_updated'].isoformat()
        
        from datetime import datetime, timedelta
        six_months_ago = datetime.utcnow() - timedelta(days=180)
        monthly_trends_pipeline = [
            {"$match": {"metadata.created_at": {"$gte": six_months_ago}}},
            {"$group": {
                "_id": {
                    "year": {"$year": "$metadata.created_at"},
                    "month": {"$month": "$metadata.created_at"}
                },
                "count": {"$sum": 1}
            }},
            {"$sort": {"_id.year": 1, "_id.month": 1}}
        ]
        monthly_trends = await collection.aggregate(monthly_trends_pipeline).to_list(length=100)
        
        processed_monthly_trends = []
        for trend in monthly_trends:
            processed_monthly_trends.append({
                "year": trend["_id"]["year"],
                "month": trend["_id"]["month"], 
                "count": trend["count"]
            })
        
        from datetime import datetime, timezone
        today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        today_threats_count = await collection.count_documents({
            "metadata.created_at": {"$gte": today_start}
        })
        
        packages_with_source_count = await collection.count_documents({
            "source_code.versions": {"$exists": True, "$ne": {}}
        })
        
        total_versions_pipeline = [
            {"$match": {"source_code.versions": {"$exists": True, "$ne": {}}}},
            {"$project": {
                "version_count": {"$size": {"$objectToArray": "$source_code.versions"}}
            }},
            {"$group": {
                "_id": None,
                "total_versions": {"$sum": "$version_count"}
            }}
        ]
        total_versions_result = await collection.aggregate(total_versions_pipeline).to_list(length=1)
        total_source_versions = total_versions_result[0]["total_versions"] if total_versions_result else 0
        
        result = {
            "total_threats": total_threats,
            "package_managers": package_managers,
            "confidence_distribution": confidence_distribution,
            "recent_updates": recent_updates,
            "data_sources": data_sources,
            "monthly_trends": processed_monthly_trends,
            "today_threats_count": today_threats_count,
            "source_code_stats": {
                "packages_with_source": packages_with_source_count,
                "total_versions": total_source_versions
            }
        }
        self._cache.set("intelliradar_statistics", result)
        return result


    async def get_users_collection(self):
        """Get users collection"""
        if self.async_user_db is None:
            await self.connect_async()
        return self.async_user_db.users


    async def get_sessions_collection(self):
        """Get sessions collection"""
        if self.async_user_db is None:
            await self.connect_async()
        return self.async_user_db.sessions


    async def create_user(self, user_data: dict):
        """Create user"""
        collection = await self.get_users_collection()
        if user_data.get("email"):
            user_data["email"] = user_data["email"].lower()
        if user_data.get("username"):
            user_data["username"] = user_data["username"].lower()
        user_data.setdefault("view_limit", 500)
        user_data.setdefault("detection_quota", 10)
        result = await collection.insert_one(user_data)
        return result.inserted_id


    async def decrement_detection_quota(self, user_id: str) -> bool:
        """Atomically decrement detection_quota by 1. Returns True if successful."""
        collection = await self.get_users_collection()
        result = await collection.update_one(
            {"_id": ObjectId(user_id), "detection_quota": {"$gt": 0}},
            {"$inc": {"detection_quota": -1}}
        )
        return result.modified_count > 0

    async def get_detection_quota(self, user_id: str) -> int:
        """Get remaining detection quota for user"""
        collection = await self.get_users_collection()
        user = await collection.find_one(
            {"_id": ObjectId(user_id)},
            {"detection_quota": 1}
        )
        if not user:
            return 0
        return user.get("detection_quota", 0)

    async def get_user_by_username(self, username: str):
        """Get user by username"""
        collection = await self.get_users_collection()
        if username is None:
            return None
        user = await collection.find_one({"username": username.lower()})
        if user and "_id" in user:
            user["_id"] = str(user["_id"])
        return user


    async def get_user_by_email(self, email: str):
        """Get user by email"""
        collection = await self.get_users_collection()
        if email is None:
            return None
        user = await collection.find_one({"email": email.lower()})
        if user and "_id" in user:
            user["_id"] = str(user["_id"])
        return user


    async def get_user_by_google_id(self, google_id: str):
        """Get user by Google sub ID"""
        collection = await self.get_users_collection()
        if google_id is None:
            return None
        user = await collection.find_one({"google_id": google_id})
        if user and "_id" in user:
            user["_id"] = str(user["_id"])
        return user


    async def link_google_to_user(self, email: str, google_id: str, avatar_url: str = None):
        """Link Google account to existing user"""
        collection = await self.get_users_collection()
        update_fields = {"google_id": google_id, "auth_provider": "both"}
        if avatar_url:
            update_fields["avatar_url"] = avatar_url
        await collection.update_one(
            {"email": email.lower()},
            {"$set": update_fields}
        )


    async def update_user_login_time(self, username: str, login_time):
        """Update user last login time"""
        collection = await self.get_users_collection()
        if not username:
            return
        await collection.update_one(
            {"username": username.lower()},
            {"$set": {"last_login": login_time}}
        )
    

    async def record_login_history(self, username: str, ip_address: str = None, user_agent: str = None):
        """Record user login history"""
        from datetime import datetime, timezone
        collection = self.async_db.login_history
        login_record = {
            "username": username.lower(),
            "login_time": datetime.now(timezone.utc),
            "ip_address": ip_address,
            "user_agent": user_agent
        }
        await collection.insert_one(login_record)


    async def create_session(self, session_data: dict):
        """Create session"""
        collection = await self.get_sessions_collection()
        await collection.insert_one(session_data)


    async def get_session(self, token: str):
        """Get session"""
        collection = await self.get_sessions_collection()
        return await collection.find_one({"token": token})


    async def delete_session(self, token: str):
        """Delete session"""
        collection = await self.get_sessions_collection()
        await collection.delete_one({"token": token})


    async def get_threat_trends(self, package_manager: str = None):
        """Get threat discovery trends (monthly statistics from 2020)"""
        try:
            collection = await self.get_threats_collection()
            
            match_stage = {}
            if package_manager:
                match_stage['package_manager'] = {
                    '$regex': f'^{package_manager}$',
                    '$options': 'i'
                }
            
            from datetime import datetime
            start_date = datetime(2020, 1, 1)
            
            pipeline = []
            
            if match_stage:
                pipeline.append({'$match': match_stage})
            
            pipeline.extend([
                {'$unwind': '$credit.sources'},
                {
                    '$addFields': {
                        'discovery_date_parsed': {
                            '$dateFromString': {
                                'dateString': '$credit.sources.discovery_date',
                                'onError': None,
                                'onNull': None
                            }
                        }
                    }
                },
                {
                    '$match': {
                        'discovery_date_parsed': {
                            '$ne': None,
                            '$gte': start_date
                        }
                    }
                },
                {
                    '$group': {
                        '_id': '$id',
                        'earliest_discovery': {'$min': '$discovery_date_parsed'},
                        'package_manager': {'$first': '$package_manager'}
                    }
                },
                {
                    '$group': {
                        '_id': {
                            '$dateToString': {
                                'format': '%Y-%m',
                                'date': '$earliest_discovery'
                            }
                        },
                        'count': {'$sum': 1}
                    }
                },
                {'$sort': {'_id': 1}},
                {
                    '$project': {
                        '_id': 0,
                        'date': '$_id',
                        'count': 1
                    }
                }
            ])
            
            result = await collection.aggregate(pipeline).to_list(length=500)
            
            if result:
                date_counts = {item['date']: item['count'] for item in result}
                
                current_month = start_date
                filled_data = []
                now = datetime.utcnow()
                
                while current_month <= now:
                    month_str = current_month.strftime('%Y-%m')
                    filled_data.append({
                        'date': month_str,
                        'count': date_counts.get(month_str, 0)
                    })
                    if current_month.month == 12:
                        current_month = current_month.replace(year=current_month.year + 1, month=1)
                    else:
                        current_month = current_month.replace(month=current_month.month + 1)
                
                return {
                    'trends': filled_data,
                    'package_manager': package_manager or 'all',
                    'period': 'monthly',
                    'start_date': '2020-01',
                    'total_threats': sum(item['count'] for item in filled_data)
                }
            else:
                return {
                    'trends': [],
                    'package_manager': package_manager or 'all',
                    'period': 'monthly',
                    'start_date': '2020-01',
                    'total_threats': 0
                }
                
        except Exception as e:
            logger.error(f"Error getting threat trends: {e}")
            return {
                'trends': [],
                'package_manager': package_manager or 'all',
                'period': 'monthly',
                'start_date': '2020-01',
                'total_threats': 0
            }


    async def get_tasks_collection(self):
        """Get pipeline tasks collection"""
        if self.async_db is None:
            await self.connect_async()
        return self.async_db.intelliradar_tasks


    async def get_pyguard_tasks_collection(self):
        """Get PyGuard monitor tasks collection"""
        if self.async_db is None:
            await self.connect_async()
        return self.async_db.pyguard_tasks


    async def get_skillguard_tasks_collection(self):
        """Get SkillGuard monitor tasks collection"""
        if self.async_db is None:
            await self.connect_async()
        return self.async_db.skillguard_tasks


    async def get_task(self, task_id: str) -> Optional[Dict]:
        """Get single task details"""
        collection = await self.get_tasks_collection()
        return await collection.find_one({"task_id": task_id}, {"_id": 0})


    async def get_latest_tasks(self, limit: int = 20) -> List[Dict]:
        """Get recent task list"""
        collection = await self.get_tasks_collection()
        cursor = collection.find({}, {"_id": 0}).sort("start_time", DESCENDING).limit(limit)
        return await cursor.to_list(length=limit)


    async def get_tasks_by_date(self, date: str) -> List[Dict]:
        """Get tasks for specific date (YYYY-MM-DD)"""
        collection = await self.get_tasks_collection()
        start = datetime.strptime(date, '%Y-%m-%d')
        end = datetime.strptime(date, '%Y-%m-%d').replace(hour=23, minute=59, second=59)

        cursor = collection.find(
            {
                "start_time": {
                    "$gte": start,
                    "$lte": end
                }
            },
            {"_id": 0}
        ).sort("start_time", DESCENDING).limit(200)
        return await cursor.to_list(length=200)


    async def get_running_tasks(self) -> List[Dict]:
        """Get currently running tasks"""
        collection = await self.get_tasks_collection()
        cursor = collection.find(
            {"status": "running"},
            {"_id": 0}
        ).sort("start_time", DESCENDING).limit(50)
        return await cursor.to_list(length=50)


    async def get_task_statistics(self, days: int = 7) -> Dict:
        """Get task statistics for recent days (using MongoDB aggregation)"""
        collection = await self.get_tasks_collection()
        start_date = datetime.now() - timedelta(days=days)

        pipeline = [
            {"$match": {"start_time": {"$gte": start_date}}},
            {"$sort": {"start_time": -1}},
            {"$limit": 1000},
            {"$facet": {
                "stats": [
                    {"$group": {
                        "_id": None,
                        "total_tasks": {"$sum": 1},
                        "completed_tasks": {"$sum": {"$cond": [{"$eq": ["$status", "completed"]}, 1, 0]}},
                        "failed_tasks": {"$sum": {"$cond": [{"$eq": ["$status", "failed"]}, 1, 0]}},
                        "running_tasks": {"$sum": {"$cond": [{"$eq": ["$status", "running"]}, 1, 0]}},
                        "total_sources_crawled": {"$sum": {"$ifNull": ["$total_sources", 0]}},
                        "total_success_sources": {"$sum": {"$ifNull": ["$success_sources", 0]}},
                        "total_failed_sources": {"$sum": {"$ifNull": ["$failed_sources", 0]}},
                        "total_intelligence_merged": {"$sum": {"$ifNull": ["$merger_result.merged_count", 0]}},
                        "total_packages_collected": {"$sum": {"$ifNull": ["$collector_result.collect_success", 0]}}
                    }}
                ],
                "latest": [
                    {"$limit": 1},
                    {"$project": {"_id": 0}}
                ]
            }}
        ]

        result = await collection.aggregate(pipeline).to_list(length=1)
        facet = result[0] if result else {"stats": [], "latest": []}

        s = facet["stats"][0] if facet["stats"] else {}
        total_tasks = s.get("total_tasks", 0)
        completed_tasks = s.get("completed_tasks", 0)
        total_sources = s.get("total_sources_crawled", 0)
        total_success = s.get("total_success_sources", 0)

        return {
            "period_days": days,
            "total_tasks": total_tasks,
            "completed_tasks": completed_tasks,
            "failed_tasks": s.get("failed_tasks", 0),
            "running_tasks": s.get("running_tasks", 0),
            "success_rate": round(completed_tasks / total_tasks * 100, 2) if total_tasks > 0 else 0,
            "total_sources_crawled": total_sources,
            "total_success_sources": total_success,
            "total_failed_sources": s.get("total_failed_sources", 0),
            "source_success_rate": round(total_success / total_sources * 100, 2) if total_sources > 0 else 0,
            "total_intelligence_merged": s.get("total_intelligence_merged", 0),
            "total_packages_collected": s.get("total_packages_collected", 0),
            "latest_task": facet["latest"][0] if facet["latest"] else None
        }


    async def get_source_performance(self, days: int = 30) -> List[Dict]:
        """Get performance statistics for each source"""
        collection = await self.get_tasks_collection()
        start_date = datetime.now() - timedelta(days=days)
        
        cursor = collection.find({
            "start_time": {"$gte": start_date},
            "status": {"$in": ["completed", "failed"]}
        }).limit(1000)
        tasks = await cursor.to_list(length=1000)
        
        source_stats = defaultdict(lambda: {
            "total_runs": 0,
            "success_runs": 0,
            "failed_runs": 0,
            "total_links": 0,
            "total_content": 0,
            "total_duration": 0,
            "avg_duration": 0
        })
        
        for task in tasks:
            for source_result in task.get('source_results', []):
                source = source_result['source']
                stats = source_stats[source]
                
                stats['total_runs'] += 1
                if source_result['status'] == 'success':
                    stats['success_runs'] += 1
                else:
                    stats['failed_runs'] += 1
                
                stats['total_links'] += source_result.get('links_discovered', 0)
                stats['total_content'] += source_result.get('content_saved', 0)
                stats['total_duration'] += source_result.get('duration', 0)
        
        result = []
        for source, stats in source_stats.items():
            stats['success_rate'] = round(stats['success_runs'] / stats['total_runs'] * 100, 2) if stats['total_runs'] > 0 else 0
            stats['avg_duration'] = round(stats['total_duration'] / stats['total_runs'], 2) if stats['total_runs'] > 0 else 0
            stats['avg_links'] = round(stats['total_links'] / stats['success_runs'], 2) if stats['success_runs'] > 0 else 0
            
            result.append({
                "source": source,
                **stats
            })
        
        result.sort(key=lambda x: x['success_rate'], reverse=True)
        return result


db_manager = DatabaseManager()