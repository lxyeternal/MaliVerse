"""Database connection and management"""

import os
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient, DESCENDING
from typing import Optional, Dict, List
import asyncio
from loguru import logger
from datetime import datetime, timedelta
from collections import defaultdict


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
        
        self.sync_client: Optional[MongoClient] = None
        self.sync_db = None
        self.sync_user_db = None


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


    def connect_sync(self):
        """Establish sync connection"""
        try:
            self.sync_client = MongoClient(self.mongodb_url)
            self.sync_db = self.sync_client[self.database_name]
            self.sync_user_db = self.sync_client[self.user_database_name]
            
            self.sync_client.admin.command('ping')
            logger.info(f"Sync MongoDB connected successfully: {self.mongodb_url}")
            
        except Exception as e:
            logger.error(f"Sync MongoDB connection failed: {e}")
            raise


    async def close_async(self):
        """Close async connection"""
        if self.async_client:
            self.async_client.close()
            logger.info("Async MongoDB connection closed")


    def close_sync(self):
        """Close sync connection"""
        if self.sync_client:
            self.sync_client.close()
            logger.info("Sync MongoDB connection closed")


    async def get_threats_collection(self):
        """Get threats collection (async)"""
        if self.async_db is None:
            await self.connect_async()
        return self.async_db.intelliradar_threat


    def get_threats_collection_sync(self):
        """Get threats collection (sync)"""
        if self.sync_db is None:
            self.connect_sync()
        return self.sync_db.intelliradar_threat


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
                print(f"Failed to query by ObjectId: {e}")
        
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
        print(f"PROCESSING {len(threats)} THREATS")
        for i, threat in enumerate(threats):
            print(f"THREAT {i}: _id type: {type(threat.get('_id'))}, value: {threat.get('_id')}")
            print(f"THREAT {i}: id field: {threat.get('id')}")
            print(f"THREAT {i}: package_versions type: {type(threat.get('package_versions'))}, value: {threat.get('package_versions')}")
            
            if '_id' in threat:
                if 'id' not in threat or not threat['id']:
                    threat['id'] = str(threat['_id'])
                threat['mongo_id'] = str(threat['_id'])
                del threat['_id']
                print(f"THREAT {i}: Using id: {threat.get('id')}, mongo_id: {threat.get('mongo_id')}")
            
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
        
        return await collection.find(search_filter).to_list(length=1000)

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
        
        threats = await collection.aggregate(pipeline).to_list(length=None)
        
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
        
        all_records = await collection.find(query).to_list(length=1000)
        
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
        """Get statistics information"""
        collection = await self.get_threats_collection()
        
        total_threats = await collection.count_documents({})
        
        package_managers_pipeline = [
            {"$group": {"_id": "$package_manager", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 15}
        ]
        package_managers = await collection.aggregate(package_managers_pipeline).to_list(length=None)
        
        confidence_pipeline = [
            {"$group": {"_id": "$metadata.confidence_level", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}}
        ]
        confidence_dist = await collection.aggregate(confidence_pipeline).to_list(length=None)
        confidence_distribution = {item["_id"]: item["count"] for item in confidence_dist}
        
        data_sources_pipeline = [
            {"$unwind": "$credit.sources"},
            {"$group": {"_id": "$credit.sources.data_source", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}}
        ]
        data_sources = await collection.aggregate(data_sources_pipeline).to_list(length=None)
        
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
        monthly_trends = await collection.aggregate(monthly_trends_pipeline).to_list(length=None)
        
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
        
        return {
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
        result = await collection.insert_one(user_data)
        return result.inserted_id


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
        await collection.create_index("username")
        await collection.create_index("login_time")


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
            
            result = await collection.aggregate(pipeline).to_list(None)
            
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
        ).sort("start_time", DESCENDING)
        return await cursor.to_list(length=None)


    async def get_running_tasks(self) -> List[Dict]:
        """Get currently running tasks"""
        collection = await self.get_tasks_collection()
        cursor = collection.find(
            {"status": "running"},
            {"_id": 0}
        ).sort("start_time", DESCENDING)
        return await cursor.to_list(length=None)


    async def get_task_statistics(self, days: int = 7) -> Dict:
        """Get task statistics for recent days"""
        collection = await self.get_tasks_collection()
        start_date = datetime.now() - timedelta(days=days)
        
        cursor = collection.find({
            "start_time": {"$gte": start_date}
        })
        tasks = await cursor.to_list(length=None)
        
        total_tasks = len(tasks)
        completed_tasks = len([t for t in tasks if t['status'] == 'completed'])
        failed_tasks = len([t for t in tasks if t['status'] == 'failed'])
        running_tasks = len([t for t in tasks if t['status'] == 'running'])
        
        total_sources_crawled = sum(t.get('total_sources', 0) for t in tasks)
        total_success_sources = sum(t.get('success_sources', 0) for t in tasks)
        total_failed_sources = sum(t.get('failed_sources', 0) for t in tasks)
        
        total_intelligence = sum(
            t.get('merger_result', {}).get('merged_count', 0) 
            for t in tasks if t.get('merger_result')
        )
        
        total_packages_collected = sum(
            t.get('collector_result', {}).get('collect_success', 0)
            for t in tasks if t.get('collector_result')
        )
        
        return {
            "period_days": days,
            "total_tasks": total_tasks,
            "completed_tasks": completed_tasks,
            "failed_tasks": failed_tasks,
            "running_tasks": running_tasks,
            "success_rate": round(completed_tasks / total_tasks * 100, 2) if total_tasks > 0 else 0,
            "total_sources_crawled": total_sources_crawled,
            "total_success_sources": total_success_sources,
            "total_failed_sources": total_failed_sources,
            "source_success_rate": round(total_success_sources / total_sources_crawled * 100, 2) if total_sources_crawled > 0 else 0,
            "total_intelligence_merged": total_intelligence,
            "total_packages_collected": total_packages_collected,
            "latest_task": tasks[0] if tasks else None
        }


    async def get_source_performance(self, days: int = 30) -> List[Dict]:
        """Get performance statistics for each source"""
        collection = await self.get_tasks_collection()
        start_date = datetime.now() - timedelta(days=days)
        
        cursor = collection.find({
            "start_time": {"$gte": start_date},
            "status": {"$in": ["completed", "failed"]}
        })
        tasks = await cursor.to_list(length=None)
        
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