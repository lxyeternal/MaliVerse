"""
MongoDB Schema Design for IntelliRadar
Replaces file-based storage with MongoDB collections
"""

from pymongo import MongoClient, ASCENDING, DESCENDING
from typing import Dict, List, Optional, Any
from datetime import datetime
import os


class MongoDBSchema:
    """MongoDB schema definitions for IntelliRadar"""
    
    def __init__(self, connection_string: str = None):
        """Initialize MongoDB connection"""
        if connection_string is None:
            connection_string = os.getenv('MONGODB_URL', 'mongodb://localhost:27017/')
        
        self.client = MongoClient(connection_string)
        self.db = self.client.intelliradar
        
        self.links = self.db.intelliradar_links
        self.content = self.db.intelliradar_content
        self.analysis = self.db.intelliradar_analysis
        self.threat_intelligence = self.db.intelliradar_threat
        self.pipeline_tasks = self.db.intelliradar_tasks
        
        self._create_indexes()


    def _create_indexes(self):
        """Create database indexes for optimal query performance"""
        self.links.create_index([("url", ASCENDING)], unique=True)
        self.links.create_index([("source", ASCENDING), ("collected_at", DESCENDING)])
        self.links.create_index([("post_date", DESCENDING)])
        self.links.create_index([("timestamp", ASCENDING)])
        
        self.content.create_index([("timestamp", ASCENDING)], unique=True)
        self.content.create_index([("source", ASCENDING), ("collected_at", DESCENDING)])
        
        self.analysis.create_index([("timestamp", ASCENDING), ("step", ASCENDING)])
        self.analysis.create_index([("source", ASCENDING), ("created_at", DESCENDING)])
        self.analysis.create_index([("step", ASCENDING)])
        # One record per OSV advisory. Records ingested before ossf assigned an ID
        # carry "" and are excluded (the crawler no longer writes them).
        try:
            self.analysis.create_index(
                [("result.OSV ID", ASCENDING)], unique=True, name="osv_id_unique",
                partialFilterExpression={"source": "osv", "result.OSV ID": {"$gt": ""}})
        except Exception as e:
            print(f"⚠️ Could not create unique OSV ID index (duplicates present?): {e}")
        
        self.threat_intelligence.create_index([("id", ASCENDING)], unique=True)
        self.threat_intelligence.create_index([("package_name", ASCENDING)])
        self.threat_intelligence.create_index([("package_manager", ASCENDING)])
        self.threat_intelligence.create_index([("metadata.last_updated", DESCENDING)])
        self.threat_intelligence.create_index([("metadata.confidence_level", ASCENDING)])
        
        self.pipeline_tasks.create_index([("task_id", ASCENDING)], unique=True)
        self.pipeline_tasks.create_index([("start_time", DESCENDING)])
        self.pipeline_tasks.create_index([("status", ASCENDING)])
        self.pipeline_tasks.create_index([("task_type", ASCENDING)])


    def get_link_schema(self) -> Dict:
        """Link document schema"""
        return {
            "_id": "ObjectId",
            "timestamp": "str",
            "source": "str",
            "url": "str",
            "post_date": "str",
            "collected_at": "datetime",
            "status": "str",
            "has_content": "bool",
            "has_analysis": "bool",
        }


    def get_content_schema(self) -> Dict:
        """Content document schema"""
        return {
            "_id": "ObjectId",
            "timestamp": "str",
            "source": "str",
            "url": "str",
            "content": "str",
            "post_date": "str",
            "collected_at": "datetime",
        }


    def get_analysis_schema(self) -> Dict:
        """Analysis document schema"""
        return {
            "_id": "ObjectId",
            "timestamp": "str",
            "source": "str",
            "url": "str",
            "post_date": "str",
            "step": "str",
            "result": "dict",
            "created_at": "datetime",
        }


    def get_threat_intelligence_schema(self) -> Dict:
        """Threat Intelligence document schema"""
        return {
            "_id": "ObjectId",
            "id": "str",
            "package_name": "str",
            "package_manager": "str",
            "package_versions": "list",
            "repository_url": "list",
            
            "credit": {
                "sources": "list",
                "collected_at": "str"
            },
            
            "references": "list",
            
            "threat_info": {
                "attack_methods": "list",
                "attack_vectors": "list",
                "targets": "list",
            },
            
            "patch_info": "dict",
            "indicators_of_compromise": "list",
            
            "metadata": {
                "created_at": "str",
                "last_updated": "str",
                "data_quality_score": "float",
                "confidence_level": "str"
            }
        }


    def get_pipeline_task_schema(self) -> Dict:
        """Pipeline Task document schema"""
        return {
            "_id": "ObjectId",
            "task_id": "str",
            "task_type": "str",
            "trigger_source": "str",
            "start_time": "datetime",
            "end_time": "datetime",
            "status": "str",
            "workers": "int",
            "sources_to_run": "list",
            "total_sources": "int",
            "success_sources": "int",
            "failed_sources": "int",
            "total_duration": "float",
            "source_results": "list",
            "merger_result": "dict",
            "created_at": "datetime",
            "updated_at": "datetime"
        }


    def close(self):
        """Close MongoDB connection"""
        if self.client:
            self.client.close()


class Collections:
    LINKS = "intelliradar_links"
    CONTENT = "intelliradar_content" 
    ANALYSIS = "intelliradar_analysis"
    THREAT_INTELLIGENCE = "intelliradar_threat"
    PIPELINE_TASKS = "intelliradar_tasks"
    SYNC_STATE = "intelliradar_sync_state"


class DocumentStatus:
    PENDING = "pending"
    PROCESSED = "processed" 
    FAILED = "failed"
    SUCCESS = "success"


class AnalysisSteps:
    EXTRACT = "extract"
    RELATION = "relation"
    VERIFY = "verify"


if __name__ == "__main__":
    schema = MongoDBSchema()
    print("MongoDB Schema initialized successfully!")
    print(f"Database: {schema.db.name}")
    print(f"Collections: {schema.db.list_collection_names()}")
    schema.close()
