"""IntelliRadar Threat Intelligence Routes"""

from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.responses import JSONResponse
from datetime import datetime, timezone
from typing import List, Optional
from pydantic import ValidationError
import os

from ..models import (
    ThreatIntelligence, ThreatListResponse, SearchQuery, PackageQuery,
    UserInDB, PaginationParams, SortParams
)
from ..database import db_manager
from ..auth import get_optional_current_user
from loguru import logger

MAX_FREE_ITEMS = int(os.getenv("FREE_USER_MAX_ITEMS", "200"))
DEFAULT_AUTH_VIEW_LIMIT = int(os.getenv("DEFAULT_USER_VIEW_LIMIT", "500"))

router = APIRouter(prefix="/api", tags=["Threat Intelligence"])


@router.get("/threats", response_model=ThreatListResponse)
async def get_threats(
    pagination: PaginationParams = Depends(),
    sort: SortParams = Depends(),
    package_manager: Optional[str] = None,
    confidence_level: Optional[str] = None,
    package_name: Optional[str] = None,
    data_source: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    current_user: Optional[UserInDB] = Depends(get_optional_current_user)
):
    """Get threat intelligence list"""
    try:
        # Map frontend filter values to regex patterns covering all DB variants
        _PM_PATTERNS = {
            "npm": "^npm$",
            "pypi": "^(pypi|pip)$",
            "rubygems": "^(rubygems?|gem)$",
            "nuget": "^nuget$",
            "skill": "^(skill|skills\\.sh|clawhub|openclaw)$",
            "maven": "^(maven|maven central)$",
            "vscode": "^(vscode|vsix|vsc|vs\\s*code|open\\s*vsx).*",
            "github": "^github",
            "go": "^go$",
            "docker": "^docker",
            "crates.io": "^(crates\\.io|rust\\s*crate)$",
            "composer": "^(composer|packagist)",
            "mcp": "^mcp$",
        }

        filter_dict = {}
        if package_manager:
            pattern = _PM_PATTERNS.get(package_manager.lower())
            if pattern:
                filter_dict["package_manager"] = {"$regex": pattern, "$options": "i"}
            else:
                filter_dict["package_manager"] = {"$regex": f"^{package_manager}$", "$options": "i"}
        if confidence_level:
            filter_dict["metadata.confidence_level"] = {"$regex": f"^{confidence_level}$", "$options": "i"}
        if package_name:
            filter_dict["package_name"] = {"$regex": package_name, "$options": "i"}
        if data_source:
            filter_dict["credit.sources.data_source"] = {"$regex": f"^{data_source}$", "$options": "i"}
        
        if date_from or date_to:
            date_filter = {}
            if date_from:
                date_filter["$gte"] = date_from
            if date_to:
                date_filter["$lte"] = date_to
            if date_filter:
                filter_dict["metadata.last_updated"] = date_filter
        
        sort_order = -1 if sort.sort_order == "desc" else 1
        sort_dict = {sort.sort_by: sort_order}
        
        skip = (pagination.page - 1) * pagination.page_size
        
        if current_user:
            user_limit = current_user.view_limit or DEFAULT_AUTH_VIEW_LIMIT
            max_allowed_total = user_limit
        else:
            user_limit = MAX_FREE_ITEMS
            max_allowed_total = MAX_FREE_ITEMS
        
        if skip >= user_limit:
            if current_user:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"You have reached your viewing limit ({user_limit} items). Upgrade your account for more access."
                )
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Login required to view more than {MAX_FREE_ITEMS} items. Please sign in or register."
                )
        
        remaining = user_limit - skip
        effective_limit = min(pagination.page_size, remaining)
        
        if effective_limit <= 0:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You have reached the viewing limit for your account."
            )
        
        threats, total = await db_manager.get_threats_paginated(
            skip=skip,
            limit=effective_limit,
            filter_dict=filter_dict,
            sort_dict=sort_dict
        )
        
        permitted_total = min(total, max_allowed_total)
        total_pages = (permitted_total + pagination.page_size - 1) // pagination.page_size if permitted_total else 0
        
        valid_threats = []
        skipped = 0
        for threat in threats:
            try:
                valid_threats.append(ThreatIntelligence(**threat))
            except ValidationError as ve:
                skipped += 1
                logger.warning(
                    "Skipping threat record due to validation error | id={} | error={}",
                    threat.get("id") or threat.get("mongo_id") or threat.get("_id"),
                    ve.errors(),
                )
            except Exception as ve:
                skipped += 1
                logger.warning(
                    "Skipping threat record due to unexpected error | id={} | error={}",
                    threat.get("id") or threat.get("mongo_id") or threat.get("_id"),
                    ve,
                )

        adjusted_total = max(permitted_total - skipped, 0)
        response_total = adjusted_total

        return ThreatListResponse(
            threats=valid_threats,
            total=response_total,
            page=pagination.page,
            page_size=pagination.page_size,
            total_pages=total_pages if skipped == 0 else (adjusted_total + pagination.page_size - 1) // pagination.page_size if adjusted_total else 0
        )
        
    except Exception as e:
        logger.error(f"Failed to get threat intelligence list: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to get threat intelligence"
        )


@router.get("/threats/latest")
async def get_latest_threats():
    """Get latest 10 malicious packages"""
    try:
        logger.info("Getting latest threats...")
        threats = await db_manager.get_latest_threats(limit=10)
        logger.info(f"Found {len(threats)} threats")
        
        latest_packages = []
        for threat in threats:
            package_info = {
                "id": str(threat.get("_id")),
                "package_name": threat.get("package_name", "Unknown"),
                "package_manager": threat.get("package_manager", "Unknown"),
                "version": threat.get("package_versions", ["Unknown"]) if threat.get("package_versions") else ["Unknown"],
                "collected_time": threat.get("metadata", {}).get("last_updated") or threat.get("metadata", {}).get("created_at"),
                "confidence_level": threat.get("metadata", {}).get("confidence_level", "unknown")
            }
            latest_packages.append(package_info)
        
        return JSONResponse(content={"latest_packages": latest_packages})
        
    except Exception as e:
        logger.error(f"Failed to get latest threats: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to get latest threats"
        )


@router.get("/threats/trends")
async def get_threat_trends(
    package_manager: Optional[str] = None
):
    """Get threat discovery trends by month from 2020 to present"""
    try:
        valid_managers = [
            'npm', 'pypi', 'rubygems', 'nuget', 'skill', 'maven',
            'vscode', 'github', 'go', 'docker', 'crates.io', 'composer', 'mcp',
        ]
        if package_manager and package_manager.lower() not in valid_managers:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid package_manager. Must be one of: {', '.join(valid_managers)}"
            )
        
        trends = await db_manager.get_threat_trends(
            package_manager=package_manager.lower() if package_manager else None
        )
        
        return JSONResponse(content=trends)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get threat trends: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to get threat trends"
        )


@router.get("/threats/{threat_id}", response_model=ThreatIntelligence)
async def get_threat_detail(
    threat_id: str,
    current_user: Optional[UserInDB] = Depends(get_optional_current_user)
):
    """Get threat intelligence details"""
    try:
        threat = await db_manager.get_threat_by_id(threat_id)
        if not threat:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Threat intelligence not found"
            )
        
        return ThreatIntelligence(**threat)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get threat intelligence details: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to get threat intelligence details"
        )


@router.post("/threats/search", response_model=List[ThreatIntelligence])
async def search_threats(
    search_query: SearchQuery,
    current_user: Optional[UserInDB] = Depends(get_optional_current_user)
):
    """Search threat intelligence"""
    try:
        filters = {}
        
        if search_query.package_manager:
            filters["package_manager"] = {"$regex": f"^{search_query.package_manager}$", "$options": "i"}
        
        if search_query.confidence_level:
            filters["metadata.confidence_level"] = {"$regex": f"^{search_query.confidence_level}$", "$options": "i"}
        
        if search_query.date_from or search_query.date_to:
            date_filter = {}
            if search_query.date_from:
                date_from_str = search_query.date_from.isoformat() if hasattr(search_query.date_from, 'isoformat') else str(search_query.date_from)
                date_filter["$gte"] = date_from_str
            if search_query.date_to:
                date_to_str = search_query.date_to.isoformat() if hasattr(search_query.date_to, 'isoformat') else str(search_query.date_to)
                date_filter["$lte"] = date_to_str
            filters["metadata.created_at"] = date_filter
        
        if search_query.attack_methods:
            filters["threat_info.attack_methods"] = {"$in": search_query.attack_methods}
        
        if current_user:
            allowed_total = current_user.view_limit or DEFAULT_AUTH_VIEW_LIMIT
        else:
            allowed_total = MAX_FREE_ITEMS
        
        raw_threats = await db_manager.search_threats(
            query=search_query.query,
            filters=filters
        )
        
        threats = []
        for threat in raw_threats:
            if len(threats) >= allowed_total:
                break
            try:
                threats.append(ThreatIntelligence(**threat))
            except ValidationError as ve:
                logger.warning(
                    "Skipping threat in search results due to validation error | id={} | error={}",
                    threat.get("id") or threat.get("mongo_id") or threat.get("_id"),
                    ve.errors(),
                )
            except Exception as ve:
                logger.warning(
                    "Skipping threat in search results due to unexpected error | id={} | error={}",
                    threat.get("id") or threat.get("mongo_id") or threat.get("_id"),
                    ve,
                )
        
        return threats
        
    except Exception as e:
        logger.error(f"Failed to search threat intelligence: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to search threat intelligence"
        )


@router.post("/packages/query", response_model=List[ThreatIntelligence])
async def query_package_details(
    package_query: PackageQuery,
    current_user: Optional[UserInDB] = Depends(get_optional_current_user)
):
    """Query package details by name, manager and version"""
    try:
        logger.info(f"Package query: {package_query.package_name} ({package_query.package_manager}) version: {package_query.package_versions}")
        
        if current_user:
            allowed_total = current_user.view_limit or DEFAULT_AUTH_VIEW_LIMIT
        else:
            allowed_total = MAX_FREE_ITEMS
        
        threats = await db_manager.query_package_details(
            package_name=package_query.package_name,
            package_manager=package_query.package_manager,
            package_versions=package_query.package_versions
        )
        
        if not threats:
            logger.info(f"No matching package found: {package_query.package_name} ({package_query.package_manager})")
            return []
        
        logger.info(f"Found {len(threats)} matching threat records")
        
        threat_objects = []
        for threat in threats:
            if len(threat_objects) >= allowed_total:
                break
            try:
                threat_obj = ThreatIntelligence(**threat)
                threat_objects.append(threat_obj)
            except Exception as e:
                logger.error(f"Failed to convert threat object: {e}")
                continue
        
        return threat_objects
        
    except Exception as e:
        logger.error(f"Failed to query package details: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to query package details: {str(e)}"
        )


@router.post("/public/package/check", response_model=List[ThreatIntelligence])
async def check_package_security(package_query: PackageQuery):
    """Public API for checking package security - No authentication required"""
    try:
        logger.info(f"[PUBLIC API] Package check: {package_query.package_name} ({package_query.package_manager}) version: {package_query.package_versions}")
        
        threats = await db_manager.query_package_details(
            package_name=package_query.package_name,
            package_manager=package_query.package_manager,
            package_versions=package_query.package_versions
        )
        
        if not threats:
            logger.info(f"[PUBLIC API] Package safe: {package_query.package_name} ({package_query.package_manager})")
            return []
        
        logger.info(f"[PUBLIC API] Threats found: {package_query.package_name} - {len(threats)} records")
        
        threat_objects = []
        for threat in threats:
            try:
                threat_obj = ThreatIntelligence(**threat)
                threat_objects.append(threat_obj)
            except Exception as e:
                logger.error(f"[PUBLIC API] Failed to convert threat object: {e}, package: {package_query.package_name}")
                continue
        
        return threat_objects
        
    except Exception as e:
        logger.error(f"[PUBLIC API] Package security check failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Package security check failed: {str(e)}"
        )


@router.get("/statistics")
async def get_statistics():
    """Get statistics information"""
    try:
        stats = await db_manager.get_statistics()
        return JSONResponse(content=stats)
        
    except Exception as e:
        logger.error(f"Failed to get statistics: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to get statistics"
        )
