"""IntelliRadar API Models"""

from datetime import datetime, timezone
from typing import List, Optional, Dict, Any, Annotated, Union
from pydantic import BaseModel, Field, EmailStr, ConfigDict
from bson import ObjectId


PyObjectId = Annotated[str, Field(...)]


class Source(BaseModel):
    """Threat intelligence source"""
    discoverer: Union[List[str], str] = ""
    data_source: str = ""
    discovery_date: Any = None
    source_link: Optional[str] = None


class Credit(BaseModel):
    """Threat intelligence credit information"""
    sources: List[Source]
    collected_at: datetime


class Reference(BaseModel):
    """Reference link"""
    url: str
    type: str


class ThreatInfo(BaseModel):
    """Threat information"""
    attack_methods: List[str] = []
    attack_vectors: List[str] = []
    targets: List[str] = []


class PatchInfo(BaseModel):
    """Patch information"""
    fix_method: str
    patch_available: bool = False
    patch_url: Optional[str] = None


class Metadata(BaseModel):
    """Metadata"""
    created_at: datetime
    last_updated: datetime
    data_quality_score: float
    confidence_level: str


class ThreatIntelligence(BaseModel):
    """Threat intelligence main model"""
    id: Optional[str] = Field(default=None, alias="_id")
    threat_id: str = Field(..., alias="id")
    package_name: str
    package_manager: str
    package_versions: Union[List[str], str] = []
    repository_url: List[str] = []
    credit: Credit
    references: List[Reference] = []
    threat_info: ThreatInfo
    patch_info: Optional[PatchInfo] = None
    indicators_of_compromise: List[str] = []
    metadata: Metadata

    model_config = ConfigDict(
        populate_by_name=True,
        arbitrary_types_allowed=True,
        json_encoders={ObjectId: str},
        str_strip_whitespace=True
    )


class UserBase(BaseModel):
    """User base information"""
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    full_name: Optional[str] = None
    is_active: bool = True
    view_limit: int = Field(default=500, ge=1, le=100000)
    detection_quota: int = Field(default=10, ge=0)
    role: str = Field(default="user")  # user / admin
    auth_provider: str = Field(default="local")  # local / google / both
    google_id: Optional[str] = None
    avatar_url: Optional[str] = None


class UserCreate(UserBase):
    """User creation model"""
    password: str = Field(..., min_length=6)


class UserRegisterRequest(BaseModel):
    """User registration request.

    Note: view_limit / detection_quota are intentionally NOT accepted here —
    they are server-controlled defaults and only admins can change them.
    """
    email: EmailStr
    password: str = Field(..., min_length=6)
    full_name: Optional[str] = None


class GoogleLoginRequest(BaseModel):
    """Google login request"""
    credential: str = Field(..., description="Google ID token (JWT)")


class UserUpdate(BaseModel):
    """User update model"""
    email: Optional[EmailStr] = None
    full_name: Optional[str] = None
    is_active: Optional[bool] = None


class UserInDB(UserBase):
    """User model in database"""
    id: Optional[str] = Field(default=None, alias="_id")
    hashed_password: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_login: Optional[datetime] = None

    model_config = ConfigDict(
        populate_by_name=True,
        arbitrary_types_allowed=True,
        json_encoders={ObjectId: str}
    )


class User(UserBase):
    """User model returned to client"""
    id: str
    created_at: datetime
    last_login: Optional[datetime] = None
    avatar_url: Optional[str] = None


class Token(BaseModel):
    """Access token"""
    access_token: str
    token_type: str


class TokenData(BaseModel):
    """Token data"""
    username: Optional[str] = None


class ThreatListResponse(BaseModel):
    """Threat list response"""
    threats: List[ThreatIntelligence]
    total: int
    page: int
    page_size: int
    total_pages: int


class SearchQuery(BaseModel):
    """Search query parameters"""
    query: Optional[str] = None
    package_manager: Optional[str] = None
    confidence_level: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    attack_methods: Optional[List[str]] = None


class PackageQuery(BaseModel):
    """Package query parameters"""
    package_name: str = Field(..., description="Package name (required)")
    package_manager: str = Field(..., description="Package manager (required)")
    package_versions: Optional[str] = Field(None, description="Package version (optional)")


class StatisticsResponse(BaseModel):
    """Statistics response"""
    total_threats: int
    package_managers: List[Dict[str, Any]]
    confidence_distribution: Dict[str, int]
    recent_updates: List[Dict[str, Any]]
    data_sources: List[Dict[str, Any]]
    monthly_trends: Optional[List[Dict[str, Any]]] = []


class APIResponse(BaseModel):
    """General API response"""
    success: bool
    message: str
    data: Optional[Any] = None


class PaginationParams(BaseModel):
    """Pagination parameters"""
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)


class SortParams(BaseModel):
    """Sort parameters"""
    sort_by: str = "metadata.last_updated"
    sort_order: Annotated[str, Field(default="desc", pattern="^(asc|desc)$")]
