"""Article/Blog CRUD + image upload API"""

import os
import re
import uuid
import shutil
from datetime import datetime, timezone
from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query, status
from pydantic import BaseModel, Field
from bson import ObjectId
from loguru import logger

from ..auth import get_current_admin_user
from ..database import db_manager
from ..models import UserInDB

router = APIRouter(prefix="/api/articles", tags=["Articles"])

UPLOAD_DIR = "/app/backend/uploads/articles"
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB

CATEGORY_CHOICES = [
    "threat-analysis",
    "ai-security",
    "research",
    "release",
    "tutorial",
]


# --- Pydantic models ---

class ArticleCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    content: str = Field(default="")
    excerpt: str = Field(default="", max_length=500)
    cover_image: str = Field(default="")
    category: str = Field(default="research")
    tags: List[str] = Field(default_factory=list)
    status: str = Field(default="draft")


class ArticleUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=200)
    content: Optional[str] = None
    excerpt: Optional[str] = Field(None, max_length=500)
    cover_image: Optional[str] = None
    category: Optional[str] = None
    tags: Optional[List[str]] = None
    status: Optional[str] = None


# --- Helpers ---

def _slugify(text: str) -> str:
    """Convert title to URL-friendly slug."""
    slug = text.lower().strip()
    slug = re.sub(r'[^\w\s-]', '', slug)
    slug = re.sub(r'[\s_]+', '-', slug)
    slug = re.sub(r'-+', '-', slug)
    slug = slug.strip('-')
    return slug[:80] if slug else "untitled"


def _serialize(doc: dict) -> dict:
    """Convert MongoDB document for JSON response."""
    if "_id" in doc:
        doc["id"] = str(doc["_id"])
        del doc["_id"]
    for key in ("created_at", "updated_at", "published_at"):
        val = doc.get(key)
        if isinstance(val, datetime):
            doc[key] = val.isoformat()
    return doc


# --- Public endpoints ---

@router.get("")
async def list_published_articles(
    page: int = Query(1, ge=1),
    page_size: int = Query(12, ge=1, le=50),
    category: Optional[str] = None,
    search: Optional[str] = None,
):
    """List published articles (public)."""
    col = db_manager.async_db.articles
    query = {"status": "published"}

    if category:
        query["category"] = category
    if search:
        query["title"] = {"$regex": search, "$options": "i"}

    total = await col.count_documents(query)
    cursor = (
        col.find(query)
        .sort("published_at", -1)
        .skip((page - 1) * page_size)
        .limit(page_size)
    )
    articles = [_serialize(doc) async for doc in cursor]

    return {
        "articles": articles,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }


@router.get("/slug/{slug}")
async def get_article_by_slug(slug: str):
    """Get article by slug (public). Increments view count."""
    col = db_manager.async_db.articles
    doc = await col.find_one({"slug": slug, "status": "published"})
    if not doc:
        raise HTTPException(status_code=404, detail="Article not found")

    await col.update_one({"_id": doc["_id"]}, {"$inc": {"view_count": 1}})
    doc["view_count"] = doc.get("view_count", 0) + 1
    return _serialize(doc)


# --- Admin endpoints ---

@router.get("/admin/list")
async def admin_list_articles(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=50),
    admin: UserInDB = Depends(get_current_admin_user),
):
    """List all articles including drafts (admin)."""
    col = db_manager.async_db.articles
    total = await col.count_documents({})
    cursor = (
        col.find({})
        .sort("created_at", -1)
        .skip((page - 1) * page_size)
        .limit(page_size)
    )
    articles = [_serialize(doc) async for doc in cursor]
    return {
        "articles": articles,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }


@router.post("", status_code=201)
async def create_article(
    body: ArticleCreate,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Create a new article (admin)."""
    col = db_manager.async_db.articles
    now = datetime.now(timezone.utc)

    # Generate unique slug
    slug = _slugify(body.title)
    existing = await col.find_one({"slug": slug})
    if existing:
        slug = f"{slug}-{uuid.uuid4().hex[:6]}"

    doc = {
        "title": body.title,
        "slug": slug,
        "content": body.content,
        "excerpt": body.excerpt,
        "cover_image": body.cover_image,
        "category": body.category,
        "tags": body.tags,
        "author_id": admin.id or admin.username,
        "author_name": admin.full_name or admin.username,
        "status": body.status,
        "view_count": 0,
        "created_at": now,
        "updated_at": now,
        "published_at": now if body.status == "published" else None,
    }

    result = await col.insert_one(doc)
    doc["_id"] = result.inserted_id
    return _serialize(doc)


@router.put("/{article_id}")
async def update_article(
    article_id: str,
    body: ArticleUpdate,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Update an article (admin)."""
    col = db_manager.async_db.articles

    if not ObjectId.is_valid(article_id):
        raise HTTPException(status_code=400, detail="Invalid article ID")

    doc = await col.find_one({"_id": ObjectId(article_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Article not found")

    update_fields = {"updated_at": datetime.now(timezone.utc)}
    for field, value in body.model_dump(exclude_none=True).items():
        update_fields[field] = value

    # Regenerate slug if title changed
    if "title" in update_fields and update_fields["title"] != doc.get("title"):
        new_slug = _slugify(update_fields["title"])
        existing = await col.find_one({"slug": new_slug, "_id": {"$ne": ObjectId(article_id)}})
        if existing:
            new_slug = f"{new_slug}-{uuid.uuid4().hex[:6]}"
        update_fields["slug"] = new_slug

    # Set published_at when transitioning to published
    if update_fields.get("status") == "published" and doc.get("status") != "published":
        update_fields["published_at"] = datetime.now(timezone.utc)

    await col.update_one({"_id": ObjectId(article_id)}, {"$set": update_fields})
    updated = await col.find_one({"_id": ObjectId(article_id)})
    return _serialize(updated)


@router.delete("/{article_id}")
async def delete_article(
    article_id: str,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Delete an article and its images (admin)."""
    col = db_manager.async_db.articles

    if not ObjectId.is_valid(article_id):
        raise HTTPException(status_code=400, detail="Invalid article ID")

    doc = await col.find_one({"_id": ObjectId(article_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Article not found")

    # Delete referenced images from disk
    content = doc.get("content", "")
    cover = doc.get("cover_image", "")
    image_urls = re.findall(r'/uploads/articles/[^\s\)\"\']+', content)
    if cover:
        image_urls.append(cover)

    for url in set(image_urls):
        # url format: /uploads/articles/YYYY/MM/file.ext
        # disk path: /app/backend/uploads/articles/YYYY/MM/file.ext
        file_path = f"/app/backend{url}"
        try:
            if os.path.isfile(file_path):
                os.remove(file_path)
        except OSError as e:
            logger.warning(f"Failed to delete image {file_path}: {e}")

    await col.delete_one({"_id": ObjectId(article_id)})
    return {"message": "Article deleted"}


@router.get("/admin/{article_id}")
async def admin_get_article(
    article_id: str,
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Get article by ID (admin, includes drafts)."""
    col = db_manager.async_db.articles

    if not ObjectId.is_valid(article_id):
        raise HTTPException(status_code=400, detail="Invalid article ID")

    doc = await col.find_one({"_id": ObjectId(article_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Article not found")

    return _serialize(doc)


# --- Image upload ---

@router.post("/upload-image")
async def upload_image(
    file: UploadFile = File(...),
    admin: UserInDB = Depends(get_current_admin_user),
):
    """Upload an image for article content (admin)."""
    # Validate extension
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"File type not allowed. Allowed: {', '.join(ALLOWED_EXTENSIONS)}",
        )

    # Validate size
    contents = await file.read()
    if len(contents) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="File too large (max 10MB)")

    # Save to YYYY/MM directory
    now = datetime.now(timezone.utc)
    sub_dir = f"{now.strftime('%Y')}/{now.strftime('%m')}"
    save_dir = os.path.join(UPLOAD_DIR, sub_dir)
    os.makedirs(save_dir, exist_ok=True)

    filename = f"{uuid.uuid4().hex}.{ext}"
    file_path = os.path.join(save_dir, filename)

    with open(file_path, "wb") as f:
        f.write(contents)

    url = f"/uploads/articles/{sub_dir}/{filename}"
    return {"url": url}
