"""API Routes Package"""

from .auth_routes import router as auth_router
from .intelliradar_routes import router as intelliradar_router
from .intelliradar_task_routes import router as intelliradar_task_router
from .pkgguard_routes import router as pkgguard_router
from .pkgmonitor_task_routes import router as pkgmonitor_task_router
from .article_routes import router as article_router

__all__ = [
    "auth_router",
    "intelliradar_router",
    "intelliradar_task_router",
    "pkgguard_router",
    "pkgmonitor_task_router",
    "article_router"
]
