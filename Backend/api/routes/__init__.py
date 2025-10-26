"""API Routes Package"""

from .auth_routes import router as auth_router
from .intelliradar_routes import router as intelliradar_router
from .intelliradar_task_routes import router as intelliradar_task_router
from .pyguard_routes import router as pyguard_router
from .monitor_task_routes import router as monitor_task_router

__all__ = [
    "auth_router",
    "intelliradar_router", 
    "intelliradar_task_router",
    "pyguard_router",
    "monitor_task_router"
]
