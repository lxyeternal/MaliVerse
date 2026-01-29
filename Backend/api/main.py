"""MaliVerse Backend API Main Application"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from datetime import datetime, timezone

from .database import db_manager
from .routes.auth_routes import router as auth_router
from .routes.intelliradar_routes import router as intelliradar_router
from .routes.intelliradar_task_routes import router as intelliradar_task_router
from .routes.pyguard_routes import router as pyguard_router
from .routes.monitor_task_routes import router as monitor_task_router
from .routes.user_detect_routes import router as user_detect_router
from .routes.admin_routes import router as admin_router
from .routes.skillguard_routes import router as skillguard_router
from .routes.skillguard_task_routes import router as skillguard_task_router
from loguru import logger

app = FastAPI(
    title="MaliVerse Backend API",
    description="Unified Backend API for IntelliRadar Threat Intelligence and PyGuard Detection",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)


def custom_openapi():
    """自定义 OpenAPI schema，强制使用 OpenAPI 3.0.2 以兼容 Swagger Codegen"""
    if app.openapi_schema:
        return app.openapi_schema
    openapi_schema = get_openapi(
        title=app.title,
        version=app.version,
        openapi_version="3.0.2",
        description=app.description,
        routes=app.routes,
    )
    app.openapi_schema = openapi_schema
    return app.openapi_schema


app.openapi = custom_openapi

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://frontend:3000",
        "http://27.54.47.51:6443",
        "http://localhost:6443"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(intelliradar_router)
app.include_router(intelliradar_task_router)
app.include_router(pyguard_router)
app.include_router(monitor_task_router)
app.include_router(user_detect_router)
app.include_router(admin_router)
app.include_router(skillguard_router)
app.include_router(skillguard_task_router)


@app.on_event("startup")
async def startup_event():
    """Initialize database connection on application startup"""
    try:
        await db_manager.connect_async()
        logger.info("MaliVerse Backend API started successfully")
    except Exception as e:
        logger.error(f"Application startup failed: {e}")
        raise


@app.on_event("shutdown")
async def shutdown_event():
    """Clean up resources on application shutdown"""
    await db_manager.close_async()
    logger.info("MaliVerse Backend API has been closed")


@app.get("/api/health")
async def health_check():
    """Health check"""
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc)}


@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "MaliVerse Backend API is running",
        "docs": "/api/docs",
        "version": "2.0.0",
        "modules": {
            "auth": "/api/auth",
            "threats": "/api/threats",
            "pyguard": "/api/pyguard",
            "intelliradar_tasks": "/api/intelliradar/tasks",
            "monitor_tasks": "/api/monitor/tasks",
            "user_detect": "/api/userdetect",
            "skillguard": "/api/skillguard",
            "skillguard_tasks": "/api/skillguard/tasks",
            "admin": "/api/admin"
        }
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "api.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )