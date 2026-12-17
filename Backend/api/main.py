"""MaliVerse Backend API Main Application"""

import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from datetime import datetime, timezone

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from .database import db_manager
from .routes.auth_routes import router as auth_router
from .routes.intelliradar_routes import router as intelliradar_router
from .routes.intelliradar_task_routes import router as intelliradar_task_router
from .routes.pkgguard_routes import router as pkgguard_router
from .routes.pkgmonitor_task_routes import router as pkgmonitor_task_router
from .routes.vuln_task_routes import router as vuln_task_router
from .routes.vuln_routes import router as vuln_router
from .routes.user_detect_routes import router as user_detect_router
from .routes.admin_routes import router as admin_router
from .routes.config_routes import router as config_router
from .routes.log_routes import router as log_router
from .routes.skillguard_routes import router as skillguard_router
from .routes.skillmonitor_task_routes import router as skillmonitor_task_router
from .routes.article_routes import router as article_router
from loguru import logger

# Rate limiter
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="MaliVerse Backend API",
    description="Unified Backend API for IntelliRadar Threat Intelligence and PkgGuard Detection",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


def custom_openapi():
    """Custom OpenAPI schema for Swagger Codegen compatibility"""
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


# --- Security Headers Middleware ---
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        # HSTS - only set if behind HTTPS reverse proxy
        if os.getenv("ENABLE_HSTS", "false").lower() == "true":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


app.add_middleware(SecurityHeadersMiddleware)


# --- CORS ---
ALLOWED_ORIGINS = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:3000,http://frontend:3000,http://localhost:6443"
).split(",")

# Add production origin if set
PRODUCTION_ORIGIN = os.getenv("PRODUCTION_ORIGIN", "")
if PRODUCTION_ORIGIN:
    ALLOWED_ORIGINS.append(PRODUCTION_ORIGIN)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


# --- Global Exception Handler ---
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.method} {request.url.path}: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )


# --- Routers ---
app.include_router(auth_router)
app.include_router(intelliradar_router)
app.include_router(intelliradar_task_router)
app.include_router(pkgguard_router)
app.include_router(pkgmonitor_task_router)
app.include_router(user_detect_router)
app.include_router(admin_router)
app.include_router(config_router)
app.include_router(log_router)
app.include_router(skillguard_router)
app.include_router(skillmonitor_task_router)
app.include_router(vuln_task_router)
app.include_router(vuln_router)
app.include_router(article_router)


@app.on_event("startup")
async def startup_event():
    """Initialize database connection on application startup"""
    try:
        await db_manager.connect_async()
        await db_manager.ensure_indexes()

        # Seed platform config defaults (idempotent; never overwrites admin changes)
        await db_manager.ensure_default_settings()

        # Bootstrap admin accounts (idempotent; survives DB restores).
        # Emails come ONLY from the ADMIN_EMAILS env (set in .env / compose) —
        # no hardcoded fallback in source. ensure_admin_users only promotes
        # accounts that ALREADY exist (it never creates accounts), so it cannot
        # grant admin to an unregistered email. Configure ADMIN_EMAILS with
        # emails you already control/registered.
        admin_emails = [e.strip() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()]
        if admin_emails:
            await db_manager.ensure_admin_users(admin_emails)

        # Scheduled log retention: delete logs older than settings.logs.retention_days
        # (default 30) once a day. Keeps the 17G+ SkillGuard log/report growth in check.
        import asyncio
        from . import log_manager

        async def _log_retention_loop():
            while True:
                try:
                    policy = await db_manager.get_setting("logs", {}) or {}
                    if policy.get("auto_cleanup", True):
                        days = int(policy.get("retention_days", 30))
                        # Offload the blocking filesystem cleanup to a thread.
                        result = await asyncio.to_thread(log_manager.cleanup_old, days)
                        if result.get("deleted_files"):
                            logger.info(f"[log-retention] {result}")
                except Exception as e:
                    logger.warning(f"[log-retention] cycle failed: {e}")
                await asyncio.sleep(86400)  # daily

        asyncio.create_task(_log_retention_loop())

        # Pipeline tasks left 'running' with no result long past their normal length
        # (restart / DB outage) -> failed, so the pipeline page shows only real running tasks.
        from .stale_tasks import fail_stale_tasks

        async def _stale_task_loop():
            while True:
                try:
                    done = await fail_stale_tasks(db_manager.async_db)
                    if done:
                        logger.info(f"[stale-tasks] marked failed: {done}")
                except Exception as e:
                    logger.warning(f"[stale-tasks] cycle failed: {e}")
                await asyncio.sleep(600)  # every 10 min

        asyncio.create_task(_stale_task_loop())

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
            "pkgguard": "/api/pkgguard",
            "intelliradar_tasks": "/api/intelliradar/tasks",
            "pkgmonitor_tasks": "/api/pkgmonitor/tasks",
            "user_detect": "/api/userdetect",
            "skillguard": "/api/skillguard",
            "skillmonitor_tasks": "/api/skillmonitor/tasks",
            "admin": "/api/admin",
            "articles": "/api/articles"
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
