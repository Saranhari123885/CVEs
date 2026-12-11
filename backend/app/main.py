"""TechStack CVE Watch - FastAPI Application Entrypoint."""

from contextlib import asynccontextmanager
import asyncio
import logging

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.deps import rate_limit_guard
from app.api.routes import auth, browser_push, cves, dashboard, inventory, operations, realtime, reports, telegram, users
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.database.session import session_scope
from app.scheduler.monitor import start_scheduler, stop_scheduler
from app.services.bootstrap import bootstrap_application
from app.services.realtime_notifications import (
    realtime_broker,
    recover_stale_outbox_events,
    set_application_live,
    trigger_async_outbox_worker,
    wait_for_outbox_worker,
)


settings = get_settings()
configure_logging(settings.LOG_LEVEL)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_live_whatsapp_startup()
    settings.validate_telegram_startup()
    realtime_broker.set_event_loop(asyncio.get_running_loop())
    with session_scope() as db:
        bootstrap_application(db, auto_import_raw_inventory=True)
        recover_stale_outbox_events(db)
    if settings.SCHEDULER_ENABLED and settings.LIVE_ALERT_DELIVERY_ENABLED:
        set_application_live(True)
        trigger_async_outbox_worker()
        start_scheduler()
    else:
        set_application_live(False)
        logger.info(
            "Automated live alert delivery paused (SCHEDULER_ENABLED=%s, LIVE_ALERT_DELIVERY_ENABLED=%s); monitoring data will be stored without sending external alerts.",
            settings.SCHEDULER_ENABLED,
            settings.LIVE_ALERT_DELIVERY_ENABLED,
        )
    yield
    set_application_live(False)
    realtime_broker.set_event_loop(None)
    stop_scheduler()
    wait_for_outbox_worker(timeout=3.0)


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Standalone Organizational CVE Intelligence & Vulnerability Early-Warning Platform",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.DEBUG else None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none';",
    )
    if request.url.path.startswith(("/api/v1/auth", "/api/v1/users")):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    if settings.APP_ENV.strip().lower() == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.exception_handler(Exception)
async def safe_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred. Contact system administrator."},
    )


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok", "app": settings.APP_NAME, "version": settings.APP_VERSION}


api_deps = [Depends(rate_limit_guard)]
app.include_router(auth.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(users.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(dashboard.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(inventory.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(cves.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(operations.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(reports.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(telegram.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(browser_push.router, prefix="/api/v1", dependencies=api_deps)
app.include_router(realtime.router, prefix="/api/v1", dependencies=api_deps)

