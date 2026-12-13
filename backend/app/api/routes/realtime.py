"""Real-Time Server-Sent Events (SSE) Stream & Live System Health Diagnostics routes."""

from datetime import datetime, timezone
import asyncio
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
import jwt
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.deps import ACCESS_COOKIE_NAME, get_user_permissions, require_permission
from app.core.config import get_settings
from app.core.security import decode_access_token
from app.database.session import get_db
from app.models.inventory import InventoryImport
from app.models.notifications import BrowserPushSubscription, NotificationOutboxEvent
from app.models.rbac import UserSession
from app.models.system import ApplicationSetting, SyncJob, User
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.scheduler.monitor import get_scheduler_status
from app.services.realtime_notifications import realtime_broker


router = APIRouter(tags=["Real-Time Updates & System Health"])
logger = logging.getLogger(__name__)


def _authenticate_sse_user(
    db: Session,
    token: Optional[str],
    auth_header: Optional[str],
    cookie_token: Optional[str] = None,
) -> User:
    settings = get_settings()
    raw_token = ""
    if auth_header and auth_header.lower().startswith("bearer "):
        raw_token = auth_header.split(None, 1)[1].strip()
    if not raw_token and cookie_token:
        raw_token = cookie_token.strip()
    if not raw_token and token:
        if settings.APP_ENV.strip().lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="URL query tokens are disabled in production; use HttpOnly cookie or Authorization header.",
            )
        raw_token = token.strip()
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required for real-time stream.",
        )
    try:
        payload = decode_access_token(raw_token)
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username:
            raise ValueError("Missing subject")
    except (jwt.PyJWTError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.") from exc

    user = db.scalar(select(User).where(User.username == username, User.is_active == True))  # noqa: E712
    if not user or user.account_status != "ACTIVE" or user.must_change_password:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")
    if "dashboard.view" not in get_user_permissions(db, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Permission 'dashboard.view' required for SSE stream.")
    if jti:
        sess = db.scalar(select(UserSession).where(UserSession.session_uid == jti, UserSession.user_id == user.id))
        now = datetime.now(timezone.utc)
        if not sess or sess.is_revoked:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked.")
        exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
        if exp < now:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired.")
    return user


@router.get("/realtime/events")
async def realtime_sse_stream(
    request: Request,
    token: Optional[str] = Query(default=None),
    once: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Stream real-time alert, notification, and sync events over Server-Sent Events (SSE)."""
    _authenticate_sse_user(db, token, request.headers.get("authorization"), request.cookies.get(ACCESS_COOKIE_NAME))
    realtime_broker.set_event_loop(asyncio.get_running_loop())

    async def event_generator():
        q = realtime_broker.subscribe()
        try:
            hello = {"type": "connected", "data": {"status": "subscribed"}}
            yield f"event: connected\ndata: {json.dumps(hello)}\n\n"
            if once:
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    ev_name = msg.get("type", "message")
                    yield f"event: {ev_name}\ndata: {json.dumps(msg)}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            realtime_broker.unsubscribe(q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/system/health")
def system_health_dashboard(
    current_user: User = Depends(require_permission("system_health.view")),
    db: Session = Depends(get_db),
):
    """Verify real database, scheduler, outbox, Telegram, and Browser Push health."""
    settings = get_settings()

    db_ok = True
    db_err = None
    try:
        db.execute(text("SELECT 1")).scalar()
    except Exception:
        logger.warning("System health DB check failed", exc_info=True)
        db_ok = False
        db_err = "Database connectivity check failed."

    scheduler = get_scheduler_status()

    last_sync = db.scalar(
        select(SyncJob).where(SyncJob.status.in_(("COMPLETED", "PARTIAL"))).order_by(SyncJob.finished_at.desc()).limit(1)
    )
    failed_jobs = db.scalar(select(func.count(SyncJob.id)).where(SyncJob.status == "FAILED")) or 0
    last_import = db.scalar(select(InventoryImport).order_by(InventoryImport.imported_at.desc()).limit(1))

    outbox_pending = db.scalar(
        select(func.count(NotificationOutboxEvent.id)).where(NotificationOutboxEvent.status == "PENDING")
    ) or 0
    outbox_processing = db.scalar(
        select(func.count(NotificationOutboxEvent.id)).where(NotificationOutboxEvent.status == "PROCESSING")
    ) or 0
    outbox_failed = db.scalar(
        select(func.count(NotificationOutboxEvent.id)).where(NotificationOutboxEvent.status == "FAILED")
    ) or 0

    last_success_notif = db.scalar(
        select(NotificationDelivery)
        .where(NotificationDelivery.status == "ACCEPTED")
        .order_by(NotificationDelivery.sent_at.desc())
        .limit(1)
    )
    tg_meta_row = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_runtime_meta"))
    tg_meta = (tg_meta_row.value_json if tg_meta_row and isinstance(tg_meta_row.value_json, dict) else {}) or {}

    tg_approved = db.scalar(
        select(func.count(TelegramRecipient.id)).where(
            TelegramRecipient.status == "APPROVED",
            TelegramRecipient.is_active == True,  # noqa: E712
        )
    ) or 0
    push_active = db.scalar(
        select(func.count(BrowserPushSubscription.id)).where(
            BrowserPushSubscription.status == "ACTIVE",
            BrowserPushSubscription.is_active == True,  # noqa: E712
        )
    ) or 0

    tg_issues = settings.telegram_readiness_issues()
    push_issues = settings.browser_push_readiness_issues()

    return {
        "backend": {"status": "HEALTHY", "app_env": settings.APP_ENV, "version": settings.APP_VERSION},
        "database": {
            "status": "HEALTHY" if db_ok else "UNHEALTHY",
            "dialect": "sqlite" if settings.is_sqlite else "postgresql",
            "error": db_err,
        },
        "scheduler": {
            "status": "RUNNING" if scheduler.get("running") else ("DISABLED" if not settings.SCHEDULER_ENABLED else "STOPPED"),
            "interval_minutes": settings.MONITOR_INTERVAL_MINUTES,
            "next_run_utc": scheduler.get("next_run_utc"),
        },
        "last_cve_sync": {
            "job_uid": last_sync.job_uid if last_sync else None,
            "status": last_sync.status if last_sync else None,
            "finished_at": last_sync.finished_at.isoformat() if last_sync and last_sync.finished_at else None,
        },
        "last_inventory_import": {
            "source_name": last_import.source_name if last_import else None,
            "imported_at": last_import.imported_at.isoformat() if last_import else None,
        },
        "notification_manager": {
            "status": "DEGRADED" if outbox_failed > 0 else "HEALTHY",
            "pending_queue": outbox_pending + outbox_processing,
            "failed_events": outbox_failed,
            "last_successful_notification": (
                last_success_notif.sent_at.isoformat()
                if last_success_notif and last_success_notif.sent_at
                else None
            ),
        },
        "telegram_provider": {
            "enabled": settings.TELEGRAM_ENABLED,
            "status": (
                "HEALTHY"
                if settings.TELEGRAM_ENABLED and not tg_issues and tg_meta.get("connection_ok") is True
                else ("CONFIGURED" if settings.TELEGRAM_ENABLED and not tg_issues else "DISABLED")
            ),
            "bot_username": tg_meta.get("bot_username"),
            "approved_recipients": tg_approved,
            "issues": tg_issues,
        },
        "browser_push_provider": {
            "enabled": settings.BROWSER_PUSH_ENABLED,
            "status": "CONFIGURED" if settings.BROWSER_PUSH_ENABLED and not push_issues else "DISABLED",
            "active_subscriptions": push_active,
            "issues": push_issues,
        },
        "failed_background_jobs": failed_jobs,
    }

