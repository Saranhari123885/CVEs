"""Browser Push (VAPID), Unified Notification Policy, User Preferences, and Outbox Queue routes."""

from datetime import datetime, timedelta, timezone
import logging
from typing import Dict, Literal, Optional, Union
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_user_permissions, require_permission
from app.core.config import get_settings
from app.core.rbac import normalize_role_name
from app.database.session import get_db
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.notifications import (
    BrowserPushSubscription,
    NotificationOutboxEvent,
    NotificationPreference,
)
from app.models.system import User
from app.models.telegram import NotificationDelivery, TelegramRecipient
from app.services.audit import record_audit_log
from app.services.browser_push_service import (
    WebPushClient,
    build_push_test_payload,
    dispatch_browser_push_for_alert,
    hash_endpoint,
    map_push_delivery_stage,
    mask_endpoint,
    utcnow,
    validate_push_endpoint_url,
    validate_vapid_public_key_format,
)
from app.services.realtime_notifications import (
    get_unified_notification_policy,
    process_pending_outbox_events,
    save_unified_notification_policy,
)
from app.services.telegram_service import mask_chat_id


router = APIRouter(tags=["Browser Push & Notification Policy"])
logger = logging.getLogger(__name__)

DIAGNOSTIC_CATEGORIES = (
    "NOTIFICATION_PERMISSION_DENIED",
    "SERVICE_WORKER_UNSUPPORTED",
    "SERVICE_WORKER_REGISTRATION_FAILED",
    "SERVICE_WORKER_NOT_ACTIVATED",
    "PUSH_API_UNSUPPORTED",
    "VAPID_PUBLIC_KEY_INVALID",
    "PUSH_SERVICE_UNAVAILABLE",
    "PUSH_SUBSCRIPTION_FAILED",
    "BACKEND_REGISTRATION_FAILED",
    "AUTHENTICATION_FAILED",
    "CSRF_VALIDATION_FAILED",
    "DATABASE_REGISTRATION_FAILED",
    "UNKNOWN_REGISTRATION_ERROR",
)


def get_push_client() -> WebPushClient:
    return WebPushClient()


class PushKeysModel(BaseModel):
    p256dh: str = Field(..., min_length=10, max_length=255)
    auth: str = Field(..., min_length=6, max_length=255)


class PushSubscribeRequest(BaseModel):
    endpoint: str = Field(..., min_length=10, max_length=2000)
    keys: PushKeysModel
    device_label: str = Field(default="Web Browser", max_length=128)
    expiration_time: Optional[Union[int, float, str]] = None


class PushDiagnosticRequest(BaseModel):
    diagnostic_category: Literal[
        "NOTIFICATION_PERMISSION_DENIED",
        "SERVICE_WORKER_UNSUPPORTED",
        "SERVICE_WORKER_REGISTRATION_FAILED",
        "SERVICE_WORKER_NOT_ACTIVATED",
        "PUSH_API_UNSUPPORTED",
        "VAPID_PUBLIC_KEY_INVALID",
        "PUSH_SERVICE_UNAVAILABLE",
        "PUSH_SUBSCRIPTION_FAILED",
        "BACKEND_REGISTRATION_FAILED",
        "AUTHENTICATION_FAILED",
        "CSRF_VALIDATION_FAILED",
        "DATABASE_REGISTRATION_FAILED",
        "UNKNOWN_REGISTRATION_ERROR",
    ]
    browser_error_name: Optional[str] = Field(default=None, max_length=80)
    safe_message: str = Field(..., min_length=1, max_length=400)
    registration_stage: str = Field(..., min_length=1, max_length=64)
    correlation_id: Optional[str] = Field(default=None, max_length=64)


class PushUnsubscribeRequest(BaseModel):
    endpoint: Optional[str] = None
    subscription_id: Optional[int] = None


class PushTestRequest(BaseModel):
    subscription_id: Optional[int] = None


class UserPreferenceUpdateRequest(BaseModel):
    telegram_enabled: bool = True
    browser_push_enabled: bool = True
    min_severity: str = Field(default="HIGH", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")
    quiet_hours_enabled: bool = False
    quiet_hours_start: Optional[str] = Field(default="22:00", pattern=r"^\d{2}:\d{2}$")
    quiet_hours_end: Optional[str] = Field(default="07:00", pattern=r"^\d{2}:\d{2}$")


class ChannelPairModel(BaseModel):
    telegram: bool = True
    browser_push: bool = True


class UnifiedPolicyUpdateRequest(BaseModel):
    CRITICAL: ChannelPairModel = ChannelPairModel(telegram=True, browser_push=True)
    HIGH: ChannelPairModel = ChannelPairModel(telegram=True, browser_push=True)
    MEDIUM: ChannelPairModel = ChannelPairModel(telegram=False, browser_push=False)
    LOW: ChannelPairModel = ChannelPairModel(telegram=False, browser_push=False)
    notify_on_escalation: bool = True
    notify_on_status_change: bool = True
    notify_resolved: bool = False
    quiet_hours_enabled: bool = False
    quiet_hours_start: str = Field(default="22:00", pattern=r"^\d{2}:\d{2}$")
    quiet_hours_end: str = Field(default="07:00", pattern=r"^\d{2}:\d{2}$")
    max_retries: int = Field(default=3, ge=1, le=10)


def _serialize_sub(s: BrowserPushSubscription, username: Optional[str] = None) -> Dict[str, object]:
    return {
        "id": s.id,
        "user_id": s.user_id,
        "username": username,
        "masked_endpoint": mask_endpoint(s.endpoint),
        "device_label": s.device_label,
        "status": s.status,
        "is_active": s.is_active,
        "expiration_time": s.expiration_time.isoformat() if s.expiration_time else None,
        "last_success_at": s.last_success_at.isoformat() if s.last_success_at else None,
        "last_error": s.last_error,
        "created_at": s.created_at.isoformat(),
        "updated_at": s.updated_at.isoformat(),
    }


def _parse_expiration_time(raw_val: Optional[Union[int, float, str]]) -> Optional[datetime]:
    if raw_val is None or raw_val == "":
        return None
    try:
        if isinstance(raw_val, (int, float)) or (isinstance(raw_val, str) and raw_val.strip().isdigit()):
            ms = float(raw_val)
            return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
        dt = datetime.fromisoformat(str(raw_val).strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid push subscription expiration_time format.") from exc


@router.get("/push/vapid-public-key")
def get_vapid_public_key(current_user: User = Depends(require_permission("notifications.view"))):
    settings = get_settings()
    pub_key = settings.VAPID_PUBLIC_KEY.strip() if settings.BROWSER_PUSH_ENABLED else ""
    key_ok, key_err, key_len = validate_vapid_public_key_format(pub_key) if pub_key else (False, "Missing", 0)
    issues = list(settings.browser_push_readiness_issues())
    if settings.BROWSER_PUSH_ENABLED and not key_ok and key_err:
        issues.append(key_err)
    return {
        "enabled": settings.BROWSER_PUSH_ENABLED,
        "vapid_configured": bool(settings.VAPID_PUBLIC_KEY.strip() and settings.VAPID_PRIVATE_KEY.strip()),
        "vapid_key_valid": key_ok,
        "vapid_decoded_bytes": key_len,
        "vapid_public_key": pub_key,
        "readiness_issues": issues,
    }


@router.post("/push/diagnostics")
def record_push_registration_diagnostic(
    payload: PushDiagnosticRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    """Record sanitized client-side Browser Push registration diagnostics without logging secrets."""
    corr_id = (payload.correlation_id or f"PUSH-{uuid.uuid4().hex[:10].upper()}").strip()
    now = utcnow()
    safe_msg = payload.safe_message.replace("https://", "[URL] ").strip()[:350]
    logger.warning(
        "Browser Push diagnostic [%s] user=%s category=%s stage=%s err_name=%s",
        corr_id,
        current_user.username,
        payload.diagnostic_category,
        payload.registration_stage,
        payload.browser_error_name or "None",
    )
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="BROWSER_PUSH_DIAGNOSTIC",
        resource_type="BrowserPushSubscription",
        resource_id=corr_id,
        ip_address=request.client.host if request.client else None,
        outcome="FAILED",
        details={
            "correlation_id": corr_id,
            "diagnostic_category": payload.diagnostic_category,
            "browser_error_name": payload.browser_error_name,
            "registration_stage": payload.registration_stage,
            "safe_message": safe_msg,
            "timestamp": now.isoformat(),
        },
    )
    db.commit()
    return {
        "recorded": True,
        "correlation_id": corr_id,
        "diagnostic_category": payload.diagnostic_category,
        "registration_stage": payload.registration_stage,
        "recorded_at": now.isoformat(),
    }


@router.post("/push/subscribe", status_code=201)
def subscribe_browser_push(
    payload: PushSubscribeRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    corr_id = request.headers.get("x-request-id") or f"PUSH-{uuid.uuid4().hex[:10].upper()}"
    ep_ok, ep_err = validate_push_endpoint_url(payload.endpoint)
    if not ep_ok:
        raise HTTPException(status_code=400, detail=ep_err or "Push subscription endpoint must be a valid public HTTPS URL.")

    exp_dt = _parse_expiration_time(payload.expiration_time)
    ep_hash = hash_endpoint(payload.endpoint)
    ua = (request.headers.get("user-agent") or "")[:250] or None

    try:
        existing = db.scalar(select(BrowserPushSubscription).where(BrowserPushSubscription.endpoint_hash == ep_hash))
        if existing:
            if existing.user_id != current_user.id:
                raise HTTPException(status_code=403, detail="Push endpoint is bound to another user account.")
            existing.p256dh_key = payload.keys.p256dh
            existing.auth_key = payload.keys.auth
            existing.device_label = payload.device_label
            existing.user_agent = ua
            existing.expiration_time = exp_dt
            existing.status = "ACTIVE"
            existing.is_active = True
            existing.last_error = None
            sub = existing
        else:
            sub = BrowserPushSubscription(
                user_id=current_user.id,
                endpoint=payload.endpoint.strip(),
                endpoint_hash=ep_hash,
                p256dh_key=payload.keys.p256dh,
                auth_key=payload.keys.auth,
                device_label=payload.device_label,
                user_agent=ua,
                expiration_time=exp_dt,
                status="ACTIVE",
                is_active=True,
            )
            db.add(sub)
            db.flush()

        record_audit_log(
            db,
            actor_username=current_user.username,
            actor_role=current_user.role,
            action="BROWSER_PUSH_SUBSCRIBED",
            resource_type="BrowserPushSubscription",
            resource_id=str(sub.id),
            ip_address=request.client.host if request.client else None,
            details={
                "correlation_id": corr_id,
                "device_label": sub.device_label,
                "masked_endpoint": mask_endpoint(sub.endpoint),
                "reused_existing": existing is not None,
            },
        )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Database error persisting BrowserPushSubscription [%s]", corr_id)
        raise HTTPException(
            status_code=500,
            detail=f"DATABASE_REGISTRATION_FAILED: Unable to save subscription (ref={corr_id}).",
        ) from exc

    out = _serialize_sub(sub, username=current_user.username)
    out["persisted"] = True
    out["correlation_id"] = corr_id
    return out


@router.delete("/push/subscribe")
def unsubscribe_browser_push(
    request: Request,
    payload: Optional[PushUnsubscribeRequest] = None,
    subscription_id: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    target_id = subscription_id or (payload.subscription_id if payload else None)
    target_ep = payload.endpoint if payload else None

    sub = None
    if target_id is not None:
        sub = db.get(BrowserPushSubscription, target_id)
    elif target_ep:
        sub = db.scalar(
            select(BrowserPushSubscription).where(BrowserPushSubscription.endpoint_hash == hash_endpoint(target_ep))
        )
    if not sub:
        raise HTTPException(status_code=404, detail="Push subscription not found.")
    if sub.user_id != current_user.id and normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        raise HTTPException(status_code=403, detail="Cannot disable another user's browser subscription.")

    sub.status = "DISABLED"
    sub.is_active = False
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="BROWSER_PUSH_UNSUBSCRIBED",
        resource_type="BrowserPushSubscription",
        resource_id=str(sub.id),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return _serialize_sub(sub, username=current_user.username)


@router.delete("/push/subscriptions/{subscription_id}")
def delete_push_subscription(
    subscription_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    """Permanently remove a browser push subscription while preserving delivery audit history."""
    sub = db.get(BrowserPushSubscription, subscription_id)
    if not sub:
        raise HTTPException(status_code=404, detail="Push subscription not found.")
    if sub.user_id != current_user.id and normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        raise HTTPException(status_code=403, detail="Cannot remove another user's browser subscription.")

    masked = mask_endpoint(sub.endpoint)
    db.execute(
        update(NotificationDelivery)
        .where(NotificationDelivery.push_subscription_id == sub.id)
        .values(push_subscription_id=None)
    )
    db.delete(sub)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="BROWSER_PUSH_REMOVED",
        resource_type="BrowserPushSubscription",
        resource_id=str(subscription_id),
        ip_address=request.client.host if request.client else None,
        details={"masked_endpoint": masked},
    )
    db.commit()
    return {"removed": True, "id": subscription_id}


@router.get("/push/subscriptions")
def list_push_subscriptions(
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    stmt = select(BrowserPushSubscription, User.username).join(User, BrowserPushSubscription.user_id == User.id)
    counts_stmt = select(BrowserPushSubscription.status, func.count(BrowserPushSubscription.id))
    if scope == "all":
        if "notifications.manage" not in get_user_permissions(db, current_user):
            raise HTTPException(status_code=403, detail="Permission 'notifications.manage' required to view all subscriptions.")
    else:
        stmt = stmt.where(BrowserPushSubscription.user_id == current_user.id)
        counts_stmt = counts_stmt.where(BrowserPushSubscription.user_id == current_user.id)

    rows = db.execute(stmt.order_by(BrowserPushSubscription.updated_at.desc())).all()
    counts_raw = db.execute(counts_stmt.group_by(BrowserPushSubscription.status)).all()
    counts = {st: cnt for st, cnt in counts_raw}
    return {
        "items": [_serialize_sub(sub, username=uname) for sub, uname in rows],
        "counts": {
            "ACTIVE": counts.get("ACTIVE", 0),
            "EXPIRED": counts.get("EXPIRED", 0),
            "DISABLED": counts.get("DISABLED", 0),
        },
    }


@router.post("/push/test")
def send_test_browser_push(
    request: Request,
    payload: Optional[PushTestRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
    wp_client: WebPushClient = Depends(get_push_client),
):
    configured, err = wp_client.is_configured()
    if not configured:
        raise HTTPException(status_code=400, detail=err or "Browser Push is not configured.")

    sub = None
    if payload and payload.subscription_id is not None:
        sub = db.get(BrowserPushSubscription, payload.subscription_id)
        if not sub:
            raise HTTPException(status_code=404, detail="Subscription not found.")
        if sub.user_id != current_user.id and normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
            raise HTTPException(status_code=403, detail="Not authorized to test another user's browser subscription.")
    else:
        sub = db.scalar(
            select(BrowserPushSubscription)
            .where(
                BrowserPushSubscription.user_id == current_user.id,
                BrowserPushSubscription.status == "ACTIVE",
                BrowserPushSubscription.is_active == True,  # noqa: E712
            )
            .order_by(BrowserPushSubscription.updated_at.desc())
            .limit(1)
        )
        if not sub:
            raise HTTPException(status_code=400, detail="No active browser push subscription found for your account.")

    if sub.status != "ACTIVE" or not sub.is_active:
        raise HTTPException(status_code=400, detail=f"Subscription is not ACTIVE (status={sub.status}).")

    test_ref = f"WPTEST-{uuid.uuid4().hex[:8].upper()}"
    msg_payload = build_push_test_payload(current_user.username, test_ref)
    now = utcnow()
    delivery = NotificationDelivery(
        push_subscription_id=sub.id,
        channel="BROWSER_PUSH",
        is_test=True,
        initiated_by=current_user.username,
        test_ref=test_ref,
        severity_label="TEST",
        status="PROCESSING",
        attempt_count=0,
        rendered_message=f"{msg_payload['title']}: {msg_payload['body']}",
        status_history=[{"status": "PENDING", "at": now.isoformat()}, {"status": "PROCESSING", "at": now.isoformat()}],
    )
    db.add(delivery)
    db.flush()

    res = wp_client.send_notification(sub, msg_payload)
    done_at = utcnow()
    delivery.attempt_count = res.attempts
    delivery.status = res.delivery_status
    hist = list(delivery.status_history or [])
    hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
    delivery.status_history = hist

    if res.success:
        delivery.sent_at = done_at
        sub.last_success_at = done_at
        sub.last_error = None
    else:
        delivery.error_message = res.error_message
        sub.last_error = res.error_message
        if res.subscription_expired:
            sub.status = "EXPIRED"
            sub.is_active = False
        if res.delivery_status == "RETRY_PENDING":
            delivery.next_retry_at = done_at + timedelta(seconds=res.retry_after_seconds or 300)

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="BROWSER_PUSH_TEST_SENT",
        resource_type="BrowserPushSubscription",
        resource_id=str(sub.id),
        ip_address=request.client.host if request.client else None,
        outcome="SUCCESS" if res.success else "FAILED",
        details={"test_ref": test_ref, "status": delivery.status, "error": delivery.error_message},
    )
    db.commit()
    return {
        "notification_id": test_ref,
        "notification_type": "TEST_ALERT",
        "is_test": True,
        "initiated_by": current_user.username,
        "test_ref": test_ref,
        "status": delivery.status,
        "delivery_stage": map_push_delivery_stage(delivery.status, subscription_status=sub.status),
        "subscription_status": sub.status,
        "masked_endpoint": mask_endpoint(sub.endpoint),
        "provider_response": (
            "Submitted to Web Push service (submission only, not proof of user view)"
            if delivery.status == "ACCEPTED"
            else (delivery.error_message or delivery.status)
        ),
        "error_message": delivery.error_message,
    }


@router.post("/alerts/{alert_uid}/send-push")
def resend_alert_browser_push(
    alert_uid: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
    wp_client: WebPushClient = Depends(get_push_client),
):
    configured, err = wp_client.is_configured()
    if not configured:
        raise HTTPException(status_code=400, detail=err or "Browser Push is not configured.")
    alert = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    match = db.get(TechnologyCVEMatch, alert.match_id)
    cve = db.get(CVE, match.cve_pk) if match else db.scalar(select(CVE).where(CVE.cve_id == alert.cve_id))
    tech = db.get(Technology, match.technology_id) if match else None
    ra = db.scalar(select(RiskAssessment).where(RiskAssessment.match_id == alert.match_id)) if match else None

    stats = dispatch_browser_push_for_alert(
        db,
        alert=alert,
        cve=cve,
        tech=tech,
        ra=ra,
        push_client=wp_client,
        allow_severity=True,
        is_manual_resend=True,
    )
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="ALERT_BROWSER_PUSH_RESENT",
        resource_type="Alert",
        resource_id=alert.alert_uid,
        ip_address=request.client.host if request.client else None,
        details=stats,
    )
    db.commit()
    return {"alert_uid": alert.alert_uid, **stats}


@router.get("/push/history")
def list_push_history(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    stmt = (
        select(NotificationDelivery, BrowserPushSubscription, User.username, Alert)
        .outerjoin(BrowserPushSubscription, NotificationDelivery.push_subscription_id == BrowserPushSubscription.id)
        .outerjoin(User, BrowserPushSubscription.user_id == User.id)
        .outerjoin(Alert, NotificationDelivery.alert_id == Alert.id)
        .where(NotificationDelivery.channel == "BROWSER_PUSH")
        .order_by(NotificationDelivery.created_at.desc())
        .limit(limit)
    )
    if normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        stmt = stmt.where(BrowserPushSubscription.user_id == current_user.id)
    if status:
        stmt = stmt.where(NotificationDelivery.status == status.upper())
    rows = db.execute(stmt).all()
    return {
        "items": [
            {
                "id": d.id,
                "notification_id": d.test_ref or (a.alert_uid if a else f"NTF-{d.id}"),
                "notification_type": "TEST_ALERT" if (d.is_test or d.test_ref) else "REAL_ALERT",
                "is_test": bool(d.is_test or d.test_ref),
                "initiated_by": d.initiated_by,
                "alert_id": d.alert_id,
                "test_ref": d.test_ref,
                "cve_id": d.cve_id,
                "technology_name": a.technology_name if a else None,
                "severity_label": d.severity_label,
                "username": uname or "Unknown",
                "device_label": s.device_label if s else "Removed Device",
                "masked_endpoint": mask_endpoint(s.endpoint) if s else "****",
                "status": d.status,
                "delivery_stage": map_push_delivery_stage(d.status, subscription_status=s.status if s else None),
                "attempt_count": d.attempt_count,
                "provider_response": (
                    "Submitted to Web Push service"
                    if d.status == "ACCEPTED"
                    else (d.error_message or d.status)
                ),
                "error_message": d.error_message,
                "sent_at": d.sent_at.isoformat() if d.sent_at else None,
                "created_at": d.created_at.isoformat(),
            }
            for d, s, uname, a in rows
        ]
    }


@router.get("/notifications/preferences")
def get_my_notification_preferences(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    pref = db.scalar(select(NotificationPreference).where(NotificationPreference.user_id == current_user.id))
    if not pref:
        return {
            "telegram_enabled": True,
            "browser_push_enabled": True,
            "min_severity": "HIGH",
            "quiet_hours_enabled": False,
            "quiet_hours_start": "22:00",
            "quiet_hours_end": "07:00",
        }
    return {
        "telegram_enabled": pref.telegram_enabled,
        "browser_push_enabled": pref.browser_push_enabled,
        "min_severity": pref.min_severity,
        "quiet_hours_enabled": pref.quiet_hours_enabled,
        "quiet_hours_start": pref.quiet_hours_start or "22:00",
        "quiet_hours_end": pref.quiet_hours_end or "07:00",
    }


@router.put("/notifications/preferences")
def update_my_notification_preferences(
    payload: UserPreferenceUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    pref = db.scalar(select(NotificationPreference).where(NotificationPreference.user_id == current_user.id))
    if not pref:
        pref = NotificationPreference(user_id=current_user.id)
        db.add(pref)
    pref.telegram_enabled = payload.telegram_enabled
    pref.browser_push_enabled = payload.browser_push_enabled
    pref.min_severity = payload.min_severity
    pref.quiet_hours_enabled = payload.quiet_hours_enabled
    pref.quiet_hours_start = payload.quiet_hours_start
    pref.quiet_hours_end = payload.quiet_hours_end

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="NOTIFICATION_PREFERENCES_UPDATED",
        resource_type="NotificationPreference",
        resource_id=str(current_user.id),
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(),
    )
    db.commit()
    return payload.model_dump()


@router.get("/notifications/policy")
def get_notification_policy(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    return {"policy": get_unified_notification_policy(db)}


@router.put("/notifications/policy")
def update_notification_policy(
    payload: UnifiedPolicyUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
):
    policy_data = {
        "channels": {
            "CRITICAL": payload.CRITICAL.model_dump(),
            "HIGH": payload.HIGH.model_dump(),
            "MEDIUM": payload.MEDIUM.model_dump(),
            "LOW": payload.LOW.model_dump(),
        },
        "notify_on_escalation": payload.notify_on_escalation,
        "notify_on_status_change": payload.notify_on_status_change,
        "notify_resolved": payload.notify_resolved,
        "quiet_hours_enabled": payload.quiet_hours_enabled,
        "quiet_hours_start": payload.quiet_hours_start,
        "quiet_hours_end": payload.quiet_hours_end,
        "max_retries": payload.max_retries,
    }
    save_unified_notification_policy(db, policy_data, updated_by=current_user.username)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="UNIFIED_NOTIFICATION_POLICY_UPDATED",
        resource_type="ApplicationSetting",
        resource_id="notification_policy",
        ip_address=request.client.host if request.client else None,
        details=policy_data,
    )
    db.commit()
    return {"status": "UPDATED", "policy": policy_data}


@router.get("/notifications/outbox")
def get_notification_outbox(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
):
    counts_raw = db.execute(
        select(NotificationOutboxEvent.status, func.count(NotificationOutboxEvent.id)).group_by(
            NotificationOutboxEvent.status
        )
    ).all()
    counts = {st: cnt for st, cnt in counts_raw}
    events = db.scalars(
        select(NotificationOutboxEvent).order_by(NotificationOutboxEvent.created_at.desc()).limit(limit)
    ).all()
    return {
        "counts": {
            "PENDING": counts.get("PENDING", 0),
            "PROCESSING": counts.get("PROCESSING", 0),
            "COMPLETED": counts.get("COMPLETED", 0),
            "PARTIAL": counts.get("PARTIAL", 0),
            "FAILED": counts.get("FAILED", 0),
        },
        "items": [
            {
                "id": e.id,
                "event_uid": e.event_uid,
                "event_type": e.event_type,
                "alert_id": e.alert_id,
                "cve_id": e.cve_id,
                "severity": e.severity,
                "priority_level": e.priority_level,
                "status": e.status,
                "attempt_count": e.attempt_count,
                "last_error": e.last_error,
                "processed_at": e.processed_at.isoformat() if e.processed_at else None,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
    }


@router.post("/notifications/outbox/process")
def trigger_outbox_drain(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
):
    summary = process_pending_outbox_events(db)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="OUTBOX_QUEUE_PROCESSED",
        resource_type="NotificationOutboxEvent",
        ip_address=request.client.host if request.client else None,
        details=summary,
    )
    db.commit()
    return summary


@router.get("/notifications/history")
def list_unified_notification_history(
    channel: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    stmt = (
        select(NotificationDelivery, TelegramRecipient, BrowserPushSubscription, Alert)
        .outerjoin(TelegramRecipient, NotificationDelivery.recipient_id == TelegramRecipient.id)
        .outerjoin(BrowserPushSubscription, NotificationDelivery.push_subscription_id == BrowserPushSubscription.id)
        .outerjoin(Alert, NotificationDelivery.alert_id == Alert.id)
        .order_by(NotificationDelivery.created_at.desc())
        .limit(limit)
    )
    if normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        stmt = stmt.where(
            or_(
                TelegramRecipient.user_id == current_user.id,
                BrowserPushSubscription.user_id == current_user.id,
            )
        )
    if channel:
        stmt = stmt.where(NotificationDelivery.channel == channel.upper())
    if status:
        stmt = stmt.where(NotificationDelivery.status == status.upper())
    rows = db.execute(stmt).all()
    items = []
    for d, tg, sub, a in rows:
        is_sim = bool(d.is_test or d.test_ref)
        notif_id = d.test_ref or (a.alert_uid if a else f"NTF-{d.id}")
        target = "Unknown"
        if d.channel == "TELEGRAM" and tg:
            target = f"{tg.full_name} ({mask_chat_id(tg.telegram_chat_id)})"
        elif d.channel == "BROWSER_PUSH" and sub:
            target = f"{sub.device_label} ({mask_endpoint(sub.endpoint)})"

        if d.status == "ACCEPTED":
            if d.channel == "TELEGRAM":
                prov_resp = (
                    f"Accepted by Telegram API (msg_id={d.provider_message_id})"
                    if d.provider_message_id
                    else "Accepted by Telegram API"
                )
            else:
                prov_resp = "Submitted to Web Push service"
        else:
            prov_resp = d.error_message or d.status

        items.append(
            {
                "id": d.id,
                "notification_id": notif_id,
                "notification_type": "TEST_ALERT" if is_sim else "REAL_ALERT",
                "is_test": is_sim,
                "initiated_by": d.initiated_by,
                "channel": d.channel,
                "alert_id": d.alert_id,
                "test_ref": d.test_ref,
                "cve_id": d.cve_id,
                "technology_name": a.technology_name if a else None,
                "severity_label": d.severity_label,
                "target": target,
                "status": d.status,
                "delivery_stage": (
                    map_push_delivery_stage(d.status, subscription_status=sub.status if sub else None)
                    if d.channel == "BROWSER_PUSH"
                    else d.status
                ),
                "attempt_count": d.attempt_count,
                "provider_message_id": d.provider_message_id,
                "provider_response": prov_resp,
                "error_message": d.error_message,
                "sent_at": d.sent_at.isoformat() if d.sent_at else None,
                "created_at": d.created_at.isoformat(),
            }
        )
    return {"items": items}

