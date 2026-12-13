"""Telegram Bot Notification Configuration, Recipient Registration/Approval, Test Send, and Delivery History routes."""

from collections import defaultdict, deque
from datetime import timedelta, timezone
import time
from typing import Deque, Dict, List, Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_user_permissions, require_permission
from app.core.config import get_settings
from app.core.rbac import normalize_role_name
from app.database.session import get_db
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.system import ApplicationSetting, User
from app.models.telegram import NotificationDelivery, TelegramLinkToken, TelegramRecipient
from app.services.audit import record_audit_log
from app.services.telegram_service import (
    TelegramBotClient,
    build_telegram_cve_alert_from_models,
    format_telegram_test_message,
    generate_link_token,
    get_telegram_policy,
    hash_link_token,
    mask_chat_id,
    record_telegram_status_snapshot,
    retry_pending_telegram_deliveries,
    sanitize_telegram_error,
    utcnow,
    validate_chat_id,
)


router = APIRouter(tags=["Telegram Notifications"])

_link_validation_attempts: Dict[str, Deque[float]] = defaultdict(deque)


def _token_validation_rate_limit(request: Request, max_attempts: int = 20, window_seconds: float = 300.0) -> None:
    """Rate-limit token validation requests to mitigate brute-force attempts on 90-day link tokens."""
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    if len(_link_validation_attempts) > 2000:
        stale = [k for k, dq in _link_validation_attempts.items() if not dq or now - dq[-1] > window_seconds]
        for k in stale:
            _link_validation_attempts.pop(k, None)
    q = _link_validation_attempts[client_ip]
    while q and now - q[0] > window_seconds:
        q.popleft()
    if len(q) >= max_attempts:
        raise HTTPException(
            status_code=429,
            detail="Too many Telegram linking attempts. Please wait before retrying.",
        )
    q.append(now)


def get_telegram_client() -> TelegramBotClient:
    return TelegramBotClient()


class TelegramPolicyUpdateRequest(BaseModel):
    CRITICAL: bool = True
    HIGH: bool = True
    MEDIUM: bool = False
    LOW: bool = False
    notify_on_escalation: bool = True
    notify_on_status_change: bool = True
    notify_resolved: bool = False


class TelegramRegisterRequest(BaseModel):
    link_token: str = Field(..., min_length=8, max_length=128)
    telegram_chat_id: str = Field(..., min_length=4, max_length=32)
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    role_title: str = Field(default="Security Analyst", max_length=128)
    min_priority: str = Field(default="P2", pattern="^(P1|P2|P3|P4)$")
    telegram_username: Optional[str] = Field(default=None, max_length=128)

    @field_validator("telegram_chat_id")
    @classmethod
    def check_chat_id(cls, v: str) -> str:
        return validate_chat_id(v)


class TelegramRecipientDecisionRequest(BaseModel):
    notes: Optional[str] = Field(default=None, max_length=500)
    min_priority: Optional[str] = Field(default=None, pattern="^(P1|P2|P3|P4)$")


class TelegramTestSendRequest(BaseModel):
    recipient_id: int


def _serialize_recipient(r: TelegramRecipient) -> Dict[str, object]:
    return {
        "id": r.id,
        "user_id": r.user_id,
        "full_name": r.full_name,
        "role_title": r.role_title,
        "masked_chat_id": mask_chat_id(r.telegram_chat_id),
        "telegram_username": r.telegram_username,
        "status": r.status,
        "is_active": r.is_active,
        "min_priority": r.min_priority,
        "approved_by": r.approved_by,
        "approved_at": r.approved_at.isoformat() if r.approved_at else None,
        "notes": r.notes,
        "created_at": r.created_at.isoformat(),
        "updated_at": r.updated_at.isoformat(),
    }


@router.get("/telegram/status")
def telegram_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    settings = get_settings()
    policy = get_telegram_policy(db)
    perms = get_user_permissions(db, current_user)
    is_tg_admin = ("notifications.manage" in perms) or ("telegram.manage_recipients" in perms)
    meta_row = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_runtime_meta"))
    runtime_meta = (meta_row.value_json if meta_row and isinstance(meta_row.value_json, dict) else {}) or {}

    last_test_stmt = (
        select(NotificationDelivery)
        .outerjoin(TelegramRecipient, NotificationDelivery.recipient_id == TelegramRecipient.id)
        .where(
            NotificationDelivery.channel == "TELEGRAM",
            NotificationDelivery.test_ref.is_not(None),
        )
        .order_by(NotificationDelivery.created_at.desc())
        .limit(1)
    )
    if not is_tg_admin:
        last_test_stmt = last_test_stmt.where(TelegramRecipient.user_id == current_user.id)
    last_test_row = db.scalar(last_test_stmt)
    last_test = None
    if last_test_row:
        last_test = {
            "test_ref": last_test_row.test_ref,
            "status": last_test_row.status,
            "provider_message_id": last_test_row.provider_message_id,
            "error_message": last_test_row.error_message,
            "timestamp": (last_test_row.sent_at or last_test_row.created_at).isoformat(),
        }

    counts_stmt = select(TelegramRecipient.status, func.count(TelegramRecipient.id))
    if not is_tg_admin:
        counts_stmt = counts_stmt.where(TelegramRecipient.user_id == current_user.id)
    counts_raw = db.execute(counts_stmt.group_by(TelegramRecipient.status)).all()
    recipient_counts = {status_name: count for status_name, count in counts_raw}

    return {
        "enabled": settings.TELEGRAM_ENABLED,
        "token_configured": bool((settings.TELEGRAM_BOT_TOKEN or "").strip()),
        "parse_mode": settings.TELEGRAM_PARSE_MODE,
        "max_retries": settings.TELEGRAM_MAX_RETRIES,
        "link_token_ttl_days": settings.TELEGRAM_LINK_TOKEN_TTL_DAYS,
        "timezone": settings.NOTIFICATION_TIMEZONE,
        "readiness_issues": settings.telegram_readiness_issues(),
        "policy": policy,
        "runtime": {
            "connection_ok": runtime_meta.get("connection_ok"),
            "bot_username": runtime_meta.get("bot_username"),
            "bot_id": runtime_meta.get("bot_id"),
            "last_checked_at": runtime_meta.get("last_checked_at"),
            "last_success_at": runtime_meta.get("last_success_at"),
            "last_error": runtime_meta.get("last_error"),
        },
        "last_test": last_test,
        "recipient_counts": {
            "PENDING": recipient_counts.get("PENDING", 0),
            "APPROVED": recipient_counts.get("APPROVED", 0),
            "REJECTED": recipient_counts.get("REJECTED", 0),
            "DISABLED": recipient_counts.get("DISABLED", 0),
        },
    }


@router.put("/telegram/policy")
def update_telegram_policy(
    payload: TelegramPolicyUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
):
    new_policy = {
        "severities": {
            "CRITICAL": payload.CRITICAL,
            "HIGH": payload.HIGH,
            "MEDIUM": payload.MEDIUM,
            "LOW": payload.LOW,
        },
        "notify_on_escalation": payload.notify_on_escalation,
        "notify_on_status_change": payload.notify_on_status_change,
        "notify_resolved": payload.notify_resolved,
    }
    setting = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_policy"))
    if setting:
        setting.value_json = new_policy
        setting.updated_by = current_user.username
    else:
        db.add(ApplicationSetting(key="telegram_policy", value_json=new_policy, updated_by=current_user.username))

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_POLICY_UPDATED",
        resource_type="ApplicationSetting",
        resource_id="telegram_policy",
        ip_address=request.client.host if request.client else None,
        details=new_policy,
    )
    db.commit()
    return {"status": "UPDATED", "policy": new_policy}


@router.post("/telegram/test-connection")
def test_telegram_connection(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.test")),
    tg_client: TelegramBotClient = Depends(get_telegram_client),
):
    conn_res = tg_client.get_me()
    record_telegram_status_snapshot(db, conn_res)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_CONNECTION_TESTED",
        resource_type="TelegramBot",
        resource_id=conn_res.bot_username or "bot",
        ip_address=request.client.host if request.client else None,
        outcome="SUCCESS" if conn_res.ok else "FAILED",
        details={"ok": conn_res.ok, "bot_username": conn_res.bot_username, "error": conn_res.error_message},
    )
    db.commit()
    return {
        "ok": conn_res.ok,
        "bot_username": conn_res.bot_username,
        "bot_id": conn_res.bot_id,
        "first_name": conn_res.first_name,
        "error_message": conn_res.error_message,
        "checked_at": conn_res.checked_at.isoformat() if conn_res.checked_at else None,
    }


@router.post("/telegram/link-token")
def create_telegram_link_token(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    settings = get_settings()
    ttl_days = settings.TELEGRAM_LINK_TOKEN_TTL_DAYS
    raw_token = generate_link_token()
    expires_at = utcnow() + timedelta(days=ttl_days)
    row = TelegramLinkToken(
        user_id=current_user.id,
        username=current_user.username,
        token_hash=hash_link_token(raw_token),
        token_prefix=raw_token[:10],
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_LINK_TOKEN_CREATED",
        resource_type="TelegramLinkToken",
        resource_id=row.token_prefix,
        ip_address=request.client.host if request.client else None,
        details={"expires_at": expires_at.isoformat(), "ttl_days": ttl_days},
    )
    db.commit()

    meta_row = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == "telegram_runtime_meta"))
    bot_username = None
    if meta_row and isinstance(meta_row.value_json, dict):
        bot_username = meta_row.value_json.get("bot_username")

    return {
        "token_id": row.id,
        "token_prefix": row.token_prefix,
        "link_token": raw_token,
        "ttl_days": ttl_days,
        "expires_at": expires_at.isoformat(),
        "bot_username": bot_username,
        "command_hint": f"/start {raw_token}",
        "instructions": (
            f"1. Open your configured Telegram bot and press Start, or send '/start <token>' to the bot. "
            f"2. Submit registration (or ask Admin to Sync /start Updates). "
            f"3. This single-use invitation expires in {ttl_days} days ({expires_at.strftime('%Y-%m-%d %H:%M UTC')}) "
            "and requires Administrator approval before alerts are delivered."
        ),
    }


def _consume_link_token(db: Session, raw_token: str) -> TelegramLinkToken:
    token_hash = hash_link_token(raw_token)
    tok = db.scalar(select(TelegramLinkToken).where(TelegramLinkToken.token_hash == token_hash))
    if not tok:
        raise HTTPException(status_code=400, detail="Invalid linking token.")
    if tok.revoked_at is not None:
        raise HTTPException(status_code=400, detail="Linking token has been revoked by an administrator.")
    if tok.used_at is not None:
        raise HTTPException(status_code=400, detail="Linking token has already been used.")
    exp = tok.expires_at if tok.expires_at.tzinfo else tok.expires_at.replace(tzinfo=timezone.utc)
    if exp < utcnow():
        raise HTTPException(status_code=400, detail="Linking token has expired. Generate a new token.")
    return tok


@router.get("/telegram/link-tokens")
def list_telegram_link_tokens(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    stmt = select(TelegramLinkToken).order_by(TelegramLinkToken.created_at.desc()).limit(100)
    if normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        stmt = stmt.where(TelegramLinkToken.user_id == current_user.id)
    rows = db.scalars(stmt).all()
    now = utcnow()
    items = []
    for t in rows:
        exp = t.expires_at if t.expires_at.tzinfo else t.expires_at.replace(tzinfo=timezone.utc)
        if t.revoked_at is not None:
            st = "REVOKED"
        elif t.used_at is not None:
            st = "USED"
        elif exp < now:
            st = "EXPIRED"
        else:
            st = "ACTIVE"
        items.append(
            {
                "id": t.id,
                "user_id": t.user_id,
                "username": t.username,
                "token_prefix": t.token_prefix,
                "status": st,
                "created_at": t.created_at.isoformat(),
                "expires_at": exp.isoformat(),
                "used_at": t.used_at.isoformat() if t.used_at else None,
                "revoked_at": t.revoked_at.isoformat() if t.revoked_at else None,
                "revoked_by": t.revoked_by,
            }
        )
    return {"items": items}


@router.post("/telegram/link-tokens/{token_id}/revoke")
def revoke_telegram_link_token(
    token_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    tok = db.get(TelegramLinkToken, token_id)
    if not tok:
        raise HTTPException(status_code=404, detail="Linking token not found.")
    if tok.used_at is not None:
        raise HTTPException(status_code=400, detail="Linking token has already been used.")
    if tok.revoked_at is not None:
        return {"id": tok.id, "status": "REVOKED", "revoked_at": tok.revoked_at.isoformat()}

    tok.revoked_at = utcnow()
    tok.revoked_by = current_user.username
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_LINK_TOKEN_REVOKED",
        resource_type="TelegramLinkToken",
        resource_id=tok.token_prefix,
        ip_address=request.client.host if request.client else None,
        details={"token_id": tok.id, "target_username": tok.username},
    )
    db.commit()
    revoked_at = tok.revoked_at
    return {
        "id": tok.id,
        "status": "REVOKED",
        "revoked_at": revoked_at.isoformat() if revoked_at is not None else None,
        "revoked_by": tok.revoked_by,
    }


@router.post("/telegram/register", status_code=201)
def register_telegram_recipient(
    payload: TelegramRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    """Complete self-service Telegram chat linking with a single-use token (starts as PENDING)."""
    _token_validation_rate_limit(request)
    tok = _consume_link_token(db, payload.link_token)
    if normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN") and tok.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Linking token belongs to a different user.")

    existing = db.scalar(
        select(TelegramRecipient).where(TelegramRecipient.telegram_chat_id == payload.telegram_chat_id)
    )
    if existing:
        raise HTTPException(status_code=409, detail="This Telegram chat ID is already registered.")

    now = utcnow()
    claim = db.execute(
        update(TelegramLinkToken)
        .where(
            TelegramLinkToken.id == tok.id,
            TelegramLinkToken.used_at.is_(None),
            TelegramLinkToken.revoked_at.is_(None),
        )
        .values(used_at=now, used_chat_id=payload.telegram_chat_id)
    )
    if getattr(claim, "rowcount", 0) != 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="Linking token has already been used.")

    rec = TelegramRecipient(
        user_id=tok.user_id,
        full_name=(payload.full_name or tok.username).strip(),
        role_title=payload.role_title,
        telegram_chat_id=payload.telegram_chat_id,
        telegram_username=payload.telegram_username,
        status="PENDING",
        is_active=True,
        min_priority=payload.min_priority,
        notes=f"Registered via single-use link token by {current_user.username}",
    )
    db.add(rec)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="This Telegram chat ID is already registered.") from exc

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_RECIPIENT_REGISTERED",
        resource_type="TelegramRecipient",
        resource_id=str(rec.id),
        ip_address=request.client.host if request.client else None,
        details={"masked_chat_id": mask_chat_id(rec.telegram_chat_id), "status": "PENDING"},
    )
    db.commit()
    return _serialize_recipient(rec)


@router.post("/telegram/sync-start-updates")
def sync_telegram_start_updates(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
    tg_client: TelegramBotClient = Depends(get_telegram_client),
):
    """Inspect recent bot getUpdates messages for '/start <token>' and register PENDING recipients."""
    upd_res = tg_client.get_updates()
    if not upd_res.ok:
        raise HTTPException(status_code=400, detail=upd_res.error_message or "Failed to fetch Telegram updates.")

    created_items: List[Dict[str, object]] = []
    skipped = 0

    for upd in upd_res.updates:
        message = upd.get("message") or {}
        text = (message.get("text") or "").strip()
        chat = message.get("chat") or {}
        sender = message.get("from") or {}
        chat_id_raw = chat.get("id")
        if chat_id_raw is None or not text.startswith("/start "):
            continue

        parts = text.split(None, 1)
        if len(parts) < 2:
            continue
        raw_token = parts[1].strip()
        token_hash = hash_link_token(raw_token)
        tok = db.scalar(select(TelegramLinkToken).where(TelegramLinkToken.token_hash == token_hash))
        if not tok or tok.used_at is not None or tok.revoked_at is not None:
            skipped += 1
            continue
        exp = tok.expires_at if tok.expires_at.tzinfo else tok.expires_at.replace(tzinfo=timezone.utc)
        if exp < utcnow():
            skipped += 1
            continue

        try:
            clean_chat_id = validate_chat_id(str(chat_id_raw))
        except ValueError:
            skipped += 1
            continue

        existing = db.scalar(select(TelegramRecipient).where(TelegramRecipient.telegram_chat_id == clean_chat_id))
        if existing:
            skipped += 1
            continue

        claim = db.execute(
            update(TelegramLinkToken)
            .where(
                TelegramLinkToken.id == tok.id,
                TelegramLinkToken.used_at.is_(None),
                TelegramLinkToken.revoked_at.is_(None),
            )
            .values(used_at=utcnow(), used_chat_id=clean_chat_id)
        )
        if getattr(claim, "rowcount", 0) != 1:
            skipped += 1
            continue

        display_name = " ".join(
            p for p in [sender.get("first_name"), sender.get("last_name")] if p
        ).strip() or tok.username
        rec = TelegramRecipient(
            user_id=tok.user_id,
            full_name=display_name,
            role_title="Security Analyst",
            telegram_chat_id=clean_chat_id,
            telegram_username=sender.get("username"),
            status="PENDING",
            is_active=True,
            min_priority="P2",
            notes="Captured from Telegram /start link token",
        )
        db.add(rec)
        db.flush()
        created_items.append(_serialize_recipient(rec))

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_UPDATES_SYNCED",
        resource_type="TelegramRecipient",
        ip_address=request.client.host if request.client else None,
        details={"registered_count": len(created_items), "skipped": skipped},
    )
    db.commit()
    return {"registered": created_items, "registered_count": len(created_items), "skipped": skipped}


@router.get("/telegram/my-registration")
def get_my_telegram_registration(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    rows = db.scalars(
        select(TelegramRecipient)
        .where(TelegramRecipient.user_id == current_user.id)
        .order_by(TelegramRecipient.created_at.desc())
    ).all()
    return {"items": [_serialize_recipient(r) for r in rows]}


@router.get("/telegram/recipients")
def list_telegram_recipients(
    status: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    stmt = select(TelegramRecipient).order_by(TelegramRecipient.created_at.desc())
    if status:
        stmt = stmt.where(TelegramRecipient.status == status.upper())
    rows = db.scalars(stmt).all()
    return {"items": [_serialize_recipient(r) for r in rows]}


def _transition_recipient(
    *,
    db: Session,
    recipient_id: int,
    new_status: str,
    is_active: bool,
    action_name: str,
    current_user: User,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
) -> Dict[str, object]:
    rec = db.get(TelegramRecipient, recipient_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Telegram recipient not found.")
    rec.status = new_status
    rec.is_active = is_active
    if new_status == "APPROVED":
        rec.approved_by = current_user.username
        rec.approved_at = utcnow()
    if payload:
        if payload.notes is not None:
            rec.notes = payload.notes
        if payload.min_priority is not None:
            rec.min_priority = payload.min_priority

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action=action_name,
        resource_type="TelegramRecipient",
        resource_id=str(rec.id),
        ip_address=request.client.host if request.client else None,
        details={"new_status": new_status, "is_active": is_active, "masked_chat_id": mask_chat_id(rec.telegram_chat_id)},
    )
    db.commit()
    return _serialize_recipient(rec)


@router.post("/telegram/recipients/{recipient_id}/approve")
def approve_telegram_recipient(
    recipient_id: int,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    return _transition_recipient(
        db=db,
        recipient_id=recipient_id,
        new_status="APPROVED",
        is_active=True,
        action_name="TELEGRAM_RECIPIENT_APPROVED",
        current_user=current_user,
        request=request,
        payload=payload,
    )


@router.post("/telegram/recipients/{recipient_id}/reject")
def reject_telegram_recipient(
    recipient_id: int,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    return _transition_recipient(
        db=db,
        recipient_id=recipient_id,
        new_status="REJECTED",
        is_active=False,
        action_name="TELEGRAM_RECIPIENT_REJECTED",
        current_user=current_user,
        request=request,
        payload=payload,
    )


@router.post("/telegram/recipients/{recipient_id}/disable")
def disable_telegram_recipient(
    recipient_id: int,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    return _transition_recipient(
        db=db,
        recipient_id=recipient_id,
        new_status="DISABLED",
        is_active=False,
        action_name="TELEGRAM_RECIPIENT_DISABLED",
        current_user=current_user,
        request=request,
        payload=payload,
    )


@router.post("/telegram/recipients/{recipient_id}/enable")
def enable_telegram_recipient(
    recipient_id: int,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    rec = db.get(TelegramRecipient, recipient_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Telegram recipient not found.")
    if rec.status == "PENDING":
        raise HTTPException(status_code=400, detail="Pending recipients must be explicitly approved first.")
    return _transition_recipient(
        db=db,
        recipient_id=recipient_id,
        new_status="APPROVED",
        is_active=True,
        action_name="TELEGRAM_RECIPIENT_ENABLED",
        current_user=current_user,
        request=request,
        payload=payload,
    )


@router.post("/telegram/recipients/{recipient_id}/revoke")
def revoke_telegram_recipient(
    recipient_id: int,
    request: Request,
    payload: Optional[TelegramRecipientDecisionRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    return _transition_recipient(
        db=db,
        recipient_id=recipient_id,
        new_status="DISABLED",
        is_active=False,
        action_name="TELEGRAM_RECIPIENT_REVOKED",
        current_user=current_user,
        request=request,
        payload=payload,
    )


@router.delete("/telegram/recipients/{recipient_id}")
def delete_telegram_recipient(
    recipient_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("telegram.manage_recipients")),
):
    """Permanently remove a Telegram recipient while preserving historical notification logs."""
    rec = db.get(TelegramRecipient, recipient_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Telegram recipient not found.")

    masked = mask_chat_id(rec.telegram_chat_id)
    full_name = rec.full_name
    db.execute(
        update(NotificationDelivery)
        .where(NotificationDelivery.recipient_id == rec.id)
        .values(recipient_id=None)
    )
    db.delete(rec)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_RECIPIENT_REMOVED",
        resource_type="TelegramRecipient",
        resource_id=str(recipient_id),
        ip_address=request.client.host if request.client else None,
        details={"full_name": full_name, "masked_chat_id": masked},
    )
    db.commit()
    return {"removed": True, "id": recipient_id, "full_name": full_name, "masked_chat_id": masked}


@router.post("/telegram/send-test")
def send_telegram_test_notification(
    payload: TelegramTestSendRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.test")),
    tg_client: TelegramBotClient = Depends(get_telegram_client),
):
    if not tg_client.enabled:
        raise HTTPException(
            status_code=400,
            detail="Telegram integration is disabled (TELEGRAM_ENABLED=false).",
        )
    if not tg_client.bot_token:
        raise HTTPException(
            status_code=400,
            detail="TELEGRAM_BOT_TOKEN is missing.",
        )

    rec = db.get(TelegramRecipient, payload.recipient_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Telegram recipient not found.")
    if rec.status != "APPROVED" or not rec.is_active:
        raise HTTPException(
            status_code=400,
            detail=f"Recipient '{rec.full_name}' is not approved and active (status={rec.status}). Test blocked.",
        )

    settings = get_settings()
    ref_id = f"TGTEST-{uuid.uuid4().hex[:8].upper()}"
    text = format_telegram_test_message(
        requested_by=current_user.username,
        dashboard_url=settings.DASHBOARD_PUBLIC_URL,
        ref_id=ref_id,
        parse_mode=tg_client.parse_mode,
        timezone_name=settings.NOTIFICATION_TIMEZONE,
    )
    now = utcnow()
    delivery = NotificationDelivery(
        recipient_id=rec.id,
        channel="TELEGRAM",
        is_test=True,
        initiated_by=current_user.username,
        test_ref=ref_id,
        severity_label="TEST",
        status="PROCESSING",
        attempt_count=0,
        rendered_message=text,
        status_history=[{"status": "PENDING", "at": now.isoformat()}, {"status": "PROCESSING", "at": now.isoformat()}],
    )
    db.add(delivery)
    db.flush()

    res = tg_client.send_message(rec.telegram_chat_id, text)
    done_at = utcnow()
    delivery.attempt_count = res.attempts
    delivery.status = res.delivery_status
    hist = list(delivery.status_history or [])
    hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
    delivery.status_history = hist

    if res.success:
        delivery.provider_message_id = res.provider_message_id
        delivery.error_message = None
        delivery.sent_at = done_at
    else:
        delivery.error_message = res.error_message
        if res.delivery_status == "RETRY_PENDING":
            delivery.next_retry_at = done_at + timedelta(seconds=res.retry_after_seconds or 300)

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_TEST_SENT",
        resource_type="TelegramRecipient",
        resource_id=str(rec.id),
        ip_address=request.client.host if request.client else None,
        outcome="SUCCESS" if res.success else "FAILED",
        details={
            "test_ref": ref_id,
            "status": res.delivery_status,
            "provider_message_id": res.provider_message_id,
            "error": sanitize_telegram_error(res.error_message or "", tg_client.bot_token),
        },
    )
    db.commit()

    return {
        "notification_id": ref_id,
        "notification_type": "TEST_ALERT",
        "is_test": True,
        "initiated_by": current_user.username,
        "test_ref": ref_id,
        "recipient": rec.full_name,
        "masked_chat_id": mask_chat_id(rec.telegram_chat_id),
        "status": delivery.status,
        "provider_message_id": delivery.provider_message_id,
        "provider_response": (
            f"Accepted by Telegram Bot API (message_id={delivery.provider_message_id}; API acceptance only, not user read receipt)"
            if delivery.status == "ACCEPTED"
            else (delivery.error_message or delivery.status)
        ),
        "attempt_count": delivery.attempt_count,
        "error_message": delivery.error_message,
    }


@router.post("/alerts/{alert_uid}/send-telegram")
def resend_alert_telegram(
    alert_uid: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
    tg_client: TelegramBotClient = Depends(get_telegram_client),
):
    """Administrator-only explicit resend of an existing alert to approved active Telegram recipients."""
    if not tg_client.enabled or not tg_client.bot_token:
        raise HTTPException(
            status_code=400,
            detail="Telegram integration is disabled or TELEGRAM_BOT_TOKEN is missing.",
        )

    alert = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    recipients = db.scalars(
        select(TelegramRecipient).where(
            TelegramRecipient.status == "APPROVED",
            TelegramRecipient.is_active == True,  # noqa: E712
        )
    ).all()
    if not recipients:
        raise HTTPException(status_code=400, detail="No approved active Telegram recipients configured.")

    match = db.get(TechnologyCVEMatch, alert.match_id)
    cve = db.get(CVE, match.cve_pk) if match else db.scalar(select(CVE).where(CVE.cve_id == alert.cve_id))
    tech = db.get(Technology, match.technology_id) if match else None
    ra = db.scalar(select(RiskAssessment).where(RiskAssessment.match_id == alert.match_id)) if match else None

    payload = alert.summary_payload or {}
    rendered = build_telegram_cve_alert_from_models(
        db,
        alert=alert,
        cve=cve,
        tech=tech,
        ra=ra,
        match=match,
        trigger_reason="ADMIN_MANUAL_RESEND",
        parse_mode=tg_client.parse_mode,
    )

    results = []
    for rec in recipients:
        now = utcnow()
        delivery = NotificationDelivery(
            alert_id=alert.id,
            recipient_id=rec.id,
            channel="TELEGRAM",
            is_test=False,
            initiated_by=current_user.username,
            dedupe_key=None,  # Explicit admin resend bypasses automated deduplication
            cve_id=alert.cve_id,
            severity_label=f"{alert.priority_level} ({(payload.get('severity') or 'HIGH').upper()})",
            status="PROCESSING",
            attempt_count=0,
            rendered_message=rendered,
            status_history=[{"status": "PENDING", "at": now.isoformat()}, {"status": "PROCESSING", "at": now.isoformat()}],
        )
        db.add(delivery)
        db.flush()

        res = tg_client.send_message(rec.telegram_chat_id, rendered)
        done_at = utcnow()
        delivery.attempt_count = res.attempts
        delivery.status = res.delivery_status
        hist = list(delivery.status_history or [])
        hist.append({"status": res.delivery_status, "at": done_at.isoformat()})
        delivery.status_history = hist
        if res.success:
            delivery.provider_message_id = res.provider_message_id
            delivery.sent_at = done_at
        else:
            delivery.error_message = res.error_message
            if res.delivery_status == "RETRY_PENDING":
                delivery.next_retry_at = done_at + timedelta(seconds=res.retry_after_seconds or 300)

        results.append(
            {
                "recipient": rec.full_name,
                "masked_chat_id": mask_chat_id(rec.telegram_chat_id),
                "status": delivery.status,
                "provider_message_id": delivery.provider_message_id,
                "error_message": delivery.error_message,
            }
        )

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="ALERT_TELEGRAM_RESENT",
        resource_type="Alert",
        resource_id=alert.alert_uid,
        ip_address=request.client.host if request.client else None,
        details={"recipients": len(results)},
    )
    db.commit()
    return {"alert_uid": alert.alert_uid, "deliveries": results}


@router.get("/telegram/history")
def list_telegram_history(
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.view")),
):
    stmt = (
        select(NotificationDelivery, TelegramRecipient, Alert)
        .outerjoin(TelegramRecipient, NotificationDelivery.recipient_id == TelegramRecipient.id)
        .outerjoin(Alert, NotificationDelivery.alert_id == Alert.id)
        .where(NotificationDelivery.channel == "TELEGRAM")
        .order_by(NotificationDelivery.created_at.desc())
        .limit(limit)
    )
    if normalize_role_name(current_user.role) not in ("SUPER_ADMIN", "SECURITY_ADMIN"):
        stmt = stmt.where(TelegramRecipient.user_id == current_user.id)
    if status:
        stmt = stmt.where(NotificationDelivery.status == status.upper())
    rows = db.execute(stmt).all()

    items = []
    for d, r, a in rows:
        is_sim = bool(d.is_test or d.test_ref)
        notif_id = d.test_ref or (a.alert_uid if a else f"NTF-{d.id}")
        items.append(
            {
                "id": d.id,
                "notification_id": notif_id,
                "notification_type": "TEST_ALERT" if is_sim else "REAL_ALERT",
                "is_test": is_sim,
                "initiated_by": d.initiated_by,
                "alert_id": d.alert_id,
                "test_ref": d.test_ref,
                "cve_id": d.cve_id,
                "technology_name": a.technology_name if a else None,
                "severity_label": d.severity_label,
                "recipient_name": r.full_name if r else "Unknown",
                "masked_chat_id": mask_chat_id(r.telegram_chat_id) if r else "****",
                "status": d.status,
                "attempt_count": d.attempt_count,
                "provider_message_id": d.provider_message_id,
                "provider_response": (
                    f"Accepted by Telegram API (msg_id={d.provider_message_id})"
                    if d.status == "ACCEPTED" and d.provider_message_id
                    else ("Accepted by Telegram API" if d.status == "ACCEPTED" else (d.error_message or d.status))
                ),
                "error_message": d.error_message,
                "next_retry_at": d.next_retry_at.isoformat() if d.next_retry_at else None,
                "sent_at": d.sent_at.isoformat() if d.sent_at else None,
                "created_at": d.created_at.isoformat(),
            }
        )
    return {"items": items}


@router.post("/telegram/retry-failed")
def retry_telegram_notifications(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications.manage")),
    tg_client: TelegramBotClient = Depends(get_telegram_client),
):
    if not tg_client.enabled or not tg_client.bot_token:
        raise HTTPException(
            status_code=400,
            detail="Telegram integration is disabled or TELEGRAM_BOT_TOKEN is missing.",
        )
    stats = retry_pending_telegram_deliveries(db, client=tg_client, force_all=True)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TELEGRAM_RETRY_EXECUTED",
        resource_type="NotificationDelivery",
        ip_address=request.client.host if request.client else None,
        details=stats,
    )
    db.commit()
    return stats

