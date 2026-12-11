"""Audit logging helper with automatic credential/token/secret redaction."""

from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.system import AuditLog

_SENSITIVE_AUDIT_KEYS = (
    "password",
    "temporary_password",
    "custom_temporary_password",
    "setup_token",
    "reset_token",
    "refresh_token",
    "access_token",
    "bot_token",
    "vapid_private_key",
    "private_key",
    "secret",
    "p256dh",
    "auth_key",
    "cookie",
    "authorization",
)


def _sanitize_audit_value(val: Any) -> Any:
    if isinstance(val, dict):
        cleaned = {}
        for k, v in val.items():
            low_k = str(k).lower()
            if any(sk in low_k for sk in _SENSITIVE_AUDIT_KEYS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = _sanitize_audit_value(v)
        return cleaned
    if isinstance(val, list):
        return [_sanitize_audit_value(item) for item in val]
    return val


def record_audit_log(
    db: Session,
    *,
    actor_username: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    outcome: str = "SUCCESS",
    details: Optional[dict] = None,
) -> AuditLog:
    safe_details = _sanitize_audit_value(details) if details is not None else None
    entry = AuditLog(
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        outcome=outcome,
        details_json=safe_details,
    )
    db.add(entry)
    db.flush()
    return entry

