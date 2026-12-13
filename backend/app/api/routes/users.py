"""Enterprise Employee User Management & Role/Permission RBAC Administration routes."""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import (
    get_user_permissions,
    get_user_role_rank,
    require_permission,
)
from app.api.routes.auth import _validate_strong_password, revoke_all_user_sessions
from app.core.config import get_settings
from app.core.rbac import (
    ALL_PERMISSIONS,
    PERMISSION_CODES,
    normalize_role_name,
)
from app.core.security import (
    generate_opaque_token,
    generate_temporary_password,
    hash_password,
    hash_token_sha256,
)
from app.database.session import get_db
from app.models.rbac import PasswordResetToken, Permission, Role, RolePermission, UserSession
from app.models.system import AuditLog, User
from app.services.audit import record_audit_log


router = APIRouter(tags=["Enterprise User & Role Management"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _serialize_user(u: User) -> Dict[str, object]:
    return {
        "id": u.id,
        "username": u.username,
        "employee_id": u.employee_id,
        "full_name": u.full_name,
        "email": u.email,
        "department": u.department,
        "designation": u.designation,
        "phone_number": u.phone_number,
        "reporting_manager": u.reporting_manager,
        "description": u.description,
        "role": normalize_role_name(u.role),
        "account_status": u.account_status,
        "is_active": u.is_active,
        "must_change_password": u.must_change_password,
        "failed_login_attempts": u.failed_login_attempts,
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "created_by": u.created_by,
        "updated_by": u.updated_by,
        "created_at": u.created_at.isoformat() if u.created_at else None,
        "updated_at": u.updated_at.isoformat() if u.updated_at else None,
    }


def _active_super_admin_count(db: Session) -> int:
    return (
        db.scalar(
            select(func.count(User.id)).where(
                User.role.in_(("SUPER_ADMIN", "Administrator")),
                User.is_active == True,  # noqa: E712
                User.account_status == "ACTIVE",
            )
        )
        or 0
    )


def _assert_can_manage_target_user(db: Session, actor: User, target: User) -> None:
    actor_role = normalize_role_name(actor.role)
    target_role = normalize_role_name(target.role)
    if target_role == "SUPER_ADMIN" and actor_role != "SUPER_ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only SUPER_ADMIN may modify or manage a SUPER_ADMIN account.",
        )
    if actor_role != "SUPER_ADMIN" and actor.id != target.id:
        actor_rank = get_user_role_rank(db, actor_role)
        target_rank = get_user_role_rank(db, target_role)
        if target_rank > actor_rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot modify or manage an account with higher privilege rank than your own.",
            )


def _assert_can_assign_role(db: Session, actor: User, new_role: str) -> str:
    actor_perms = get_user_permissions(db, actor)
    if "roles.assign" not in actor_perms:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission 'roles.assign' is required to assign roles.",
        )
    norm_new = normalize_role_name(new_role)
    role_obj = db.scalar(select(Role).where(Role.name == norm_new))
    if not role_obj:
        raise HTTPException(status_code=400, detail=f"Unknown role '{new_role}'.")

    actor_role = normalize_role_name(actor.role)
    if norm_new == "SUPER_ADMIN" and actor_role != "SUPER_ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only SUPER_ADMIN may assign the SUPER_ADMIN role.",
        )
    if get_user_role_rank(db, actor_role) < role_obj.hierarchy_rank:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign a role with higher privilege than your own.",
        )
    return norm_new


class EmployeeCreateRequest(BaseModel):
    employee_id: str = Field(..., min_length=2, max_length=64)
    full_name: str = Field(..., min_length=2, max_length=128)
    email: EmailStr
    department: str = Field(..., min_length=2, max_length=128)
    designation: str = Field(..., min_length=2, max_length=128)
    role: str = Field(default="SECURITY_ANALYST", max_length=64)
    account_status: str = Field(default="ACTIVE", pattern="^(ACTIVE|PENDING|SUSPENDED)$")
    password_mode: str = Field(default="TEMP_PASSWORD", pattern="^(TEMP_PASSWORD|SETUP_LINK)$")
    initial_password: Optional[str] = Field(default=None, min_length=10, max_length=128)
    force_password_change: bool = True
    phone_number: Optional[str] = Field(default=None, max_length=32)
    reporting_manager: Optional[str] = Field(default=None, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)


class EmployeeUpdateRequest(BaseModel):
    employee_id: Optional[str] = Field(default=None, min_length=2, max_length=64)
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    email: Optional[EmailStr] = None
    department: Optional[str] = Field(default=None, min_length=2, max_length=128)
    designation: Optional[str] = Field(default=None, min_length=2, max_length=128)
    phone_number: Optional[str] = Field(default=None, max_length=32)
    reporting_manager: Optional[str] = Field(default=None, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    role: Optional[str] = Field(default=None, max_length=64)
    account_status: Optional[str] = Field(default=None, pattern="^(ACTIVE|SUSPENDED|DEACTIVATED|PENDING)$")
    must_change_password: Optional[bool] = None


class AdminResetPasswordRequest(BaseModel):
    mode: str = Field(default="TEMP_PASSWORD", pattern="^(TEMP_PASSWORD|SETUP_LINK)$")
    custom_temporary_password: Optional[str] = Field(default=None, min_length=10, max_length=128)


class CustomRoleCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=64, pattern="^[A-Z0-9_]+$")
    display_name: str = Field(..., min_length=3, max_length=128)
    description: Optional[str] = Field(default=None, max_length=500)
    permissions: List[str] = Field(..., min_length=1)


class RolePermissionsUpdateRequest(BaseModel):
    permissions: List[str] = Field(..., min_length=1)


@router.get("/users")
def list_employees(
    search: Optional[str] = Query(default=None),
    role: Optional[str] = Query(default=None),
    department: Optional[str] = Query(default=None),
    account_status: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    current_user: User = Depends(require_permission("users.view")),
    db: Session = Depends(get_db),
):
    stmt = select(User)
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                User.employee_id.ilike(like),
                User.full_name.ilike(like),
                User.email.ilike(like),
                User.username.ilike(like),
            )
        )
    if role:
        stmt = stmt.where(User.role == normalize_role_name(role))
    if department:
        stmt = stmt.where(User.department == department)
    if account_status:
        stmt = stmt.where(User.account_status == account_status.upper())

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(User.id.asc()).offset((page - 1) * page_size).limit(page_size)).all()

    all_users_total = db.scalar(select(func.count(User.id))) or 0
    status_counts_raw = db.execute(
        select(User.account_status, func.count(User.id)).group_by(User.account_status)
    ).all()
    status_counts = {st: cnt for st, cnt in status_counts_raw}

    role_counts_raw = db.execute(select(User.role, func.count(User.id)).group_by(User.role)).all()
    users_by_role: Dict[str, int] = {}
    for r_name, cnt in role_counts_raw:
        norm = normalize_role_name(r_name)
        users_by_role[norm] = users_by_role.get(norm, 0) + cnt

    departments = db.scalars(select(User.department).distinct().order_by(User.department)).all()

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_serialize_user(u) for u in rows],
        "summary": {
            "total_users": all_users_total,
            "active_users": status_counts.get("ACTIVE", 0),
            "suspended_users": status_counts.get("SUSPENDED", 0),
            "pending_users": status_counts.get("PENDING", 0),
            "deactivated_users": status_counts.get("DEACTIVATED", 0),
            "users_by_role": users_by_role,
            "departments": list(departments),
        },
    }


@router.get("/users/{user_id}")
def get_employee_detail(
    user_id: int,
    current_user: User = Depends(require_permission("users.view")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")

    sessions = db.scalars(
        select(UserSession).where(UserSession.user_id == u.id).order_by(UserSession.created_at.desc()).limit(20)
    ).all()
    actor_perms = get_user_permissions(db, current_user)
    audits = (
        db.scalars(
            select(AuditLog)
            .where(AuditLog.resource_type == "user", AuditLog.resource_id == str(u.id))
            .order_by(AuditLog.created_at.desc())
            .limit(30)
        ).all()
        if "audit.view" in actor_perms
        else []
    )

    return {
        "user": _serialize_user(u),
        "permissions": sorted(get_user_permissions(db, u)),
        "sessions": [
            {
                "id": s.id,
                "session_uid_prefix": s.session_uid[:12],
                "ip_address": s.ip_address,
                "user_agent": s.user_agent,
                "is_revoked": s.is_revoked,
                "revoked_by": s.revoked_by,
                "last_seen_at": s.last_seen_at.isoformat(),
                "expires_at": s.expires_at.isoformat(),
                "created_at": s.created_at.isoformat(),
            }
            for s in sessions
        ],
        "audit_history": [
            {
                "id": a.id,
                "actor_username": a.actor_username,
                "action": a.action,
                "outcome": a.outcome,
                "ip_address": a.ip_address,
                "details": a.details_json,
                "created_at": a.created_at.isoformat(),
            }
            for a in audits
        ],
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_employee(
    payload: EmployeeCreateRequest,
    request: Request,
    current_user: User = Depends(require_permission("users.create")),
    db: Session = Depends(get_db),
):
    norm_role = _assert_can_assign_role(db, current_user, payload.role)
    emp_id = payload.employee_id.strip()
    email_clean = payload.email.strip().lower()

    if db.scalar(select(User).where(or_(User.employee_id == emp_id, User.username == emp_id))):
        raise HTTPException(status_code=409, detail="Employee ID already exists.")
    if db.scalar(select(User).where(or_(User.email == email_clean, User.username == email_clean))):
        raise HTTPException(status_code=409, detail="Email address already exists.")

    settings = get_settings()
    temp_password: Optional[str] = None
    setup_token: Optional[str] = None
    setup_expires_at: Optional[datetime] = None

    if payload.password_mode == "TEMP_PASSWORD":
        if payload.initial_password:
            _validate_strong_password(payload.initial_password)
            temp_password = payload.initial_password
        else:
            temp_password = generate_temporary_password()
        pwd_hash = hash_password(temp_password)
        status_final = payload.account_status
        must_change = bool(payload.force_password_change)
    else:
        # Option B: unguessable internal placeholder until employee activates via single-use setup token
        pwd_hash = hash_password(generate_temporary_password(24))
        status_final = "PENDING"
        must_change = True

    u = User(
        username=emp_id,
        employee_id=emp_id,
        full_name=payload.full_name.strip(),
        email=email_clean,
        department=payload.department.strip(),
        designation=payload.designation.strip(),
        phone_number=payload.phone_number.strip() if payload.phone_number else None,
        reporting_manager=payload.reporting_manager.strip() if payload.reporting_manager else None,
        description=payload.description.strip() if payload.description else None,
        password_hash=pwd_hash,
        role=norm_role,
        account_status=status_final,
        is_active=(status_final == "ACTIVE"),
        must_change_password=must_change,
        created_by=current_user.username,
        updated_by=current_user.username,
    )
    db.add(u)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Employee ID or Email address already exists.") from exc

    if payload.password_mode == "SETUP_LINK":
        setup_token = generate_opaque_token("SET")
        setup_expires_at = utcnow() + timedelta(minutes=settings.PASSWORD_RESET_TOKEN_TTL_MINUTES)
        db.add(
            PasswordResetToken(
                user_id=u.id,
                purpose="SETUP",
                token_hash=hash_token_sha256(setup_token),
                token_prefix=setup_token[:10],
                expires_at=setup_expires_at,
                created_by=current_user.username,
            )
        )

    client_ip = request.client.host if request.client else None
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="USER_CREATED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=client_ip,
        details={"employee_id": u.employee_id, "role": norm_role, "password_mode": payload.password_mode},
    )
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="ROLE_ASSIGNED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=client_ip,
        details={"role": norm_role},
    )
    db.commit()

    resp: Dict[str, object] = {
        "user": _serialize_user(u),
        "password_mode": payload.password_mode,
        "email_dispatched": False,
        "setup_note": (
            "Display/share this temporary password securely once. Employee must change it at first login."
            if temp_password
            else (
                "Email provider is not configured (SMTP_ENABLED=false). "
                "Share this single-use setup token securely with the employee."
            )
        ),
    }
    if temp_password is not None:
        resp["temporary_password"] = temp_password
    if setup_token is not None and setup_expires_at is not None:
        resp["setup_token"] = setup_token
        resp["setup_expires_at"] = setup_expires_at.isoformat()
    return resp


@router.patch("/users/{user_id}")
def update_employee(
    user_id: int,
    payload: EmployeeUpdateRequest,
    request: Request,
    current_user: User = Depends(require_permission("users.update")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")

    _assert_can_manage_target_user(db, current_user, u)
    client_ip = request.client.host if request.client else None
    actor_role = normalize_role_name(current_user.role)

    if payload.employee_id and payload.employee_id.strip() != u.employee_id:
        eid = payload.employee_id.strip()
        if db.scalar(select(User).where(User.employee_id == eid, User.id != u.id)):
            raise HTTPException(status_code=409, detail="Employee ID already in use.")
        u.employee_id = eid

    if payload.email and payload.email.strip().lower() != u.email:
        em = payload.email.strip().lower()
        if db.scalar(select(User).where(User.email == em, User.id != u.id)):
            raise HTTPException(status_code=409, detail="Email address already in use.")
        u.email = em

    for field in ("full_name", "department", "designation", "phone_number", "reporting_manager", "description"):
        val = getattr(payload, field)
        if val is not None:
            setattr(u, field, val.strip() if isinstance(val, str) else val)

    if payload.must_change_password is not None and payload.must_change_password != u.must_change_password:
        perms = get_user_permissions(db, current_user)
        if "users.reset_password" not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Permission 'users.reset_password' is required to change must_change_password.",
            )
        u.must_change_password = payload.must_change_password

    if payload.role is not None:
        old_role = normalize_role_name(u.role)
        new_role = _assert_can_assign_role(db, current_user, payload.role)
        if u.id == current_user.id and new_role != old_role:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot change your own role.")
        if old_role == "SUPER_ADMIN" and new_role != "SUPER_ADMIN" and _active_super_admin_count(db) <= 1:
            raise HTTPException(status_code=400, detail="Cannot remove or demote the last active SUPER_ADMIN.")
        if new_role != old_role:
            u.role = new_role
            record_audit_log(
                db,
                actor_username=current_user.username,
                actor_role=actor_role,
                action="ROLE_CHANGED",
                resource_type="user",
                resource_id=str(u.id),
                ip_address=client_ip,
                details={"old_role": old_role, "new_role": new_role},
            )

    if payload.account_status is not None and payload.account_status != u.account_status:
        perms = get_user_permissions(db, current_user)
        if "users.suspend" not in perms:
            raise HTTPException(status_code=403, detail="Permission 'users.suspend' is required to change status.")
        _apply_status_transition(db, current_user, u, payload.account_status, client_ip)

    u.updated_by = current_user.username
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=actor_role,
        action="USER_UPDATED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=client_ip,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    return _serialize_user(u)


def _apply_status_transition(
    db: Session,
    actor: User,
    target: User,
    new_status: str,
    client_ip: Optional[str],
) -> None:
    _assert_can_manage_target_user(db, actor, target)
    if target.id == actor.id and new_status in ("SUSPENDED", "DEACTIVATED"):
        raise HTTPException(status_code=400, detail="Cannot suspend or deactivate your own active account.")
    if (
        normalize_role_name(target.role) == "SUPER_ADMIN"
        and new_status in ("SUSPENDED", "DEACTIVATED")
        and _active_super_admin_count(db) <= 1
    ):
        raise HTTPException(status_code=400, detail="Cannot suspend or deactivate the last active SUPER_ADMIN.")

    target.account_status = new_status
    target.is_active = new_status == "ACTIVE"
    target.updated_by = actor.username

    action_map = {
        "SUSPENDED": "ACCOUNT_SUSPENDED",
        "DEACTIVATED": "ACCOUNT_DEACTIVATED",
        "ACTIVE": "ACCOUNT_REACTIVATED",
    }
    if new_status in ("SUSPENDED", "DEACTIVATED"):
        revoke_all_user_sessions(db, target.id, actor=actor.username)
        now = utcnow()
        for t in db.scalars(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == target.id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.revoked_at.is_(None),
            )
        ).all():
            t.revoked_at = now
    elif new_status == "ACTIVE":
        target.failed_login_attempts = 0
        target.locked_until = None

    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=normalize_role_name(actor.role),
        action=action_map.get(new_status, "USER_UPDATED"),
        resource_type="user",
        resource_id=str(target.id),
        ip_address=client_ip,
        details={"new_status": new_status},
    )


@router.post("/users/{user_id}/suspend")
def suspend_employee(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission("users.suspend")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _apply_status_transition(db, current_user, u, "SUSPENDED", request.client.host if request.client else None)
    db.commit()
    return _serialize_user(u)


@router.post("/users/{user_id}/deactivate")
def deactivate_employee(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission("users.suspend")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _apply_status_transition(db, current_user, u, "DEACTIVATED", request.client.host if request.client else None)
    db.commit()
    return _serialize_user(u)


@router.post("/users/{user_id}/reactivate")
def reactivate_employee(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission("users.suspend")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _apply_status_transition(db, current_user, u, "ACTIVE", request.client.host if request.client else None)
    db.commit()
    return _serialize_user(u)


@router.post("/users/{user_id}/reset-password")
def admin_reset_employee_password(
    user_id: int,
    payload: AdminResetPasswordRequest,
    request: Request,
    current_user: User = Depends(require_permission("users.reset_password")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _assert_can_manage_target_user(db, current_user, u)

    settings = get_settings()
    now = utcnow()
    client_ip = request.client.host if request.client else None
    revoke_all_user_sessions(db, u.id, actor=current_user.username)
    for t in db.scalars(
        select(PasswordResetToken).where(
            PasswordResetToken.user_id == u.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
        )
    ).all():
        t.revoked_at = now

    resp: Dict[str, object] = {"user_id": u.id, "mode": payload.mode, "email_dispatched": False}
    if payload.mode == "TEMP_PASSWORD":
        if payload.custom_temporary_password:
            _validate_strong_password(payload.custom_temporary_password)
            temp_pwd = payload.custom_temporary_password
        else:
            temp_pwd = generate_temporary_password()
        u.password_hash = hash_password(temp_pwd)
        u.must_change_password = True
        u.failed_login_attempts = 0
        u.locked_until = None
        u.updated_by = current_user.username
        resp["temporary_password"] = temp_pwd
    else:
        raw_tok = generate_opaque_token("PRST")
        exp = now + timedelta(minutes=settings.PASSWORD_RESET_TOKEN_TTL_MINUTES)
        db.add(
            PasswordResetToken(
                user_id=u.id,
                purpose="RESET",
                token_hash=hash_token_sha256(raw_tok),
                token_prefix=raw_tok[:10],
                expires_at=exp,
                created_by=current_user.username,
            )
        )
        resp["setup_token"] = raw_tok
        resp["expires_at"] = exp.isoformat()

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="PASSWORD_RESET_REQUESTED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=client_ip,
        details={"mode": payload.mode, "admin_initiated": True},
    )
    db.commit()
    return resp


@router.post("/users/{user_id}/force-password-change")
def force_password_change(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission("users.reset_password")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _assert_can_manage_target_user(db, current_user, u)
    u.must_change_password = True
    u.updated_by = current_user.username
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="USER_UPDATED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=request.client.host if request.client else None,
        details={"must_change_password": True},
    )
    db.commit()
    return _serialize_user(u)


@router.post("/users/{user_id}/revoke-sessions")
def admin_revoke_user_sessions(
    user_id: int,
    request: Request,
    current_user: User = Depends(require_permission("users.suspend")),
    db: Session = Depends(get_db),
):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    _assert_can_manage_target_user(db, current_user, u)
    count = revoke_all_user_sessions(db, u.id, actor=current_user.username)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="SESSION_REVOKED",
        resource_type="user",
        resource_id=str(u.id),
        ip_address=request.client.host if request.client else None,
        details={"sessions_revoked": count},
    )
    db.commit()
    return {"user_id": u.id, "sessions_revoked": count}


@router.get("/roles")
def list_roles_and_permissions(
    current_user: User = Depends(require_permission("roles.view")),
    db: Session = Depends(get_db),
):
    roles = db.scalars(select(Role).order_by(Role.hierarchy_rank.desc(), Role.id.asc())).all()
    perms = db.scalars(select(Permission).order_by(Permission.id)).all()
    rp_rows = db.execute(
        select(RolePermission.role_id, Permission.code)
        .join(Permission, RolePermission.permission_id == Permission.id)
    ).all()
    perms_by_role: Dict[int, List[str]] = {}
    for rid, pcode in rp_rows:
        perms_by_role.setdefault(rid, []).append(pcode)

    role_counts_raw = db.execute(select(User.role, func.count(User.id)).group_by(User.role)).all()
    user_counts: Dict[str, int] = {}
    for r_name, cnt in role_counts_raw:
        norm = normalize_role_name(r_name)
        user_counts[norm] = user_counts.get(norm, 0) + cnt

    return {
        "roles": [
            {
                "id": r.id,
                "name": r.name,
                "display_name": r.display_name,
                "description": r.description,
                "hierarchy_rank": r.hierarchy_rank,
                "is_system": r.is_system,
                "user_count": user_counts.get(r.name, 0),
                "permissions": sorted(perms_by_role.get(r.id, [])),
            }
            for r in roles
        ],
        "all_permissions": [
            {"code": p.code, "category": p.category, "description": p.description} for p in perms
        ]
        or ALL_PERMISSIONS,
    }


@router.post("/roles", status_code=status.HTTP_201_CREATED)
def create_custom_role(
    payload: CustomRoleCreateRequest,
    request: Request,
    current_user: User = Depends(require_permission("roles.manage")),
    db: Session = Depends(get_db),
):
    if normalize_role_name(current_user.role) != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only SUPER_ADMIN may create custom roles.")
    if db.scalar(select(Role).where(Role.name == payload.name)):
        raise HTTPException(status_code=409, detail="Role already exists.")

    actor_perms = get_user_permissions(db, current_user)
    requested = set(payload.permissions)
    invalid = requested - PERMISSION_CODES
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unknown permissions: {', '.join(sorted(invalid))}")
    if not requested.issubset(actor_perms):
        raise HTTPException(status_code=403, detail="Cannot grant permissions you do not possess.")

    role_obj = Role(
        name=payload.name,
        display_name=payload.display_name.strip(),
        description=payload.description,
        hierarchy_rank=30,
        is_system=False,
    )
    db.add(role_obj)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Role already exists.") from exc

    perm_map = {p.code: p.id for p in db.scalars(select(Permission)).all()}
    for pcode in sorted(requested):
        if pcode in perm_map:
            db.add(RolePermission(role_id=role_obj.id, permission_id=perm_map[pcode]))

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="PERMISSION_CHANGED",
        resource_type="Role",
        resource_id=role_obj.name,
        ip_address=request.client.host if request.client else None,
        details={"action": "CREATE_ROLE", "permissions": sorted(requested)},
    )
    db.commit()
    return {"name": role_obj.name, "display_name": role_obj.display_name, "permissions": sorted(requested)}


@router.put("/roles/{role_name}/permissions")
def update_role_permissions(
    role_name: str,
    payload: RolePermissionsUpdateRequest,
    request: Request,
    current_user: User = Depends(require_permission("roles.manage")),
    db: Session = Depends(get_db),
):
    if normalize_role_name(current_user.role) != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only SUPER_ADMIN may modify role permissions.")
    norm_name = normalize_role_name(role_name)
    if norm_name == "SUPER_ADMIN":
        raise HTTPException(status_code=400, detail="SUPER_ADMIN permissions are protected and cannot be reduced.")

    role_obj = db.scalar(select(Role).where(Role.name == norm_name))
    if not role_obj:
        raise HTTPException(status_code=404, detail="Role not found.")

    requested = set(payload.permissions)
    invalid = requested - PERMISSION_CODES
    if invalid:
        raise HTTPException(status_code=400, detail=f"Unknown permissions: {', '.join(sorted(invalid))}")
    actor_perms = get_user_permissions(db, current_user)
    if not requested.issubset(actor_perms):
        raise HTTPException(status_code=403, detail="Cannot grant permissions you do not possess.")

    db.execute(delete(RolePermission).where(RolePermission.role_id == role_obj.id))
    perm_map = {p.code: p.id for p in db.scalars(select(Permission)).all()}
    for pcode in sorted(requested):
        if pcode in perm_map:
            db.add(RolePermission(role_id=role_obj.id, permission_id=perm_map[pcode]))

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=normalize_role_name(current_user.role),
        action="PERMISSION_CHANGED",
        resource_type="Role",
        resource_id=role_obj.name,
        ip_address=request.client.host if request.client else None,
        details={"permissions": sorted(requested)},
    )
    db.commit()
    return {"role": role_obj.name, "permissions": sorted(requested)}

