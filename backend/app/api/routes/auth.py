"""Authentication, Cookie/CSRF Sessions, Refresh Rotation, Lockout, and Password Management routes."""

from datetime import datetime, timedelta, timezone
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.api.deps import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    get_current_user_allow_pwd_change,
    get_user_permissions,
    login_rate_limit_guard,
    require_permission,
)
from app.core.config import get_settings
from app.core.rbac import normalize_role_name
from app.core.security import (
    create_access_token,
    generate_opaque_token,
    hash_password,
    hash_token_sha256,
    verify_dummy_password,
    verify_password,
)
from app.database.session import get_db
from app.models.rbac import PasswordResetToken, UserSession
from app.models.system import User
from app.services.audit import record_audit_log


router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _validate_strong_password(pwd: str) -> None:
    if len(pwd) < 12:
        raise HTTPException(status_code=400, detail="Password must be at least 12 characters long.")
    has_upper = any(c.isupper() for c in pwd)
    has_lower = any(c.islower() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    has_special = any(not c.isalnum() for c in pwd)
    if not (has_upper and has_lower and has_digit and has_special):
        raise HTTPException(
            status_code=400,
            detail="Password must include uppercase, lowercase, numeric, and special characters.",
        )


def _set_auth_cookies(
    response: Response,
    *,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
) -> None:
    settings = get_settings()
    env = settings.APP_ENV.strip().lower()
    secure = bool(settings.COOKIE_SECURE or env in ("production", "staging"))
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/api/v1/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE_NAME, path="/")
    response.delete_cookie(REFRESH_COOKIE_NAME, path="/api/v1/auth")
    response.delete_cookie(CSRF_COOKIE_NAME, path="/")


def revoke_all_user_sessions(db: Session, user_id: int, actor: str) -> int:
    sessions = db.scalars(
        select(UserSession).where(UserSession.user_id == user_id, UserSession.is_revoked == False)  # noqa: E712
    ).all()
    now = utcnow()
    for s in sessions:
        s.is_revoked = True
        s.revoked_at = now
        s.revoked_by = actor
    return len(sessions)


class LoginRequest(BaseModel):
    identifier: Optional[str] = Field(default=None, min_length=2, max_length=255)
    username: Optional[str] = Field(default=None, min_length=2, max_length=255)
    password: str = Field(..., min_length=4, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str
    full_name: str
    employee_id: Optional[str] = None
    requires_password_change: bool = False
    permissions: List[str] = []


class AuthMeResponse(BaseModel):
    id: int
    username: str
    employee_id: Optional[str]
    full_name: str
    email: str
    department: str
    designation: str
    role: str
    account_status: str
    is_active: bool
    requires_password_change: bool
    last_login_at: Optional[datetime]
    permissions: List[str]


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=4, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)


class ForgotPasswordRequest(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=255)


class TokenResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=12, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=128)


@router.post("/login", response_model=TokenResponse, dependencies=[Depends(login_rate_limit_guard)])
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ident = (payload.identifier or payload.username or "").strip()
    if not ident:
        raise HTTPException(status_code=400, detail="Email, Employee ID, or username is required.")

    settings = get_settings()
    client_ip = request.client.host if request.client else None
    ua = (request.headers.get("user-agent") or "")[:250] or None

    user = db.scalar(
        select(User).where(
            or_(User.email == ident.lower(), User.email == ident, User.employee_id == ident, User.username == ident)
        )
    )

    if user is None:
        # Equalize response timing with a valid dummy Argon2id check and never enumerate user existence
        verify_dummy_password(payload.password)
        record_audit_log(
            db,
            actor_username=ident,
            actor_role="UNKNOWN",
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id="UNKNOWN",
            ip_address=client_ip,
            outcome="FAILURE",
            details={"reason": "invalid_credentials"},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    now = utcnow()
    pwd_ok = verify_password(payload.password, user.password_hash)

    # Verify password BEFORE disclosing locked / suspended / deactivated / pending states
    if not pwd_ok:
        is_already_locked = False
        if user.locked_until is not None:
            lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
            is_already_locked = lu > now
        if not is_already_locked:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= settings.LOGIN_LOCKOUT_THRESHOLD:
                user.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
        record_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=client_ip,
            outcome="FAILURE",
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        if user.locked_until is not None:
            lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
            if lu > now:
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail="Account locked after multiple failed login attempts. Try again later.",
                )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")

    if user.locked_until is not None:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if lu > now:
            record_audit_log(
                db,
                actor_username=user.username,
                actor_role=user.role,
                action="LOGIN_FAILURE",
                resource_type="user",
                resource_id=str(user.id),
                ip_address=client_ip,
                outcome="FAILURE",
                details={"reason": "account_locked"},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
            )

    if user.account_status == "SUSPENDED":
        record_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=client_ip,
            outcome="FAILURE",
            details={"reason": "account_suspended"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended. Contact your security administrator.",
        )
    if not user.is_active or user.account_status == "DEACTIVATED":
        record_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=client_ip,
            outcome="FAILURE",
            details={"reason": "account_deactivated"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact your security administrator.",
        )
    if user.account_status == "PENDING":
        record_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="LOGIN_FAILURE",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=client_ip,
            outcome="FAILURE",
            details={"reason": "account_pending"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account setup is pending. Complete password setup before logging in.",
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    session_uid = generate_opaque_token("SID")
    raw_refresh = generate_opaque_token("REF")
    csrf_token = generate_opaque_token("CSRF")
    sess = UserSession(
        session_uid=session_uid,
        user_id=user.id,
        refresh_token_hash=hash_token_sha256(raw_refresh),
        ip_address=client_ip,
        user_agent=ua,
        expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(sess)

    canonical_role = normalize_role_name(user.role)
    access_token = create_access_token(subject=user.username, role=canonical_role, jti=session_uid)
    perms = sorted(get_user_permissions(db, user)) if not user.must_change_password else []

    record_audit_log(
        db,
        actor_username=user.username,
        actor_role=canonical_role,
        action="LOGIN_SUCCESS",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=client_ip,
        details={"requires_password_change": user.must_change_password},
    )
    db.commit()

    _set_auth_cookies(
        response,
        access_token=access_token,
        refresh_token=raw_refresh,
        csrf_token=csrf_token,
    )

    return TokenResponse(
        access_token=access_token,
        username=user.username,
        role=canonical_role,
        full_name=user.full_name,
        employee_id=user.employee_id,
        requires_password_change=user.must_change_password,
        permissions=perms,
    )


@router.post("/refresh")
def refresh_session(request: Request, response: Response, db: Session = Depends(get_db)):
    from app.api.deps import _enforce_csrf_for_cookie

    _enforce_csrf_for_cookie(request)
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token missing.")

    r_hash = hash_token_sha256(raw_refresh)
    sess = db.scalar(select(UserSession).where(UserSession.refresh_token_hash == r_hash))
    now = utcnow()
    if not sess:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh session.")
    if sess.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session was revoked.")
    exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session expired.")

    user = db.get(User, sess.user_id)
    if not user or not user.is_active or user.account_status != "ACTIVE":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account inactive or suspended.")
    if user.locked_until is not None:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if lu > now:
            raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account is temporarily locked.")

    # Rotate refresh token atomically (prevent race/replay with conditional update)
    new_refresh = generate_opaque_token("REF")
    new_csrf = generate_opaque_token("CSRF")
    new_hash = hash_token_sha256(new_refresh)
    res_upd = db.execute(
        update(UserSession)
        .where(
            UserSession.id == sess.id,
            UserSession.refresh_token_hash == r_hash,
            UserSession.is_revoked == False,  # noqa: E712
        )
        .values(refresh_token_hash=new_hash, last_seen_at=now)
    )
    if getattr(res_upd, "rowcount", 0) != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token already rotated or revoked.")

    canonical_role = normalize_role_name(user.role)
    access_token = create_access_token(subject=user.username, role=canonical_role, jti=sess.session_uid)
    db.commit()

    _set_auth_cookies(
        response,
        access_token=access_token,
        refresh_token=new_refresh,
        csrf_token=new_csrf,
    )
    return {"status": "REFRESHED", "requires_password_change": user.must_change_password}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    from app.api.deps import _enforce_csrf_for_cookie

    auth_hdr = request.headers.get("authorization") or ""
    bearer_tok = auth_hdr.split(None, 1)[1].strip() if auth_hdr.lower().startswith("bearer ") else ""
    cookie_tok = request.cookies.get(ACCESS_COOKIE_NAME) or ""
    if not bearer_tok and cookie_tok:
        _enforce_csrf_for_cookie(request)
    token = bearer_tok or cookie_tok

    actor = "anonymous"
    actor_role = "UNKNOWN"
    target_uid = None
    if token:
        try:
            from app.core.security import decode_access_token

            decoded = decode_access_token(token)
            actor = decoded.get("sub") or "anonymous"
            actor_role = decoded.get("role") or "UNKNOWN"
            jti = decoded.get("jti")
            if jti:
                sess = db.scalar(select(UserSession).where(UserSession.session_uid == jti))
                if sess and not sess.is_revoked:
                    sess.is_revoked = True
                    sess.revoked_at = utcnow()
                    sess.revoked_by = actor
                    target_uid = str(sess.user_id)
        except Exception as exc:
            logger.debug("Logout token decode ignored: %s", exc)

    if actor != "anonymous":
        record_audit_log(
            db,
            actor_username=actor,
            actor_role=actor_role,
            action="LOGOUT",
            resource_type="user",
            resource_id=target_uid,
            ip_address=request.client.host if request.client else None,
        )
        db.commit()

    _clear_auth_cookies(response)
    return {"status": "LOGGED_OUT"}


@router.get("/me", response_model=AuthMeResponse)
def get_me(
    current_user: User = Depends(get_current_user_allow_pwd_change),
    db: Session = Depends(get_db),
):
    canonical_role = normalize_role_name(current_user.role)
    perms = sorted(get_user_permissions(db, current_user)) if not current_user.must_change_password else []
    return AuthMeResponse(
        id=current_user.id,
        username=current_user.username,
        employee_id=current_user.employee_id,
        full_name=current_user.full_name,
        email=current_user.email,
        department=current_user.department,
        designation=current_user.designation,
        role=canonical_role,
        account_status=current_user.account_status,
        is_active=current_user.is_active,
        requires_password_change=current_user.must_change_password,
        last_login_at=current_user.last_login_at,
        permissions=perms,
    )


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user_allow_pwd_change),
    db: Session = Depends(get_db),
):
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if payload.current_password == payload.new_password:
        raise HTTPException(status_code=400, detail="New password must be different from current password.")
    _validate_strong_password(payload.new_password)

    was_forced = bool(current_user.must_change_password)
    current_user.password_hash = hash_password(payload.new_password)
    current_user.must_change_password = False
    current_user.updated_by = current_user.username

    revoke_all_user_sessions(db, current_user.id, actor=current_user.username)
    now = utcnow()
    for t in db.scalars(
        select(PasswordResetToken).where(
            PasswordResetToken.user_id == current_user.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
        )
    ).all():
        t.revoked_at = now

    # Issue a fresh active session after password change so cookie UI transitions smoothly to dashboard
    settings = get_settings()
    session_uid = generate_opaque_token("SID")
    raw_refresh = generate_opaque_token("REF")
    csrf_token = generate_opaque_token("CSRF")
    db.add(
        UserSession(
            session_uid=session_uid,
            user_id=current_user.id,
            refresh_token_hash=hash_token_sha256(raw_refresh),
            ip_address=request.client.host if request.client else None,
            expires_at=now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        )
    )
    canonical_role = normalize_role_name(current_user.role)
    access_token = create_access_token(subject=current_user.username, role=canonical_role, jti=session_uid)

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=canonical_role,
        action="FIRST_LOGIN_PASSWORD_CHANGED" if was_forced else "PASSWORD_RESET_COMPLETED",
        resource_type="user",
        resource_id=str(current_user.id),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()

    _set_auth_cookies(response, access_token=access_token, refresh_token=raw_refresh, csrf_token=csrf_token)
    return {
        "status": "PASSWORD_UPDATED",
        "access_token": access_token,
        "permissions": sorted(get_user_permissions(db, current_user)),
    }


@router.post("/forgot-password", dependencies=[Depends(login_rate_limit_guard)])
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Process forgot-password without disclosing whether an account exists."""
    settings = get_settings()
    ident = payload.identifier.strip()
    user = db.scalar(
        select(User).where(
            or_(User.email == ident.lower(), User.email == ident, User.employee_id == ident, User.username == ident)
        )
    )
    if user and user.is_active and user.account_status == "ACTIVE":
        # Revoke prior unused reset tokens for this user
        prior = db.scalars(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.revoked_at.is_(None),
            )
        ).all()
        now = utcnow()
        for t in prior:
            t.revoked_at = now

        raw_tok = generate_opaque_token("PRST")
        db.add(
            PasswordResetToken(
                user_id=user.id,
                purpose="RESET",
                token_hash=hash_token_sha256(raw_tok),
                token_prefix=raw_tok[:10],
                expires_at=now + timedelta(minutes=settings.PASSWORD_RESET_TOKEN_TTL_MINUTES),
                created_by="self_service",
            )
        )
        record_audit_log(
            db,
            actor_username=user.username,
            actor_role=user.role,
            action="PASSWORD_RESET_REQUESTED",
            resource_type="user",
            resource_id=str(user.id),
            ip_address=request.client.host if request.client else None,
            details={"email_dispatched": bool(settings.SMTP_ENABLED)},
        )
        db.commit()

    return {
        "message": (
            "If a matching active account exists, a password reset request has been logged. "
            + (
                "Check your email inbox."
                if settings.SMTP_ENABLED
                else "No SMTP email provider is configured; contact your administrator to issue a reset link."
            )
        ),
        "email_sent": False,
    }


def _consume_password_token(
    db: Session,
    raw_token: str,
    new_password: str,
    request: Request,
    expected_purpose: Optional[str] = None,
) -> User:
    _validate_strong_password(new_password)
    t_hash = hash_token_sha256(raw_token)
    tok = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == t_hash))
    if not tok:
        raise HTTPException(status_code=400, detail="Invalid password setup/reset token.")
    if expected_purpose and tok.purpose != expected_purpose:
        raise HTTPException(status_code=400, detail="Token purpose does not match this endpoint.")
    if tok.revoked_at is not None:
        raise HTTPException(status_code=400, detail="Password token has been revoked.")
    if tok.used_at is not None:
        raise HTTPException(status_code=400, detail="Password token has already been used.")
    now = utcnow()
    exp = tok.expires_at if tok.expires_at.tzinfo else tok.expires_at.replace(tzinfo=timezone.utc)
    if exp < now:
        raise HTTPException(status_code=400, detail="Password setup/reset token has expired.")

    user = db.get(User, tok.user_id)
    if not user or user.account_status in ("SUSPENDED", "DEACTIVATED"):
        raise HTTPException(status_code=403, detail="Account is suspended or deactivated.")

    # Atomic single-use claim against concurrent requests
    claim = db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.id == tok.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.revoked_at.is_(None),
        )
        .values(used_at=now)
    )
    if getattr(claim, "rowcount", 0) != 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="Password token has already been used.")

    user.password_hash = hash_password(new_password)
    user.must_change_password = False
    user.failed_login_attempts = 0
    user.locked_until = None
    if user.account_status == "PENDING":
        user.account_status = "ACTIVE"
        user.is_active = True

    revoke_all_user_sessions(db, user.id, actor=user.username)
    record_audit_log(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="PASSWORD_RESET_COMPLETED",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=request.client.host if request.client else None,
        details={"purpose": tok.purpose},
    )
    db.commit()
    return user


@router.post("/reset-password", dependencies=[Depends(login_rate_limit_guard)])
def reset_password_with_token(
    payload: TokenResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    _consume_password_token(db, payload.token, payload.new_password, request, expected_purpose="RESET")
    return {"status": "PASSWORD_RESET_COMPLETED"}


@router.post("/setup-password", dependencies=[Depends(login_rate_limit_guard)])
def setup_password_with_token(
    payload: TokenResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    _consume_password_token(db, payload.token, payload.new_password, request, expected_purpose="SETUP")
    return {"status": "ACCOUNT_ACTIVATED"}


# Legacy aliases preserved so existing callers / tests continue to work via centralized RBAC
@router.get("/users")
def legacy_list_users(
    current_user: User = Depends(require_permission("users.view")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(User).order_by(User.id)).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "employee_id": u.employee_id,
            "full_name": u.full_name,
            "email": u.email,
            "department": u.department,
            "designation": u.designation,
            "role": normalize_role_name(u.role),
            "account_status": u.account_status,
            "is_active": u.is_active,
            "last_login_at": u.last_login_at,
        }
        for u in rows
    ]


@router.patch("/users/{user_id}")
def legacy_update_user(
    user_id: int,
    payload: dict,
    request: Request,
    current_user: User = Depends(require_permission("users.update")),
    db: Session = Depends(get_db),
):
    from pydantic import ValidationError
    from app.api.routes.users import EmployeeUpdateRequest, update_employee

    try:
        req_model = EmployeeUpdateRequest(**payload)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc
    return update_employee(user_id=user_id, payload=req_model, request=request, current_user=current_user, db=db)
