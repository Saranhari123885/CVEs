"""FastAPI dependencies: HttpOnly Cookie / Bearer Authentication, CSRF Guard, Session Validation, and Permission-Based RBAC."""

from collections import defaultdict, deque
from datetime import datetime, timezone
import hmac
import time
from typing import Callable, Deque, Dict, Optional, Set

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import DEFAULT_ROLE_PERMISSIONS_MAP, ROLE_HIERARCHY, normalize_role_name
from app.core.security import decode_access_token
from app.database.session import get_db
from app.models.rbac import Permission, Role, RolePermission, UserSession
from app.models.system import User


bearer_scheme = HTTPBearer(auto_error=False)

_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)
_login_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)

ACCESS_COOKIE_NAME = "cvewatch_access"
REFRESH_COOKIE_NAME = "cvewatch_refresh"
CSRF_COOKIE_NAME = "cvewatch_csrf"
CSRF_HEADER_NAME = "x-csrf-token"


def _prune_rate_bucket_store(store: Dict[str, Deque[float]], now: float) -> None:
    if len(store) > 2000:
        stale = [k for k, dq in store.items() if not dq or now - dq[-1] > 60.0]
        for k in stale:
            store.pop(k, None)


def rate_limit_guard(request: Request) -> None:
    settings = get_settings()
    limit = settings.RATE_LIMIT_REQUESTS_PER_MINUTE
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    _prune_rate_bucket_store(_rate_buckets, now)
    q = _rate_buckets[client_ip]
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before retrying.",
        )
    q.append(now)


def login_rate_limit_guard(request: Request) -> None:
    settings = get_settings()
    limit = settings.LOGIN_RATE_LIMIT_PER_MINUTE
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    _prune_rate_bucket_store(_login_rate_buckets, now)
    q = _login_rate_buckets[client_ip]
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please wait a minute before retrying.",
        )
    q.append(now)


def _extract_auth_token(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials],
) -> tuple[Optional[str], bool]:
    """Return (token, used_cookie_auth)."""
    if credentials is not None and credentials.credentials:
        return credentials.credentials, False
    cookie_tok = request.cookies.get(ACCESS_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok, True
    return None, False


def _enforce_csrf_for_cookie(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME) or ""
    csrf_header = request.headers.get(CSRF_HEADER_NAME) or ""
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed for cookie-authenticated state-changing request.",
        )


def get_current_user_allow_pwd_change(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    token, via_cookie = _extract_auth_token(request, credentials)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required.",
        )
    if via_cookie:
        _enforce_csrf_for_cookie(request)

    try:
        payload = decode_access_token(token)
        username = payload.get("sub")
        jti = payload.get("jti")
        if not username:
            raise ValueError("Missing subject")
    except (jwt.PyJWTError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc

    user = db.scalar(select(User).where(User.username == username))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found.",
        )

    if user.account_status == "SUSPENDED":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended. Contact your security administrator.",
        )
    if not user.is_active or user.account_status == "DEACTIVATED":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated.",
        )
    if user.account_status == "PENDING":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account activation is pending.",
        )

    # Validate session revocation & expiry when JWT carries session UID (jti)
    if jti:
        sess = db.scalar(select(UserSession).where(UserSession.session_uid == jti, UserSession.user_id == user.id))
        now = datetime.now(timezone.utc)
        if not sess or sess.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please sign in again.",
            )
        exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
        if exp < now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has expired. Please sign in again.",
            )
        sess.last_seen_at = now
        request.state.session_uid = jti

    return user


def get_current_user(
    user: User = Depends(get_current_user_allow_pwd_change),
) -> User:
    if user.must_change_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password change required before accessing the dashboard.",
        )
    return user


def get_user_permissions(db: Session, user: User) -> Set[str]:
    """Load effective granular permission codes from database roles (deny-by-default)."""
    norm_role = normalize_role_name(user.role)
    role_obj = db.scalar(select(Role).where(Role.name == norm_role))
    if role_obj is not None:
        codes = db.scalars(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == role_obj.id)
        ).all()
        return set(codes)
    return set(DEFAULT_ROLE_PERMISSIONS_MAP.get(norm_role, set()))


def get_user_role_rank(db: Session, role_name: str) -> int:
    norm = normalize_role_name(role_name)
    role_obj = db.scalar(select(Role).where(Role.name == norm))
    if role_obj is not None:
        return role_obj.hierarchy_rank
    return ROLE_HIERARCHY.get(norm, 0)


def require_permission(perm_code: str) -> Callable[[User, Session], User]:
    """Centralized deny-by-default permission guard."""

    def _checker(
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        perms = get_user_permissions(db, current_user)
        if perm_code not in perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{perm_code}' is required for this operation.",
            )
        return current_user

    return _checker


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    normalized_allowed = {normalize_role_name(r) for r in allowed_roles}

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if normalize_role_name(current_user.role) not in normalized_allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized for this operation.",
            )
        return current_user

    return _checker


require_super_admin = require_roles("SUPER_ADMIN")
require_admin = require_roles("SUPER_ADMIN", "SECURITY_ADMIN")
require_analyst_or_admin = require_roles("SUPER_ADMIN", "SECURITY_ADMIN", "SECURITY_ANALYST")
require_any_authenticated = require_permission("dashboard.view")
