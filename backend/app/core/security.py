"""Security utilities: Argon2id password hashing, JWT tokens, CSRF/password helpers, and RBAC."""

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any, Dict, Optional

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
import jwt

from app.core.config import get_settings
from app.core.rbac import normalize_role_name


# Explicit Argon2id parameterization (RFC 9106 balanced profile)
_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2, type=Type.ID)
_DUMMY_ARGON2ID_HASH = _ph.hash("DummyTimingCheck!2026")


class UserRole:
    SUPER_ADMIN = "SUPER_ADMIN"
    SECURITY_ADMIN = "SECURITY_ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VIEWER = "VIEWER"

    # Backward-compatible aliases preserving existing callers
    ADMIN = SUPER_ADMIN
    ANALYST = SECURITY_ANALYST
    AUDITOR = VIEWER
    ALL = (SUPER_ADMIN, SECURITY_ADMIN, SECURITY_ANALYST, VIEWER)


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    return _ph.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return _ph.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(plain_password: str = "DummyTimingCheck!2026") -> bool:
    """Execute a real Argon2id verification on a dummy hash to equalize unknown-user login timing."""
    return verify_password(plain_password, _DUMMY_ARGON2ID_HASH)


def hash_token_sha256(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def generate_temporary_password(length: int = 16) -> str:
    """Generate a high-entropy temporary password meeting mixed character complexity rules."""
    alphabet_upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    alphabet_lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#$%^&*-_"
    required = [
        secrets.choice(alphabet_upper),
        secrets.choice(alphabet_lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    pool = alphabet_upper + alphabet_lower + digits + symbols
    rest = [secrets.choice(pool) for _ in range(max(8, length - len(required)))]
    combined = required + rest
    secrets.SystemRandom().shuffle(combined)
    return "".join(combined)


def generate_opaque_token(prefix: str = "TOK") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def create_access_token(
    subject: str,
    role: str,
    expires_delta: Optional[timedelta] = None,
    jti: Optional[str] = None,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: Dict[str, Any] = {
        "sub": subject,
        "role": normalize_role_name(role),
        "iat": now,
        "exp": expire,
    }
    if jti:
        payload["jti"] = jti
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    settings = get_settings()
    return jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
    )
