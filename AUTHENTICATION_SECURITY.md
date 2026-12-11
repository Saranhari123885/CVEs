# TechStack CVE Watch — Authentication & Authorization Security Architecture

This document summarizes the security controls protecting user credentials, browser sessions, CSRF boundaries, and API endpoints in TechStack CVE Watch.

---

## 1. Password Storage & Policy

- **Algorithm**: Explicit **Argon2id** (`argon2.PasswordHasher(type=Type.ID)` via `argon2-cffi`).
- **No Plaintext Exposure**: Passwords and temporary passwords are never stored in plaintext, never logged in `AuditLog` or application logs, and never returned from `GET /users` or `GET /users/{id}`. Temporary passwords and setup tokens are returned **once** upon creation/reset for out-of-band handoff.
- **Complexity Enforcement**: Minimum `12` characters with uppercase, lowercase, numeric, and special character classes enforced during `/auth/change-password`, `/auth/reset-password`, `/auth/setup-password`, and custom temp passwords.

---

## 2. Session Management, Cookies & CSRF Protection

- **HttpOnly Cookies (No `localStorage` Tokens)**:
  - `cvewatch_access` (`HttpOnly`, `SameSite=Lax`, short-lived JWT access credential containing unique `jti`).
  - `cvewatch_refresh` (`HttpOnly`, `SameSite=Lax`, opaque refresh token with rotation, scoped to `/api/v1/auth`).
  - Frontend (`frontend/src/api/client.ts`) holds **zero** authentication tokens in `localStorage` or `sessionStorage`, and actively clears any legacy `cvewatch_token` / `cvewatch_user` keys on load.
  - Real-time SSE (`EventSource('/api/v1/realtime/events', { withCredentials: true })`) authenticates cleanly via HttpOnly cookie without placing JWTs in query URLs.
- **CSRF Double-Submit Protection**:
  - Login and session refresh set a readable `cvewatch_csrf` cookie (`SameSite=Lax`, non-HttpOnly).
  - Every cookie-authenticated state-changing request (`POST`, `PUT`, `PATCH`, `DELETE`, excluding login/reset endpoints) requires the matching `X-CSRF-Token` header verified via constant-time `hmac.compare_digest`.
- **Refresh Token Rotation & Revocation**:
  - `POST /api/v1/auth/refresh` hashes the incoming refresh token (SHA-256), validates the backing `UserSession` (`is_revoked=False`, `expires_at > now`), rotates both `token_jti` and `refresh_token_hash`, and re-issues cookies.
  - Logout (`POST /api/v1/auth/logout`) and Admin Revocation (`POST /api/v1/users/{id}/revoke-sessions`), Suspend, Deactivate, and Password Reset set `UserSession.is_revoked = True`, blocking active access tokens immediately on the next request.
- **Transport Note**: Set `COOKIE_SECURE=true` (automatic when `APP_ENV=production`) behind HTTPS in production so `Secure` flags are set on all auth cookies.

---

## 3. Brute-Force & Enumeration Defenses

- **Rate Limiting**: `login_rate_limit_guard` limits login, forgot-password, and token-reset requests per client IP (`LOGIN_RATE_LIMIT_PER_MINUTE=15`, returns `429`).
- **Progressive Account Lockout**: `LOGIN_LOCKOUT_THRESHOLD=5` consecutive wrong passwords lock the account for `LOGIN_LOCKOUT_MINUTES=15` (`HTTP 423`). Successful login resets `failed_login_attempts` to `0`.
- **Non-Enumerating Responses**:
  - Invalid credentials return identical `401 Invalid credentials.` whether identifier is unknown or password mismatches (note: locked/suspended accounts return explicit lifecycle/lockout messages once verified or locked).
  - `/auth/forgot-password` always returns an identical generic `200 OK` response regardless of whether the account exists.

---

## 4. Token Isolation (Auth vs. Telegram Linking)

- Password reset / setup tokens (`password_reset_tokens`) expire in **`PASSWORD_RESET_TOKEN_TTL_MINUTES=30`** and are SHA-256 hashed, single-use, and cleared upon password change or revocation.
- **90-Day Telegram Linking** (`TELEGRAM_LINK_TOKEN_TTL_DAYS=90` in `telegram_link_tokens`) remains completely isolated and unaffected by user authentication or password-reset settings.

---

## 5. Immutable Security Audit Trail

All account and RBAC actions record UTC timestamps, actor username/role, target resource ID, source IP, and sanitized non-sensitive metadata into `audit_logs`:
`USER_CREATED`, `USER_UPDATED`, `ROLE_CHANGED`, `ACCOUNT_SUSPENDED`, `ACCOUNT_DEACTIVATED`, `ACCOUNT_REACTIVATED`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET_COMPLETED`, `FIRST_LOGIN_PASSWORD_CHANGED`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOUT`, `SESSION_REVOKED`, `CUSTOM_ROLE_CREATED`, `PERMISSION_CHANGED`.

