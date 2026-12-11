# Notification Security Guide

---

## 1. Secret & Credential Protection
- `TELEGRAM_BOT_TOKEN` and `VAPID_PRIVATE_KEY` reside exclusively in backend environment variables (`.env`), never in frontend bundles or Git.
- `GET /api/v1/telegram/status` and `GET /api/v1/push/vapid-public-key` only expose boolean configuration status and the public VAPID key (never private keys or bot tokens).
- `RedactingFilter` (`backend/app/core/logging_config.py`) masks Telegram `/bot<token>/` URLs, raw bot tokens, Bearer JWTs, passwords, and PEM private keys before logs are written.

## 2. Account Linking & Subscription Security
- Telegram linking requires an authenticated user to generate a SHA-256 hashed single-use token expiring in 15 minutes; Telegram `@username` is never used as identity; and Admin approval is mandatory (`PENDING` -> `APPROVED`).
- Browser Push subscriptions (`POST /api/v1/push/subscribe`) bind strictly to `current_user.id`. Non-admin users receive `HTTP 403` if attempting to overwrite, test, or delete another user's endpoint.
- Numeric `telegram_chat_id` and push `endpoint` URLs are masked in API responses (`***6789`, `https://host/...tail`).

## 3. External Data Minimization
- External notifications (Telegram & Browser Push) only contain verified CVE ID, severity/CVSS, package name, priority, brief advisory context, alert reference, and internal dashboard URL.
- Internal hostnames, IP addresses, credentials, and full technology inventories are never sent to Telegram or Web Push relays.

## 4. Access Control & Auditability
- Admin-only routes enforce `require_admin` (`Administrator` role), self-deactivation and self-role elevation are blocked in `PATCH /api/v1/auth/users/{id}`, and every policy change, subscription, approval, test send, manual resend, and retry writes an immutable `AuditLog` entry.

