# Telegram Notification Security Guide

---

## 1. Secret & Credential Protection

- `TELEGRAM_BOT_TOKEN` is stored exclusively in environment configuration (`.env`), never hardcoded in source files and never checked into Git.
- API endpoints (`GET /api/v1/telegram/status`, `/test-connection`, `/history`) **never** return `TELEGRAM_BOT_TOKEN`.
- `RedactingFilter` in `backend/app/core/logging_config.py` and `sanitize_telegram_error()` in `backend/app/services/telegram_service.py` scrub `https://api.telegram.org/bot<token>` URLs and raw bot token patterns (`<digits>:<secret>`) from all logs, exceptions, and database `error_message` fields.

---

## 2. Privacy & Chat ID Masking

- Numeric `telegram_chat_id` values are masked (`***6789`) in all recipient listings, linking responses, audit logs, and notification history responses.
- Non-admin users can only query their own masked registration status via `GET /api/v1/telegram/my-registration` and cannot list other recipients (`GET /api/v1/telegram/recipients` returns `HTTP 403`).

---

## 3. Data Leakage Prevention

- Formatted CVE alerts include only CVE ID, package/technology name, severity/CVSS/KEV status, match classification, priority, sanitized short advisory summary, recommended action, alert reference, and dashboard link.
- Internal IP addresses, hostnames, credentials, and full asset/software inventories are **never** sent to Telegram.
- All dynamic values are escaped via `html.escape(..., quote=False)` so untrusted CVE text cannot inject Telegram HTML markup.

---

## 4. Access Control & Audit Logging

- Administrative actions (`test-connection`, `policy`, `recipients/*`, `send-test`, `alerts/*/send-telegram`, `retry-failed`, `sync-start-updates`) enforce `require_admin` RBAC.
- All sensitive Telegram configuration changes, link token creations, recipient approvals/revocations, test sends, and retries emit records to the immutable `audit_logs` table.
- Telegram recipients are never auto-approved and Telegram `@username` values are never used for trust or authentication.

