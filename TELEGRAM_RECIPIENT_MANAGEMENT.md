# Telegram Recipient Management Guide

TechStack CVE Watch enforces **explicit registration + administrator approval** before any Telegram chat receives CVE alerts or test notifications.

---

## Lifecycle States

| Status | `is_active` | Receives Live Alerts | Receives Test Alerts | Description |
|---|---|---|---|---|
| `PENDING` | `true` | No | No | Newly linked chat awaiting Admin approval. |
| `APPROVED` | `true` | Yes | Yes | Authorized recipient (subject to `min_priority`). |
| `REJECTED` | `false` | No | No | Denied registration request. |
| `DISABLED` | `false` | No | No | Temporarily disabled or revoked by Admin. |

---

## Account Linking Workflow

1. **Token Generation (`POST /api/v1/telegram/link-token`)**
   - Any authenticated user generates a single-use `LINK_...` token valid for 15 minutes.
   - Only a SHA-256 hash (`token_hash`) is persisted in `telegram_link_tokens`.
2. **Bot Opt-In (`/start`)**
   - The user opens the Telegram bot and sends `/start <token>`.
   - Telegram requires a user to initiate `/start` before the bot can deliver messages (`403 Forbidden` otherwise).
3. **Registration Capture (`POST /api/v1/telegram/sync-start-updates` or `POST /api/v1/telegram/register`)**
   - Captures the numeric `telegram_chat_id` as the authoritative unique key.
   - Telegram `@username` is stored purely as informational display metadata and **never** trusted for identity or authorization.
   - Duplicate `telegram_chat_id` registrations are rejected (`HTTP 409 Conflict`).
   - All new registrations start as `PENDING`.

---

## Administrator Controls

Available in **10. Telegram Alerts** (requires `Admin` role; `Analyst` and `Read-only Auditor` receive HTTP `403`):
- **Approve** (`POST /api/v1/telegram/recipients/{id}/approve`) — sets `APPROVED`, records `approved_by` and `approved_at`.
- **Reject** (`POST /api/v1/telegram/recipients/{id}/reject`) — denies registration.
- **Disable / Revoke** (`POST /api/v1/telegram/recipients/{id}/disable` or `/revoke`) — immediately stops all alerts and tests.
- **Re-enable** (`POST /api/v1/telegram/recipients/{id}/enable`) — restores a previously `DISABLED` recipient to `APPROVED`.

