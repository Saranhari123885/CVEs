# Telegram 90-Day Account Linking Validity Guide

Account-linking invitations (`/start <token>`) now default to **90 days** via `TELEGRAM_LINK_TOKEN_TTL_DAYS=90`, while maintaining strict single-use, revocation, and ownership safeguards.

---

## Configuration

In `.env` (and `.env.example`):

```env
TELEGRAM_LINK_TOKEN_TTL_DAYS=90
NOTIFICATION_TIMEZONE=UTC
```

- Valid range enforced at startup: `1` to `365` days (default `90`).
- Applies **only** to `TelegramLinkToken` invitations (`POST /api/v1/telegram/link-token`). It does **not** alter `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`, password/auth tokens, or `TELEGRAM_BOT_TOKEN`.

---

## Security Controls for 90-Day Tokens

1. **High Entropy + Hash-Only Storage**: Generated with `secrets.token_urlsafe(18)`; only its SHA-256 hash (`token_hash`) is stored in `telegram_link_tokens`.
2. **Account Binding**: Tied to the creating authenticated `user_id`. Non-admin accounts receive `HTTP 403` if attempting to use another user's token.
3. **Single-Use**: Marked `used_at` immediately upon completion; reuse returns `HTTP 400`.
4. **Immediate Revocation**: Administrators can list active invitations (`GET /api/v1/telegram/link-tokens`) and immediately revoke any unused token (`POST /api/v1/telegram/link-tokens/{id}/revoke`), setting `revoked_at` and writing an `AuditLog`.
5. **No Auto-Extension**: Reading or checking a token never extends `expires_at`.
6. **Rate Limiting**: Token validation requests (`POST /api/v1/telegram/register`) are sliding-window rate-limited per IP (`HTTP 429` if exceeded).
7. **Admin Approval Gate**: Even after valid linking, new recipients start as `PENDING` and require Admin **Approve** before receiving alerts.

---

## Legacy 15-Minute Tokens

Previously generated tokens stored with a 15-minute `expires_at` timestamp are **not** retroactively extended in `cvewatch.db`; they honor their original `expires_at` and expire cleanly. Newly generated tokens use `TELEGRAM_LINK_TOKEN_TTL_DAYS` (90 days).

