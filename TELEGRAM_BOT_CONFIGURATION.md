# Telegram Bot Configuration Reference

All Telegram Bot API settings are managed in `backend/app/core/config.py` via Pydantic `BaseSettings` reading `.env`, paired with dynamic severity rules in the `application_settings` table (`key="telegram_policy"`).

---

## 1. Environment Variables

| Variable | Default | Description |
|---|---|---|
| `TELEGRAM_ENABLED` | `false` | Master switch enabling Telegram alert & test dispatch. |
| `TELEGRAM_BOT_TOKEN` | `""` | Official BotFather token (`<digits>:<secret>`). Stored only on backend. |
| `TELEGRAM_PARSE_MODE` | `HTML` | Telegram message parse mode (`HTML`, `MarkdownV2`, or `Markdown`). |
| `TELEGRAM_MAX_RETRIES` | `3` | Bounded retry attempts (`1..10`) per `sendMessage` API call on transient errors / 429s. |
| `TELEGRAM_API_BASE_URL` | `https://api.telegram.org` | Official Bot API base URL. |
| `DASHBOARD_PUBLIC_URL` | `https://cve-watch.internal` | Link included in formatted Telegram CVE alerts. |

### Startup Validation Behavior

At FastAPI lifespan startup (`validate_telegram_startup()`):
- If `TELEGRAM_ENABLED=false`, Telegram dispatch stays inactive without blocking the rest of the platform.
- If `TELEGRAM_ENABLED=true`, the backend validates that `TELEGRAM_BOT_TOKEN` is non-empty and matches the official Bot API token pattern; otherwise startup fails explicitly instead of silently ignoring configuration errors.

---

## 2. Dynamic Severity & Trigger Policy (`telegram_policy`)

Configurable by **Admin** via `PUT /api/v1/telegram/policy` or the **10. Telegram Alerts** UI panel:

| Policy Field | Default | Behavior |
|---|---|---|
| `CRITICAL` | `true` | Dispatch P1/CRITICAL alerts automatically. |
| `HIGH` | `true` | Dispatch P2/HIGH alerts automatically. |
| `MEDIUM` | `false` | Disabled by default; Admin can enable if desired. |
| `LOW` | `false` | Disabled by default. |
| `notify_on_escalation` | `true` | Notify when matches escalate (e.g., Potential → Confirmed or CISA KEV added). |
| `notify_on_status_change` | `true` | Notify when priority transitions generate a new alert fingerprint. |
| `notify_resolved` | `false` | Do not send alerts on resolved findings unless enabled. |

