# Telegram Notification Architecture

Telegram notifications extend the existing **TechStack CVE Watch** pipeline cleanly without adding a second scheduler, duplicate CVE scanners, or breaking WhatsApp delivery.

---

## End-to-End Pipeline Flow

```
5-Min Scheduler (app/scheduler/monitor.py)
  └─ execute_monitoring_cycle()
       ├─ 1. Collectors (NVD / CISA KEV / GitHub Advisory / OSV)
       ├─ 2. Matching Engine (app/matching/engine.py)
       ├─ 3. Risk Engine (app/risk/engine.py)
       └─ 4. Alert Engine (app/notifications/alert_service.py :: process_alerts_and_notifications)
             ├─ Alert Fingerprinting & Deduplication (Alert table)
             ├─ WhatsApp Dispatch -> AlertDelivery
             └─ Telegram Dispatch (app/services/telegram_service.py)
                   ├─ Severity & Lifecycle Filter (get_telegram_policy)
                   ├─ Approved & Active Recipients (TelegramRecipient)
                   ├─ Dedupe Check (telegram:<alert_id>:<recipient_id>)
                   ├─ HTTPX Official Bot API (/bot<token>/sendMessage)
                   └─ NotificationDelivery (PENDING -> PROCESSING -> ACCEPTED / RETRY_PENDING / FAILED)
```

---

## Key Components

1. **Database Models (`backend/app/models/telegram.py`)**
   - `telegram_recipients`: Approved/pending/rejected/disabled recipients indexed by `telegram_chat_id`.
   - `telegram_link_tokens`: Single-use SHA-256 hashed account-linking tokens with expiration (`expires_at`, `used_at`).
   - `notification_deliveries`: Full audit and retry tracking with `dedupe_key` unique constraint (`uq_notification_dedupe_key`) and JSON `status_history`.
   - Reversible Alembic migration: `689002636d00_add_telegram_notifications.py`.

2. **Service Layer (`backend/app/services/telegram_service.py`)**
   - `TelegramBotClient`: HTTPX wrapper for `getMe`, `getUpdates`, and `sendMessage` supporting `httpx.MockTransport` injection in tests.
   - `format_telegram_cve_alert`: HTML-escaped, 4096-char bounded alert formatter omitting unavailable fields and confidential host data.
   - `dispatch_telegram_for_alerts` & `retry_pending_telegram_deliveries`: Per-recipient failure isolation, bounded retries, HTTP 429 `retry_after` honoring, and honest `ACCEPTED` status semantics (Bot API `ok=true` means Telegram accepted the request, not that the user read it).

3. **API & Frontend**
   - FastAPI router: `backend/app/api/routes/telegram.py` mounted under `/api/v1`.
   - React page: `frontend/src/pages/TelegramPage.tsx` integrated under **10. Telegram Alerts**, plus **Send Telegram** action on **7. Alert Management**.

