# Real-Time Event-Driven Notification Architecture

TechStack CVE Watch combines its existing **5-minute CVE polling schedule** with an **event-driven transactional outbox** and **Server-Sent Events (SSE)** so qualifying detections notify administrators and analysts immediately without delaying CVE scans.

---

## Workflow Diagram

```
[5-Min Scheduler / Manual Sync] (app/scheduler/monitor.py)
  ├─ 1. Collectors sync NVD / CISA KEV / GitHub / OSV
  ├─ 2. Matching Engine classifies CONFIRMED / POTENTIAL / RELATED / NOT_AFFECTED / UNKNOWN
  ├─ 3. Risk Engine assigns P1..P4 priority
  └─ 4. Alert Engine (app/notifications/alert_service.py)
        ├─ Deduplicates via SHA-256 fingerprint -> persists Alert
        ├─ Persists NotificationOutboxEvent (PENDING) inside SAME transaction
        └─ Publishes `alert.created` to SSE RealtimeEventBroker
             │
             ▼ (Immediately after DB commit — scan does NOT wait!)
[Background Outbox Worker] (app/services/realtime_notifications.py)
  ├─ Reads PENDING NotificationOutboxEvent rows
  ├─ Evaluates unified severity/channel policy + quiet hours + user prefs
  ├─ Channel 1: Telegram Bot API (/bot<token>/sendMessage) -> NotificationDelivery
  ├─ Channel 2: Browser Push (VAPID pywebpush) --------------> NotificationDelivery
  └─ Updates Outbox Event (COMPLETED / PARTIAL / FAILED) + publishes `notification.updated` via SSE
```

---

## Reliability Guarantees

1. **Non-Blocking Scans**: `execute_monitoring_cycle()` passes `async_outbox=True`, commits alerts + outbox rows immediately, and spawns the background outbox worker thread.
2. **Crash Recovery**: On FastAPI startup (`lifespan`), `recover_stale_outbox_events()` resets interrupted `PROCESSING` outbox events to `PENDING` and drains the queue.
3. **Strict Deduplication**: Unique database constraint `uq_notification_dedupe_key` (`telegram:<alert_id>:<recipient_id>`, `push:<alert_id>:<sub_id>`) guarantees unchanged 5-minute cycles never duplicate alerts.
4. **Channel Isolation**: Telegram HTTP 403/429 or expired Browser Push HTTP 410 never blocks delivery to other recipients or the other channel.
5. **Bounded Retries & Backoff**: Transient 5xx/timeout/429 responses retry with exponential backoff (honoring Telegram `retry_after`) and transition to `RETRY_PENDING` with `next_retry_at` if still failing.

