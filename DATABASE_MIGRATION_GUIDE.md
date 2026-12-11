# Database Migration Guide — TechStack CVE Watch

TechStack CVE Watch uses **SQLAlchemy 2.0** + **Alembic** with `render_as_batch=True` so schema upgrades run safely on both local SQLite (`cvewatch.db`) and production PostgreSQL without dropping or resetting existing inventory, CVE, match, or alert data.

---

## Migration Chain

1. `3a26e193f56c` — Initial baseline + WhatsApp delivery tracking fields
2. `689002636d00` (`add_telegram_notifications`) — Adds:
   - `telegram_recipients`
   - `telegram_link_tokens`
   - `notification_deliveries` (with `uq_notification_dedupe_key`)
3. `ef8865608237` (`add_browser_push_and_outbox`) — Adds:
   - `browser_push_subscriptions` (`endpoint_hash` unique index)
   - `notification_preferences` (per-user channel/severity/quiet-hours settings)
   - `notification_outbox_events` (`event_uid`, status/created index)
   - Foreign keys `push_subscription_id` (`fk_notif_deliveries_push_sub`) and `outbox_event_id` (`fk_notif_deliveries_outbox_event`) on `notification_deliveries`.

---

## Applying Migrations Safely (Windows Local)

Always back up `backend/cvewatch.db` before upgrading in production, then run:

```powershell
cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m alembic upgrade head
```

### Downgrading (Reversible)

```powershell
.\.venv\Scripts\python.exe -m alembic downgrade 689002636d00
```

