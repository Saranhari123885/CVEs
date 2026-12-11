# TechStack CVE Watch — Database Backup, Migration & Recovery Guide

**Verified Live SQLite State (`backend/cvewatch.db`)**:
- **Alembic Head**: `a772d1f1d998` (`add_enterprise_rbac_users_sessions_and_reset_tokens`)
- **Integrity Check**: `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`
- **Verified Counts**: `users=1`, `roles=4`, `permissions=24`, `technologies=7,042`, `cves=3,502`, `technology_cve_matches=22,119`, `alerts=2,004`, `telegram_recipients=1`, `audit_logs=78`
- **Pre-Audit Verified Backup**: `backups/cvewatch_audit_backup_20261209_182429.db` (gitignored via `backups/`)

---

## 1. SQLite vs. PostgreSQL in Production

- **SQLite (`cvewatch.db`)**: Configured with `WAL` journal mode and `PRAGMA foreign_keys=ON`. Suitable for single-host local Windows development or single-user evaluation, **not** multi-user concurrent production.
- **PostgreSQL 16 (Mandatory for Production)**: When `APP_ENV=production`, `Settings.validate_production_safety()` **rejects SQLite**. PostgreSQL provides ACID concurrent writes across scheduler, outbox worker, and web requests (`pool_size=10`, `max_overflow=20`, `pool_pre_ping=True`).

---

## 2. Online Safe Backups

### SQLite Online Backup (Windows / Dev)
Never copy an open `.db` file blindly while `WAL` writes occur; use Python/SQLite's online `.backup()` API:
```powershell
cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
.\.venv\Scripts\python.exe -c "import sqlite3, datetime; ts=datetime.datetime.now().strftime('%Y%m%d_%H%M%S'); s=sqlite3.connect('cvewatch.db'); d=sqlite3.connect(f'../backups/cvewatch_{ts}.db'); s.backup(d); d.close(); s.close()"
```

### PostgreSQL Backup (Production / Docker)
Use [scripts/backup_db.sh](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/scripts/backup_db.sh):
```bash
./scripts/backup_db.sh ./backups
```
Stores compressed `cvewatch_backup_<UTC_TIMESTAMP>.sql.gz` dumps (store off-host with restricted file permissions `0600`).

---

## 3. Safe SQLite -> PostgreSQL Data Migration Plan

1. Take an online SQLite backup first (above) and verify `PRAGMA integrity_check`.
2. Provision empty PostgreSQL database `cvewatch` and run `alembic upgrade head` against `DATABASE_URL=postgresql+psycopg://...` so PostgreSQL has identical schema and revision `a772d1f1d998`.
3. Transfer table rows in foreign-key dependency order (`users`, `roles`, `permissions`, `role_permissions`, `technology_categories`, `inventory_imports`, `operating_systems`, `technologies`, `cves`, `affected_products`, `technology_cve_matches`, `risk_assessments`, `alerts`, `security_recipients`, `telegram_recipients`, `telegram_link_tokens`, `browser_push_subscriptions`, `notification_outbox_events`, `notification_deliveries`, `audit_logs`, `application_settings`, `user_sessions`, `password_reset_tokens`) inside transactions, then reset PostgreSQL sequences (`setval`) to `MAX(id)`.
4. Verify identical row counts (`users`, `technologies`, `cves`, `alerts`, `audit_logs`) before switching traffic.

---

## 4. Recovery Procedures

- **Interrupted Monitoring Cycle**: `monitor.py` automatically marks leftover `RUNNING` sync jobs as `FAILED` at the next cycle/startup; `recover_stale_outbox_events` resets unfinished outbox events so notifications resume automatically.
- **PostgreSQL Restore**:
  ```bash
  docker compose stop backend
  gunzip -c ./backups/cvewatch_backup_<TIMESTAMP>.sql.gz | docker exec -i cvewatch-postgres psql -U cvewatch -d cvewatch
  docker compose start backend
  ```

