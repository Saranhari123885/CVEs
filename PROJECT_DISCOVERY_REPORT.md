# PROJECT DISCOVERY REPORT — TechStack CVE Watch

## 1. Executive Summary
This report documents the independent Phase 1 discovery and architectural inspection of **TechStack CVE Watch** (`C:\Users\samud\Downloads\CVE\techstack-cve-watch`). Every module across backend, collectors, matching, risk scoring, scheduler, notifications, database models/migrations, frontend React/Vite UI, Docker/Nginx reverse proxy, and collection/backup scripts was inspected directly from source.

## 2. Architecture & Data Flow

```
  [5-Min APScheduler / Manual Sync] (_cycle_lock serialized)
                 |
                 v
  [Collectors Manager] ---> (NVD, CISA KEV, OSV, Ubuntu USN, Debian, EPSS, MSRC, RedHat, GHSA)
        |                     [Zero inventory sent externally; bulk/date-window feeds only]
        v
  [Normalized CVE + AffectedProduct DB Upsert]
        |
        v
  [Matching Engine + Version Evaluator] <---> [Technology Inventory + OS Profiles]
        |  (CONFIRMED_AFFECTED | POTENTIAL_MATCH | RELATED_MATCH | NOT_AFFECTED | UNKNOWN)
        v
  [Risk Engine] ---> [Alert Engine (Fingerprint Dedup + Cooldown)]
                          |
                          v
             [NotificationOutboxEvent Queue]
                 |                     |
                 v                     v
      [Telegram Bot API]     [Web Push (VAPID / SW)]     [SSE /api/v1/realtime/events]
```

## 3. Component Inventory
- **Backend Core (`backend/app/core/`, `backend/app/database/`, `backend/app/main.py`)**: FastAPI app (`app.main:app`), Pydantic `Settings` (`config.py`), Argon2id + PyJWT (`security.py`), 24 granular permissions + 4 system roles (`rbac.py`), Redacting logging filter (`logging_config.py`), SQLAlchemy engine & `session_scope` (`session.py`).
- **API Routes (`backend/app/api/`)**: `deps.py` (cookie/Bearer auth, CSRF guard, rate limiting, `require_permission`), `auth.py`, `users.py`, `inventory.py`, `cves.py`, `operations.py`, `reports.py`, `telegram.py`, `browser_push.py`, `dashboard.py`, `realtime.py`.
- **Database Models & Migrations (`backend/app/models/`, `backend/alembic/versions/`)**: 31 tables across 10 Alembic revisions (head `66ffc6048721`). Active DB: SQLite (`backend/cvewatch.db`, `296,251,392` bytes).
- **Collectors (`backend/app/collectors/`)**: `base.py`, `manager.py`, `nvd.py`, `cisa_kev.py`, `osv.py`, `debian_ubuntu.py`, `epss.py`, `msrc.py`, `redhat_ghsa.py`.
- **Matching, Classifier & Risk (`backend/app/matching/`, `backend/app/risk/`, `backend/app/services/`)**: `engine.py`, `version_eval.py`, `classifier.py`, `inventory_importer.py`, `os_identifier.py`, `risk/engine.py`.
- **Scheduler, Notifications & Reports**: `scheduler/monitor.py`, `notifications/alert_service.py`, `notifications/whatsapp.py`, `services/telegram_service.py`, `services/browser_push_service.py`, `services/realtime_notifications.py`, `services/reports.py`, `services/audit.py`, `services/bootstrap.py`.
- **Frontend (`frontend/`)**: React 18 + Vite 6 + TypeScript (`src/App.tsx`, `src/api/client.ts`, `src/types/index.ts`, `src/index.css`, 10 page modules, `public/sw.js`).
- **Infrastructure & Scripts**: `deployment/docker/Dockerfile.{backend,frontend}`, `deployment/reverse-proxy/nginx{,.prod}.conf`, `docker-compose{,.prod}.yml`, `scripts/{backup_db.sh,collect_linux_inventory.sh,collect_windows_inventory.ps1}`.

## 4. Unused / Unreachable / Inconsistent Contracts Identified
- `OperationsPage.tsx` `mode="recipients"` was unreachable from `App.tsx` navigation.
- `SystemHealthPage.tsx` referenced `r.name` / `r.description` and `/reports/{id}.{fmt}` instead of `/reports/download?report_type=...&fmt=...` and `r.label`.
- `AlertsWorkflowPage.tsx` referenced `inv.actor_username` instead of `inv.analyst_username`.
- `UsersPage.tsx` and `RolesPage.tsx` referenced `.metrics-grid`, `.metric-card`, `.metric-value`, `--ok`, `--high`, `--medium`, and `failed_login_attempts` (missing in CSS / backend serializer).
