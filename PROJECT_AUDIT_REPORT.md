# TechStack CVE Watch — Project Audit & Validation Report

**Audit Date**: 2026-12-06  
**Project Root**: `techstack-cve-watch/`  
**Overall Readiness**: Local Application & Tests `PASS` | Docker & Live External Integrations `NOT EXECUTED` / `REQUIRES AUTHORIZATION`

---

## 1. Project Architecture
- **Backend**: Python 3.12.10, FastAPI `0.115.6`, SQLAlchemy `2.0.36`, Alembic `1.14.0`, Pydantic Settings `2.7.0`, APScheduler `3.10.4`, HTTPX `0.28.1`, Argon2id (`argon2-cffi`), PyJWT `2.10.1`.
- **Database**: PostgreSQL 16 (production Docker target) + SQLite (`cvewatch.db` for local dev & in-memory `:memory:` for unit tests). 19 normalized tables across 2 Alembic revisions.
- **Frontend**: React `18.3.1`, TypeScript `5.6.3`, Vite `6.4.6`, `lucide-react` icons, 16-section enterprise SOC dashboard.
- **Deployment**: Docker multi-stage builds (`Dockerfile.backend`, `Dockerfile.frontend`), `docker-compose.yml`, Nginx reverse proxy with security headers and TLS 1.2/1.3 block.

## 2. Existing Implementation Status
At initial audit, the core architecture, 19 database models, 8 CVE collectors, matching engine, risk engine, mock WhatsApp engine, and React UI were present. The audit identified specific configuration, reconciliation, cadence, webhook, and UI administration gaps—all of which have now been implemented and verified.

## 3. Files Inspected
- Root & Infra: `.env.example`, `.gitignore`, `docker-compose.yml`, `README.md`, `deployment/docker/Dockerfile.backend`, `deployment/docker/Dockerfile.frontend`, `deployment/reverse-proxy/nginx.conf`, `scripts/collect_linux_inventory.sh`, `scripts/collect_windows_inventory.ps1`, `scripts/backup_db.sh`.
- Backend: `requirements.txt`, `alembic.ini`, `alembic/env.py`, `alembic/versions/*`, `app/main.py`, `app/core/*`, `app/database/*`, `app/models/*`, `app/services/*`, `app/collectors/*`, `app/matching/*`, `app/risk/*`, `app/notifications/*`, `app/scheduler/*`, `app/api/*`, `tests/*`.
- Frontend: `package.json`, `tsconfig.json`, `vite.config.ts`, `src/App.tsx`, `src/api/client.ts`, `src/types/index.ts`, `src/pages/*`.

## 4. Files Modified / Added During Audit
- **Updated**: `.env.example`, `backend/app/core/config.py`, `backend/app/models/inventory.py`, `backend/app/models/cve.py`, `backend/app/services/inventory_importer.py`, `backend/app/collectors/manager.py`, `backend/app/scheduler/monitor.py`, `backend/app/matching/engine.py`, `backend/app/notifications/whatsapp.py`, `backend/app/notifications/alert_service.py`, `backend/app/api/routes/auth.py`, `backend/app/api/routes/inventory.py`, `backend/app/api/routes/operations.py`, `scripts/collect_linux_inventory.sh`, `frontend/src/types/index.ts`, `frontend/src/App.tsx`, `frontend/src/pages/InventoryPage.tsx`, `frontend/src/pages/OperationsPage.tsx`, `backend/tests/*`.
- **Added**: `backend/alembic/versions/37ce2859a3f6_add_reconciliation_fields_and_sync_.py`, `frontend/src/pages/UsersPage.tsx`, `PROJECT_AUDIT_REPORT.md`, `DEPLOYMENT_GUIDE.md`, `WHATSAPP_SETUP_GUIDE.md`, `INVENTORY_COLLECTION_GUIDE.md`, `SECURITY_CHECKLIST.md`.

## 5. Bugs Identified
1. **No production fail-safe on `.env` secrets**: `APP_ENV=production` did not reject default `JWT_SECRET_KEY`, weak `BOOTSTRAP_ADMIN_PASSWORD`, or SQLite `DATABASE_URL`.
2. **Alembic `NOT NULL` migration crash on populated SQLite**: Adding `NOT NULL` columns without `server_default` failed against the populated 7,042-row `cvewatch.db`.
3. **Aggressive partial-upload deactivation**: Uploading a partial list deactivated packages missing from that upload (`active_in_latest_import = False`), risking false uninstall assumptions.
4. **Host JSON metadata ignored**: Top-level `hostname`, `collection_date`, and `operating_system` from `collect_linux_inventory.sh` / `collect_windows_inventory.ps1` were not registered automatically.
5. **Over-frequent source polling**: Every 5-minute cycle polled all 8 external feeds regardless of update cadence.
6. **Missing WhatsApp Live Template & Webhooks**: Live mode sent plain `text` instead of Meta approved `template` payloads and lacked `GET/POST /api/v1/webhooks/whatsapp` with HMAC signature validation and recipient enable/disable toggles.
7. **Empty-package JSON bug in Linux collector**: `collect_linux_inventory.sh` produced empty string instead of `[]` if package query returned zero lines.
8. **Missing Frontend UI pages/controls**: Backend `users` endpoints had no UI page, and `recipients` lacked enable/disable/delete/mock-test controls.

## 6. Bugs Fixed
- Added `model_validator` in `config.py` that raises `PRODUCTION SAFETY ERROR` if `APP_ENV=production` uses insecure defaults, SQLite, or `DEBUG=true`.
- Added `server_default` to `37ce2859a3f6_add_reconciliation_fields_and_sync_.py` and verified zero-data-loss migration on `cvewatch.db`.
- Implemented `import_mode` (`partial_update` vs `complete_snapshot`) + `invalid_entries` filtering + `STALE` status marking on complete snapshots without deleting history.
- Added host JSON ingestion (`VERIFIED_HOST` OS + `EXPLICIT_VERIFIED` versions + `host_identifier` + `os_release` + `package_ecosystem`).
- Added `sync_interval_minutes` per source in `VulnerabilitySource` and `DEFAULT_SOURCE_INTERVALS` in `collectors/manager.py`.
- Implemented Meta approved `template` messaging, `WHATSAPP_LIVE_AUTHORIZED` gate, `PATCH /settings/recipients/{id}`, `POST /settings/recipients/{id}/test-mock`, and `GET/POST /webhooks/whatsapp` with `X-Hub-Signature-256` verification.
- Fixed `collect_linux_inventory.sh` empty-array JSON handling.
- Added `UsersPage.tsx`, dedicated `Recipient Allowlist` tab, `Runtime & Security Status` panel, and `Import History` table.

## 7. Features Implemented
- All 16 dashboard navigation sections wired to live FastAPI endpoints.
- Support for all inventory verification statuses (`UNKNOWN`, `IMPORTED_NAME_ONLY`, `EMBEDDED_IN_NAME`, `EXPLICIT_VERIFIED`, `STALE`, `INVALID`).
- Reproducible match evidence JSON and explainable `P1`–`P4` risk rationale.

## 8. Security Issues Identified & Mitigations
- **Argon2id + JWT**: Strong password hashing and signed bearer tokens (`PASS`).
- **RBAC Enforcement**: `Administrator`, `Security Analyst`, and `Read-only Auditor` enforced server-side (`PASS`).
- **Secret & Log Redaction**: `.env` gitignored; `RedactingFilter` masks `Bearer` and `apiKey` in logs; phone numbers masked in API responses (`PASS`).
- **Unresolved Production Risk (Local Dev Only)**: Local `cvewatch.db` uses the bootstrap dev password until deployed to production and changed; `WHATSAPP_APP_SECRET` must be set before enabling webhooks in production (`REQUIRES AUTHORIZATION`).

## 9. Backend Test Results
- `pytest -v`: **PASS** (13/13 tests passed in 4.44s — inventory TXT/CSV/JSON, invalid entries, host JSON, `STALE` reconciliation, dpkg backports, unrelated package rejection, alert dedup, KEV escalation, WhatsApp mock/live gates/retry/webhooks, production config guard, CISA KEV ETag `304` & `503` recovery, scheduler crash recovery, RBAC & audit logging).
- `pip check`: **PASS** (`No broken requirements found.`).
- Live ASGI endpoint check against `cvewatch.db`: **PASS** (`/health`, `/api/v1/auth/login`, `/api/v1/settings/runtime-status`, `/api/v1/dashboard/overview` with `7,042` packages, `/api/v1/auth/users`).
- Note: Direct uvicorn TCP port bind on `127.0.0.1:8000` inside the restricted agent sandbox returned `WinError 10013` (sandbox socket restriction), verified via ASGI `TestClient` instead.

## 10. Frontend Test Results
- TypeScript check & Vite production build (`tsc -b && vite build`): **PASS** (built in 3.08s, 0 errors).
- `npm audit`: **PASS** (`found 0 vulnerabilities`).
- Interactive headless browser E2E UI test: **NOT EXECUTED** (verified via TypeScript compilation + Vite bundle + backend API contract tests).

## 11. Database Test Results
- Alembic migrations (`0cd27d4a5012` → `37ce2859a3f6`) applied to populated SQLite `cvewatch.db`: **PASS** (7,042 packages preserved).
- Live PostgreSQL 16 instance test: **NOT EXECUTED** (`psql` / `docker` not installed on this workstation).

## 12. Docker Verification Status
- `docker-compose.yml`, `Dockerfile.backend`, `Dockerfile.frontend`, `nginx.conf` audited and consistent: **PASS (Static Review)**.
- Container runtime start (`docker compose up`): **NOT EXECUTED** (`docker` binary is not installed on this Windows workstation).

## 13. CVE Source Synchronization Status
- CISA KEV collector (`ETag` `304`, `503` retry/failure tracking), incremental cursors, and source cadence skipping verified via `httpx.MockTransport`: **PASS**.
- Live internet polling against NIST NVD / CISA / OSV / Ubuntu / Debian / Red Hat / GHSA / EPSS: **NOT EXECUTED** (requires deployment on server with outbound internet access & optional `NVD_API_KEY`).

## 14. WhatsApp Integration Status
- `WHATSAPP_MODE=mock` (default), mock success/failure simulation, deduplication, retry, live safety gates, approved template payload, webhook verification, and HMAC signature validation: **PASS**.
- Live Meta Graph API transmission: **REQUIRES AUTHORIZATION** (intentionally gated behind `WHATSAPP_MODE=live`, `WHATSAPP_LIVE_AUTHORIZED=true`, valid Meta tokens, approved template, and allowlisted recipients).

## 15. Remaining Blockers
1. Docker and PostgreSQL are not installed on this workstation (`NOT EXECUTED` for container runtime & live PostgreSQL).
2. Meta WhatsApp Business Cloud API credentials and approved template (`REQUIRES AUTHORIZATION`).
3. Outbound CVE sync on an approved internal server (`NOT EXECUTED` live).
4. `6,527` packages in `raw_inventory.txt` lack installed versions until host scripts are run on authorized infrastructure (`REQUIRES AUTHORIZATION`).

## 16. Exact Next Actions
1. Copy `.env.example` to `.env` and populate production secrets (`JWT_SECRET_KEY`, `BOOTSTRAP_ADMIN_PASSWORD`, `POSTGRES_PASSWORD`).
2. Deploy via `docker compose up -d --build` on your approved Linux server with internal TLS certificates.
3. Run `scripts/collect_linux_inventory.sh` / `scripts/collect_windows_inventory.ps1` on authorized hosts and import the JSON outputs to verify versions.
4. Follow `WHATSAPP_SETUP_GUIDE.md` before enabling `WHATSAPP_MODE=live`.

