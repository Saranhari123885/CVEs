# TechStack CVE Watch — Local Validation & Test Report

**Report Date**: 2026-12-06  
**Workstation**: Windows (`Python 3.12.10`, `Node v22.15.0`, `npm 10.9.2`)  
**Docker / WSL Status**: Docker Desktop and WSL 2 are not installed on this workstation.

---

## Test & Validation Matrix

| Area | Status | Observed Details |
| --- | --- | --- |
| 1. Windows Docker & WSL Check (`docker --version`, `wsl --version`) | **BLOCKED** | Docker Desktop and WSL 2 are not installed on this laptop. Official install instructions provided in `LOCAL_WINDOWS_SETUP.md`. |
| 2. Compose YAML Syntax Validation (`docker-compose.yml`, `docker-compose.prod.yml`) | **PASS** | Validated with `yaml.safe_load`; services `db`, `backend`, `frontend` verified. |
| 3. Docker Container Build & Live Compose Startup (`docker compose up -d --build`) | **NOT EXECUTED** | Blocked pending Docker Desktop installation. |
| 4. PostgreSQL Offline Migration DDL (`alembic upgrade head --sql`) | **PASS** | All 3 revisions (`0cd27d4a5012` -> `37ce2859a3f6` -> `6c5a2e06cb13`) rendered 472 lines of valid PostgreSQL DDL (`exit code 0`). |
| 5. Live PostgreSQL Container Runtime & Restart Persistence | **NOT EXECUTED** | Blocked pending Docker Desktop installation. |
| 6. SQLite Local Database Migrations (`alembic upgrade head`) | **PASS** | Migrated `cvewatch.db` cleanly while preserving `7,042` packages, `3,117` CVEs, `20,253` matches, and `1,747` alerts. |
| 7. Backend Automated Test Suite (`pytest -v`) | **PASS** | **18/18 tests passed** in 5.54s (startup, auth/RBAC, inventory import, CVE matching, dpkg backports, alert dedup, mock WhatsApp + `+91` validation, privacy checks, PDF/XLSX/CSV reports, scheduler recovery). |
| 8. Frontend TypeScript & Production Build (`tsc -b && vite build`) | **PASS** | Built cleanly into `frontend/dist/` in 2.79s with 0 errors. |
| 9. Frontend-to-Backend API Contract (ASGI `TestClient` + `vite.config.ts` proxy) | **PASS** | Verified `/health`, `/api/v1/auth/login`, `/api/v1/dashboard/overview`, `/api/v1/settings/runtime-status`, `/api/v1/reports/download`. |
| 10. Privacy & Secret Hygiene | **PASS** | Zero inventory transmitted to CVE APIs; `WHATSAPP_MODE=mock`, `WHATSAPP_LIVE_AUTHORIZED=false`; zero real WhatsApp messages sent; `.env` gitignored. |

