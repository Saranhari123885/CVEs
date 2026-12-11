# TechStack CVE Watch — Complete Technical Audit Report

**Scope Audited**: Complete FastAPI backend, React/TypeScript frontend, SQLAlchemy ORM + Alembic migrations, APScheduler monitoring loop, CVE collectors & matcher, Transactional Outbox, Telegram/Browser Push/WhatsApp channels, Nginx/Docker configs, and test suites.

---

## 1. Issue Summary by Severity & Resolution Status

### Critical Issues
| ID | Finding | Outcome |
|---|---|---|
| AUD-C1 | **Production Nginx config buffered SSE streams (`/api/v1/realtime/events`)**: Default `proxy_buffering on` and 120s timeout stalled real-time SSE events behind the reverse proxy. | **FIXED** — Added explicit unbuffered `location = /api/v1/realtime/events` block (`proxy_buffering off`, `proxy_read_timeout 3600s`, HTTP/1.1 keepalive) in both `nginx.conf` and `nginx.prod.conf`. |
| AUD-C2 | **Previous Browser Push failure on Windows (`No active browser push subscription found`)**: Test push could be triggered before registering a browser subscription, stale mismatched VAPID keys caused `InvalidStateError`, and `/sw.js` lacked `skipWaiting()`, error telemetry, or reliable click chaining. | **FIXED** — Updated `sw.js` and `NotificationsPage.tsx` with 8-stage diagnostics separating HTTP push acceptance from SW display, mismatched-key cleanup, disabled pre-sub test button, and `Cache-Control: no-store` on `/sw.js` in Nginx. *(Live Chrome DevTools check blocked by missing `DevToolsActivePort` on host.)* |

### High-Priority Issues
| ID | Finding | Outcome |
|---|---|---|
| AUD-H1 | **Missing API-level HTTP security headers & no-store auth cache controls**: FastAPI responses lacked `X-Content-Type-Options`, `X-Frame-Options`, `Permissions-Policy`, `CSP`, `HSTS` (prod), and `Cache-Control: no-store` on `/auth`/`/users`. | **FIXED** — Added `security_headers_middleware` in [main.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/main.py). |
| AUD-H2 | **Production config allowed wildcard CORS (`ALLOWED_ORIGINS=*`) with `allow_credentials=True`**: Browsers reject or misbehave and wildcards weaken cross-origin boundaries. | **FIXED** — Updated `Settings.validate_production_safety()` in [config.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/core/config.py) to raise `ValueError` on `*` or empty `ALLOWED_ORIGINS` in production. |
| AUD-H3 | **Non-admin notification history leakage**: `GET /telegram/history` and `GET /notifications/history` could return other users' delivery rows to non-admin roles. | **FIXED** — Filtered both endpoints by `current_user.id` for non-admin roles, matching `/push/history`. |
| AUD-H4 | **Database backup safety in Git**: `.gitignore` did not exclude `backups/` or `*.sql.gz`. | **FIXED** — Added `backups/` and `*.sql.gz` to `.gitignore`. |

### Medium-Priority Issues
| ID | Finding | Outcome |
|---|---|---|
| AUD-M1 | **Docker multi-worker scheduler hazard & missing `COOKIE_SECURE=true` override**: `Dockerfile.backend` omitted `--workers 1` explicitly and `docker-compose.prod.yml` omitted `COOKIE_SECURE: "true"`. | **FIXED** — Added `--workers 1` in `Dockerfile.backend` and `COOKIE_SECURE: "true"` + `SCHEDULER_ENABLED` toggle in `docker-compose.prod.yml`. |
| AUD-M2 | **Backend password complexity discrepancy**: Docs & UI enforced `12+` characters with special characters, whereas `_validate_strong_password` enforced `>=10` without checking special chars. | **FIXED** — Aligned [auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py) `_validate_strong_password` and Pydantic schemas to `>=12` chars with upper, lower, digit, and special character. |
| AUD-M3 | **Self-role change HTTP status**: `users.py` returned `400` instead of `403` on self-role alteration attempts. | **FIXED** — Returns explicit `403 Forbidden`. |

### Low-Priority / External Blockers
| ID | Finding | Status |
|---|---|---|
| AUD-L1 | Outbound email SMTP disabled locally (`SMTP_ENABLED=false`) | **PARTIAL (Intentional)** — Option B returns single-display setup token cleanly with `email_dispatched: false`. |
| AUD-L2 | `fpdf2` `ln=True` deprecation warnings in test output | **LOW** — Non-blocking functional pass in `reports.py`. |
| AUD-L3 | Offline `npm audit` blocked by sandbox network isolation | **BLOCKED (Offline)** — Must be run once in connected environment before production artifact release. |
| AUD-L4 | Live Chrome DevTools verification (`localhost:5173`) | **BLOCKED** — `DevToolsActivePort` absent until operator enables `chrome://inspect/#remote-debugging` or tests manually. |

---

## 2. Architecture Verification Status by Module

| Module | Status | Verified Checks |
|---|---|---|
| Collectors & 5-Min Scheduler ([manager.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/collectors/manager.py), [monitor.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/scheduler/monitor.py)) | **PASS** | Per-source intervals respected, ETag/failure handling tested, crash recovery for stale `RUNNING` jobs verified, zero inventory leakage. |
| Matching & Risk Engine ([engine.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/matching/engine.py), [risk/engine.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/risk/engine.py)) | **PASS** | Ubuntu/Debian backport version comparison verified; missing installed versions never promoted to `CONFIRMED_AFFECTED`. |
| Alert Deduplication & Outbox ([alert_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/notifications/alert_service.py), [realtime_notifications.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/realtime_notifications.py)) | **PASS** | Fingerprint deduplication, KEV/status escalation, non-blocking async worker commit boundary, restart recovery, and bounded backoff verified. |
| Database Schema & `cvewatch.db` ([models/](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/models)) | **PASS** | `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`, Alembic head `a772d1f1d998`, existing `7,042` techs / `3,502` CVEs / `2,004` alerts intact. |

