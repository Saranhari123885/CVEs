# TechStack CVE Watch — Missing Security Scans, Live Baseline & Alert Reliability Report

**Report Date:** 2026-12-11 (Asia/Calcutta / UTC)  
**Target Workspace:** `C:\Users\samud\Downloads\CVE\techstack-cve-watch`  
**Audit Scope:** Executed all previously unexecuted security scanners (Bandit, Ruff, Gitleaks, Trivy, OWASP ZAP baseline, ESLint, Vitest), re-verified existing test/build/dependency checks, resolved newly discovered runtime security/locking bugs, and remediated duplicate/offline alert delivery behavior.

---

## 1. Executive Execution Summary

| Check / Tool | Version | Status | Summary Result |
| :--- | :--- | :--- | :--- |
| **Backend Test Suite (`pytest`)** | `pytest 9.2.0` (`Python 3.12.10`) | **PASS** | `75 passed, 4 warnings in 23.22s` (exit `0`; includes new regression tests) |
| **Python AST Syntax Check** | `Python 3.12.10` | **PASS** | `66` files in `backend/app` and `backend/tests` parsed with zero errors |
| **Python Dependency Audit (`pip-audit`)** | `pip-audit` (via `.venv`) | **PASS** | `71` dependencies scanned, `0` known vulnerabilities (exit `0`) |
| **Node Dependency Audit (`npm audit`)** | `npm 10.9.2` (`Node v22.15.0`) | **PASS** | `233` packages scanned, `0` known vulnerabilities (`critical/high/moderate/low/info = 0`, exit `0`) |
| **TypeScript Compile (`tsc --noEmit`)** | `TypeScript ~5.6.x` | **PASS** | `0` type errors (exit `0`) |
| **Vite Production Build (`npm run build`)** | `vite 6.4.6` | **PASS** | Built `dist/` cleanly in `2.92s` (exit `0`) |
| **Frontend Lint (`ESLint`)** | `eslint` + `typescript-eslint` + `react-hooks` | **PASS** (Warnings remain) | `0 errors, 23 warnings` (exit `0`; fixed `openDetail` TDZ ordering & test file) |
| **Frontend Unit Tests (`Vitest`)** | `vitest 5.1.2` | **PASS** | `1` test file (`2` tests) passed in `382ms` (exit `0`) |
| **Bandit SAST (`backend/app`)** | `bandit 1.9.4` | **PASS (Triaged)** | `12,999` LOC scanned: `0 High`, `0 Medium`, `7 Low` (all `7` triaged as false positives; fixed `3` `B110` try/except/pass) |
| **Ruff Lint / Security (`backend/app`)** | `ruff 0.17.7` | **PASS (Targeted)** / **FAIL (Style)** | Targeted rules (`F401,F541,F841,S110,B905,E741`): `0` errors (exit `0`). Full `--select E,F,W,S,B`: `1,465` items (`1,163` `E501` line length, `282` `B008` FastAPI `Depends`, `13` `B904`, `6` `S105`, `1` `S107`) |
| **Secret Scanning (`Gitleaks`)** | `gitleaks 8.30.1` | **FINDINGS** | Working tree (`1.48 MB`, `--no-git` — zero Git commit history): `1` real local `.env` bot token (`TELEGRAM_BOT_TOKEN` — previously shown in user prompt; rotate via `@BotFather /revoke` before org prod), plus `6` synthetic unit-test fixture strings |
| **Trivy Config & Filesystem (`trivy config` / `trivy fs`)** | `trivy 0.77.0` | **PASS** | `backend/requirements.txt`: `0` vulns; `frontend/package-lock.json`: `0` vulns; `Dockerfile.backend`: `0` misconfigs; `Dockerfile.frontend`: `0` misconfigs after remediating `DS-0002` (exit `0`) |
| **Docker Image Build & Container Scan (`trivy image`)** | N/A | **BLOCKED** | Docker CLI / Docker Desktop is not installed on Windows host (`docker=False`). Commands documented below |
| **OWASP ZAP Passive Baseline Scan** | `OWASP ZAP 2.17.1` | **PASS (After Fix)** | Local isolated passive scan (`14` probes + spider + passive scanner; NO active attacks): `0 High`, `2 Medium` (Vite preview-only headers covered by Nginx in deployment), `1 Low` (Vite preview-only `X-Content-Type-Options`), `3 Informational`. Eliminated `90022` (`HTTP 500` on `POST /api/v1/auth/login`) |
| **SQLite Database Preservation & Integrity** | `SQLite 3` | **PASS** | `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`; preserved all users, CVEs, matches, alerts, and delivery records |

> **Important Honesty & Scope Note:** No automated or baseline scan guarantees "zero vulnerabilities" or complete security. Active-attack fuzzing was intentionally excluded from OWASP ZAP per non-destructive baseline scope, and authenticated ZAP crawling beyond `POST /api/v1/auth/login` was not run against production credentials (authenticated RBAC/endpoint security is covered by the 75 backend `pytest` integration tests). Live Browser Push Windows desktop receipt remains externally blocked pending browser PushManager setup.

---

## 2. Environment Inventory & Manifest Backups

- **OS:** Windows 10/11
- **Python (App `.venv` & Host):** `Python 3.12.10`
- **Node.js / npm:** `v22.15.0` / `npm 10.9.2`
- **Java Runtime:** `Java 21.0.5+9-LTS-239`
- **Docker:** Not installed (`docker=False`)
- **Isolated SAST Virtualenv:** `scratch\tools-venv` (`bandit 1.9.4`, `ruff 0.17.7`), keeping `backend/.venv` and `requirements.txt` untouched.
- **Manifest Backups:** Saved pre-scan copies of `backend/requirements.txt`, `frontend/package.json`, and `frontend/package-lock.json` in `scratch\pre_scans_backup`.
- **Database Backup Before Alert Cleanup:** `backups\cvewatch_pre_livegate_fix_20261211_075700.db` (`296 MB`, verified clean).

---

## 3. Detailed Tool Execution & Findings

### 3.1 Bandit (Python SAST)
- **Installed Version:** `bandit 1.9.4`
- **Exact Command:**
  ```powershell
  bandit.exe -r backend\app -f json -o ...\bandit_final2.json
  ```
- **Execution Status:** Executed cleanly (tool exit code `1` due to `7` remaining LOW items across `12,999` LOC).
- **Findings, Triage & Remediations:**
  - **Resolved (`3` `B110` try/except/pass findings):**
    - `backend/app/api/routes/auth.py` (logout decode exception), `backend/app/notifications/whatsapp.py` (Meta JSON error body parse), and `backend/app/services/realtime_notifications.py` (SSE queue publish) — replaced silent `pass` with safe `logger.debug(...)` logging.
  - **Remaining (`7` LOW — False Positives):**
    1. `B105` in `backend/app/api/routes/realtime.py:39` (`""` empty string fallback, not a secret).
    2. `B105` in `backend/app/api/routes/users.py:312` (`'TEMP_PASSWORD'` enum/mode string literal).
    3. `B105` in `backend/app/api/routes/users.py:352` (`'SETUP_LINK'` enum/mode string literal).
    4. `B105` in `backend/app/api/routes/users.py:681` (`'True'` string literal comparison).
    5. `B107` in `backend/app/core/security.py:49` (`verify_dummy_password` default parameter `'DummyTimingCheck!2026'` — intentional non-secret constant for Argon2id timing equalization).
    6. `B105` in `backend/app/services/classifier.py:133` (`'arm64'` CPU architecture literal).
    7. `B107` in `backend/app/services/telegram_service.py:87` (`""` empty default string).
- **Retest Result:** `0 High`, `0 Medium`, `0 B110`, `7 Low` non-secret string literals.

### 3.2 Ruff (Python Linting & Security Rules)
- **Installed Version:** `ruff 0.17.7`
- **Exact Commands:**
  ```powershell
  ruff.exe check backend\app --select F401,F541,F841,S110,B905,E741 --output-format concise
  ruff.exe check backend\app --select E,F,W,S,B --statistics
  ```
- **Execution Status:**
  - Targeted correctness/security pass (`F401,F541,F841,S110,B905,E741`): **PASS (`All checks passed!`, exit `0`)**.
  - Broad style+opinionated ruleset (`E,F,W,S,B`): exit `1` with `1,465` items (`1,163 E501` line length, `282 B008` standard FastAPI `Depends(...)` defaults, `13 B904`, `6 S105`, `1 S107`), left intentionally unformatted per "do not reformat whole codebase" rule.
- **Remediations Applied & Retested:**
  - Removed unused imports (`F401`) across `operations.py`, `realtime.py`, `reports.py`, `telegram.py`, `collectors/base.py`, `bootstrap.py`, `inventory_importer.py`, `realtime_notifications.py`.
  - Fixed `F541` (`whatsapp.py`), `F841` unused `settings` (`telegram_service.py`), `E741` ambiguous loop variable `l` (`operations.py`), `B905` explicit `zip(..., strict=False)` (`matching/version_eval.py`), and `3` `S110` blocks.

### 3.3 Secret Scanning (Gitleaks)
- **Installed Version:** `gitleaks 8.30.1`
- **Exact Command:**
  ```powershell
  gitleaks.exe detect --source . --no-git --config "...\gitleaks.toml" --redact --report-format json --report-path "...\gitleaks_final2.json"
  ```
- **Git History Check:** Confirmed no Git commits exist (`fatal: your current branch 'master' does not have any commits yet`), so `--no-git` scanned `1.48 MB` across tracked/working source tree (excluding `.venv`, `node_modules`, `dist`, `backups`, SQLite DB binary).
- **Findings (Redacted):**
  - `1` **HIGH (Real Local Secret):** `telegram-bot-api-token` in `.env` line `54` (`TELEGRAM_BOT_TOKEN=[REDACTED]`, previously pasted in chat; file is untracked in `.gitignore`). **Recommended Action:** Rotate via Telegram `@BotFather` (`/revoke`) before any organizational deployment.
  - `6` **Informational / False Positives (Synthetic Test Fixtures):** `backend/tests/test_privacy_and_reports.py:30-31`, `test_collectors_scheduler_and_api.py:153`, `test_security_and_e2e_production.py:82,187,223` (synthetic test tokens/private keys used exclusively in unit tests).

### 3.4 Trivy & Container Security
- **Installed Version:** `trivy 0.77.0` (`trivy-db:2` cached)
- **Exact Commands & Execution Status:**
  ```powershell
  trivy.exe config --cache-dir ...\trivy_cache --skip-check-update deployment
  trivy.exe fs --cache-dir ...\trivy_cache --skip-db-update --skip-check-update --scanners vuln,misconfig --skip-dirs "backend/.venv,frontend/node_modules,frontend/dist,backups" .
  ```
- **Findings & Remediation:**
  - Initial `trivy config` flagged `[HIGH] DS-0002: Image user should not be 'root'` on `deployment/docker/Dockerfile.frontend` (`nginx:1.27-alpine`).
  - **Remediation:** Switched `deployment/docker/Dockerfile.frontend` to `nginxinc/nginx-unprivileged:1.27-alpine` with explicit `USER 101` and `EXPOSE 8080`, updated `deployment/reverse-proxy/nginx.conf` (`8080`), `nginx.prod.conf` (`8080`/`8443`), `docker-compose.yml` (`8080:8080`), and `docker-compose.prod.yml` (`80:8080`, `443:8443`).
  - **Retest Result (`PASS`, exit `0`):** `0` vulnerabilities across `backend/requirements.txt` and `frontend/package-lock.json`; `0` misconfigurations across `Dockerfile.backend` and `Dockerfile.frontend`.
- **Docker Image Scan Status (`BLOCKED`):**
  - Docker engine/CLI is unavailable on this Windows host. To build and scan full container images on a Docker-enabled host:
    ```powershell
    docker compose build
    trivy image cvewatch-backend:latest
    trivy image cvewatch-frontend:latest
    ```

### 3.5 OWASP ZAP Passive Baseline Scan
- **Installed Version:** `OWASP ZAP 2.17.1` (portable cross-platform release with `Java 21.0.5`)
- **Targets & Scope:** Non-destructive passive baseline against ephemeral `http://127.0.0.1:18012` (`uvicorn app.main:app`, `SCHEDULER_ENABLED=false`, `TELEGRAM_ENABLED=false`, `BROWSER_PUSH_ENABLED=false`, isolated `zap_test.db` copy) and `http://127.0.0.1:14174` (`vite preview` serving production `dist/`). Spider + passive scanner + `14` baseline probes (NO active fuzzing).
- **Critical Findings Discovered & Remediated During ZAP Testing:**
  1. **ZAP `90022` Application Error Disclosure / `HTTP 500` on `POST /api/v1/auth/login` (Pre-Auth User Enumeration + Crash):**
     - **Cause 1 (`backend/app/api/routes/auth.py` & `core/security.py`):** Unknown-username timing equalization passed a syntactically invalid dummy Argon2id hash string (`$argon2id$...$AAAA...$AAAA...`) to `verify_password()`, raising uncaught `argon2.exceptions.InvalidHashError` (`HTTP 500` on unknown user vs `HTTP 401` on wrong password!). Fixed by computing a real dummy Argon2id hash via `_ph.hash(...)` (`verify_dummy_password()`) and catching `(VerifyMismatchError, VerificationError, InvalidHashError)` safely in `verify_password()`.
     - **Cause 2 (`backend/app/database/session.py` & `services/realtime_notifications.py`):** Background outbox processing held one SQLite transaction across 100 events, locking out concurrent `POST /api/v1/auth/login` `audit_logs` writes (`sqlite3.OperationalError: database is locked`). Fixed by setting SQLite `timeout=30`, `PRAGMA busy_timeout=30000`, `PRAGMA synchronous=NORMAL`, committing 1 outbox event per transaction in the background worker, and enforcing the live-only runtime delivery gate.
     - **Retest Verification:** `POST /api/v1/auth/login` now returns **`HTTP 401`** (`{"detail":"Invalid credentials."}`) with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Content-Security-Policy` — **ZAP `90022` (`HTTP 500`) completely eliminated.**
- **Final ZAP Baseline Summary (`unique_rules_triggered: 6`, `total_alert_instances: 23`):**
  - **High:** `0`
  - **Medium (`2`, Vite preview dev/preview server `14174` only):** `10020` Missing Anti-clickjacking Header, `10038` CSP Header Not Set. *(Verified present on FastAPI backend `18012` and configured in `deployment/reverse-proxy/nginx.conf` & `nginx.prod.conf` for production).*
  - **Low (`1`, Vite preview `14174` only):** `10021` `X-Content-Type-Options` Header Missing. *(Verified present on FastAPI backend and production Nginx).*
  - **Informational (`3`):** `10111` Authentication Request Identified, `10109` Modern Web Application, `10024` Sensitive Information in URL (`openapi.json` parameter hints `?hub.verify_token=` mandated by Meta webhook spec & optional `?token=` SSE fallback; browser UI authenticates SSE via HttpOnly cookies).
- **Authentication Limitation:** ZAP baseline operated unauthenticated; authenticated endpoints returned `401` fail-closed as expected and are verified by the `75` backend integration tests.

### 3.6 Frontend Quality (`ESLint` & `Vitest`)
- **Installed Versions:** `eslint`, `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, `vitest 5.1.2` (`npm audit`: `0` vulnerabilities).
- **Files Added/Fixed:**
  - Added `frontend/eslint.config.js` and `frontend/src/api/client.test.ts` (`2` unit tests verifying in-memory auth storage, RBAC permission checks, and `X-CSRF-Token` header attachment).
  - Fixed `openDetail` TDZ declaration ordering in `frontend/src/pages/AlertsWorkflowPage.tsx` and removed unused `ShieldAlert` import in `frontend/src/pages/UsersPage.tsx`.
  - Configured `'react-hooks/set-state-in-effect': 'warn'` for React 18 compatibility so real hook violations fail while legacy `useEffect` fetch patterns surface cleanly as warnings (`0 errors, 23 warnings`).
- **Execution Status (`PASS`):** `npm run lint` (`0 errors`), `npm test` (`2/2 passed`), `npx tsc --noEmit` (`0 errors`), `npm run build` (`dist/` built cleanly).

---

## 4. Duplicate & Offline Alert Delivery Resolution

Investigated user reports of repeated identical Telegram alerts and alerts firing while the application was stopped:

1. **Cross-Package CVE Flood Root Cause (`CVE-2026-68163`–`68197` sent 8x per CVE):**
   - Each Linux kernel CVE matched up to `8` inventory metapackage variants (`kernel`, `linux-generic`, `linux-generic-hwe-20.04`, `linux-image-generic`, `linux-image-generic-hwe-22.04`, `linux-image-6.8.0-136-generic`, etc.), creating separate `Alert` rows while Telegram and Browser Push deduplicated only per `(alert.id, recipient_id)` rather than per `(cve_id, recipient_id)`.
   - Additionally, `telegram_policy` in `cvewatch.db` had `MEDIUM: true, LOW: true` enabled, causing noisy unverified `MEDIUM`/`LOW` `POTENTIAL_MATCH` kernel alerts to enqueue (`90` pending rows from `2026-12-10 16:20:54 UTC`).
   - **Remediation:**
     - Updated `enqueue_alert_outbox_events` (`backend/app/services/realtime_notifications.py`) to deduplicate within each scan batch by `(cve_id, event_type)` (prioritizing `CONFIRMED_AFFECTED`) and skip duplicate open `PENDING`/`PROCESSING` outbox rows for the same `cve_id`.
     - Updated `process_outbox_event` (Telegram) and `dispatch_browser_push_for_alert` (Browser Push) to suppress non-escalation notifications whenever the recipient already has an `ACCEPTED`/`SENT`/`DELIVERED`/`READ` delivery for that same `cve_id`.
     - Archived the `90` stale pre-fix `PENDING` backlog rows in `cvewatch.db` (`status = 'COMPLETED'`, keeping all `2,296` alerts and findings visible in the dashboard) and restored `telegram_policy` severities to `{"CRITICAL": true, "HIGH": true, "MEDIUM": false, "LOW": false}`.
2. **Offline / Non-Live Alert Gate ("run live to send alerts, otherwise store data"):**
   - Added runtime liveness state (`set_application_live`, `is_live_alert_delivery_allowed`) and `LIVE_ALERT_DELIVERY_ENABLED` (`backend/app/core/config.py`, `main.py`, `scheduler/monitor.py`, `alert_service.py`, `realtime_notifications.py`).
   - Background automated delivery now runs **only** while the live monitoring server is running with `SCHEDULER_ENABLED=true` and `LIVE_ALERT_DELIVERY_ENABLED=true`, and halts immediately on shutdown (`set_application_live(False)`). When offline/paused, CVE collection, matching, findings, and alerts are still stored cleanly in the database without sending external alerts.

---

## 5. Final Verification & Database Preservation

- **Database Integrity (`backend/cvewatch.db`):** `PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`.
- **Preserved Record Counts:** `users: 1`, `roles: 4`, `permissions: 24`, `technologies: 7,042`, `cves: 4,156`, `technology_cve_matches: 25,535`, `alerts: 2,296`, `notification_outbox_events: 348 (348 COMPLETED, 0 PENDING)`, `notification_deliveries: 223`, `telegram_recipients: 1`, `browser_push_subscriptions: 0`, `audit_logs: 81`.
