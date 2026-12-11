# FINAL INDEPENDENT VERIFICATION REPORT — TechStack CVE Watch

**Verification Date (UTC):** 2026-12-10
**Workspace:** `C:\Users\samud\Downloads\CVE\techstack-cve-watch`
**Final Status:** **REMEDIATED — MEDIUM/LOW FINDINGS REMAIN** *(Controlled evaluation ready after manual Windows Chrome push verification; production deployment requires PostgreSQL/TLS/secret rotation.)*

---

## 1. Individual Verification of Findings FND-001 through FND-017

1. **FND-001 (HIGH) — RBAC Hierarchy Bypass in User Management**
   - **Original Vulnerability:** `_assert_can_manage_target_user` only blocked `target_role == "SUPER_ADMIN"`, allowing a custom rank-30 role with `users.*` permissions to edit, suspend, or reset `SECURITY_ADMIN` (rank 70) accounts.
   - **Affected File/API:** [users.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/users.py) (`PATCH/POST /api/v1/users/{id}*`).
   - **Code Modification:** Added hierarchy check `if target_rank > actor_rank:` when `actor_role != "SUPER_ADMIN"` and `actor.id != target.id`.
   - **Regression Test:** `test_rbac_hierarchy_and_granular_permission_regressions` (`test_enterprise_audit_regressions.py`).
   - **Actual Output:** `PASSED` — `PATCH /users/{sa_id}`, `POST /users/{sa_id}/suspend`, and `POST /users/{sa_id}/reset-password` returned HTTP `403`.
   - **Security Impact:** Prevents vertical privilege escalation between administrative ranks.
   - **Independently Verified:** **YES (VERIFIED)**
   - **Remaining Limitations:** Equal-rank peer modification (`SECURITY_ADMIN` vs another `SECURITY_ADMIN`) remains permitted by design unless separated.

2. **FND-002 (HIGH) — Missing CSRF Validation on `/auth/refresh` and `/auth/logout`**
   - **Original Vulnerability:** Cookie-authenticated `POST /api/v1/auth/refresh` and `POST /api/v1/auth/logout` bypassed `_enforce_csrf_for_cookie()`.
   - **Affected File/API:** [auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py).
   - **Code Modification:** Invoked `_enforce_csrf_for_cookie(request)` in `refresh_session` and cookie-authenticated `logout`.
   - **Regression Test:** `test_auth_csrf_refresh_logout_enumeration_and_token_purpose_regressions`.
   - **Actual Output:** `PASSED` — Requests without `X-CSRF-Token` returned `403`; requests with valid CSRF cookie/header returned `200`.
   - **Security Impact:** Eliminates cross-site forced logout and silent session refresh rotation.
   - **Independently Verified:** **YES (VERIFIED)**
   - **Remaining Limitations:** Subdomain cookie scoping requires keeping sibling subdomains trusted.

3. **FND-003 (HIGH) — Web Push SSRF (IPv4/IPv6/Redirects/DNS Rebinding) & Error URL Leak**
   - **Original Vulnerability:** Any `VIEWER` could register `http://localhost` or private/metadata URLs via `/api/v1/push/subscribe` and trigger outbound requests via `/api/v1/push/test`; push errors leaked full capability URLs.
   - **Affected File/API:** [browser_push.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/browser_push.py), [browser_push_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/browser_push_service.py).
   - **Code Modification:** Added `_is_forbidden_ip` (checking IPv4 private/loopback/link-local/CGNAT `100.64.0.0/10`/multicast/reserved/`not is_global`, IPv6 `::1`/`fe80::1`/`fc00::/7`/`::ffff:127.0.0.1`/`::ffff:169.254.169.254`), `validate_push_endpoint_url()`, `_SafePushSession` (disabling HTTP redirects and pinning TCP connections directly to the validated resolved IP with TLS `server_hostname` + `assert_hostname` to prevent DNS rebinding), and URL masking in `sanitize_push_error()`.
   - **Regression Test:** `test_ssrf_push_redaction_and_scoped_counts_regressions`.
   - **Actual Output:** `PASSED` — Blocked all 13 IPv4/IPv6/internal SSRF URLs (`400`), blocked `302` redirects (`ValueError: HTTP redirects are forbidden`), verified IP pinning (`https://93.184.216.34/` with `Host: push.rebind-test.example`), and stripped capability secrets in `sanitize_push_error()`.
   - **Security Impact:** Prevents Server-Side Request Forgery against internal/metadata infrastructure.
   - **Independently Verified:** **YES (VERIFIED via unit/mocked socket+Session negative tests)**
   - **Remaining Limitations:** Redirect & DNS rebinding protection on live network sockets was verified with mocked `socket.getaddrinfo` / `requests.Session.send` (real malicious redirect server was not stood up).

4. **FND-004 (HIGH) — CSV & XLSX Formula Injection (CWE-1236)**
   - **Original Vulnerability:** Raw `=`, `+`, `-`, `@`, `\t`, `\r` strings flowed unescaped into CSV and `.xlsx` exports across reports, inventory, and matches.
   - **Affected File/API:** [reports.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/reports.py), [cves.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/cves.py), [inventory.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/inventory.py).
   - **Code Modification:** Implemented `sanitize_spreadsheet_cell()` stripping `\x00` and prefixing strings starting with `\t`, `\r`, `\n`, `\x0b`, `\x0c` or whitespace + `=`, `+`, `-`, `@` with `'`, applied to all CSV and XLSX writers.
   - **Regression Test:** `test_csv_xlsx_formula_injection_audit_redaction_and_sse_auth_regressions`.
   - **Actual Output:** `PASSED` — All 9 tested prefixes/whitespace/control payloads neutralized; `.xlsx` verified `data_type == "s"` (not formula).
   - **Security Impact:** Prevents spreadsheet macro/DDE execution on analyst workstations.
   - **Independently Verified:** **YES (VERIFIED)**
   - **Remaining Limitations:** Legacy already-downloaded files cannot be sanitized retroactively.

5. **FND-005 (HIGH) — Pre-Authentication Account Existence & Status Enumeration**
   - **Original Vulnerability:** `POST /api/v1/auth/login` returned HTTP `423`/`403` status distinctions (`LOCKED`, `SUSPENDED`, `DEACTIVATED`, `PENDING`) before verifying passwords, enabling user enumeration.
   - **Affected File/API:** [auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py).
   - **Code Modification:** Executed Argon2id verification (plus dummy verify when `user is None`) BEFORE disclosing account lifecycle state; wrong passwords return `401 Invalid credentials.` (until lockout threshold triggers).
   - **Regression Test:** `test_auth_csrf_refresh_logout_enumeration_and_token_purpose_regressions`.
   - **Actual Output:** `PASSED` — Bad password on `PENDING` or `SUSPENDED` returned `401`; valid password on `SUSPENDED` returned `403`.
   - **Security Impact:** Prevents unauthenticated attackers from enumerating employee usernames/emails or status.
   - **Independently Verified:** **YES (VERIFIED)**
   - **Remaining Limitations:** An attacker exceeding the lockout threshold on a valid username can still observe `423` on threshold trigger (intended brute-force defense).

6. **FND-006 (HIGH) — Vulnerable Python Dependencies (`pip-audit`)**
   - **Original Vulnerability:** `pip-audit 2.10.1` reported **64 known vulnerabilities across 6 Python packages** (`fpdf2==2.8.2`, `python-multipart==0.0.20`, `PyJWT==2.10.1`, `starlette==0.41.3`, `pytest==8.3.4`, `pip==25.0.1`).
   - **Affected File/API:** [requirements.txt](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/requirements.txt) & `backend\.venv`.
   - **Code Modification:** Upgraded to `fastapi==0.166.0`, `starlette==1.10.0`, `python-multipart==0.0.34`, `PyJWT==2.15.1`, `fpdf2==2.9.0`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `pip==26.3.1`.
   - **Regression Test / Scan:** Re-ran `pip-audit.exe --local --timeout 30` and full `pytest -v`.
   - **Actual Output:** `No known vulnerabilities found` (exit `0`, 0 CVEs across 91 installed packages); `74 passed in 20.90s`.
   - **Security Impact:** Eliminates known DoS, multipart, JWT, and SVG resource exhaustion advisories.
   - **Independently Verified:** **YES (VERIFIED)**
   - **Remaining Limitations:** Future CVEs require periodic `pip-audit` / `npm audit` CI runs.

7. **FND-007 (MEDIUM) — Locked Refresh Bypass, Token Purpose Confusion, Single-Use TOCTOU**
   - **Original/File:** [auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py), [users.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/users.py), [telegram.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/telegram.py).
   - **Fix & Test:** Checked `locked_until` on `/refresh`; enforced `expected_purpose` (`SETUP` vs `RESET`); added conditional atomic `UPDATE ... WHERE used_at IS NULL` on refresh, password reset, and Telegram link tokens; revoked stale unused reset tokens on reset/suspend/change-password (`test_auth_csrf_refresh_logout_enumeration_and_token_purpose_regressions`: `PASSED`).
   - **Independently Verified:** **YES (VERIFIED)** (note single-row atomic claim verified sequentially; multi-process concurrent DB contention requires PostgreSQL in prod).

8. **FND-008 (MEDIUM) — Granular RBAC Gaps Across Secondary Actions & Scopes**
   - **Original/File:** [users.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/users.py), [operations.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/operations.py), [realtime.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/realtime.py), [browser_push.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/browser_push.py), [telegram.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/telegram.py).
   - **Fix & Test:** Gated `must_change_password` on `users.reset_password`, `audit_history` on `audit.view`, `RESOLVE`/`REOPEN` on `findings.update_status`, `verified_version` on `inventory.manage`, SSE on `dashboard.view` + session expiry, push `scope=mine` counts to caller, `scope=all` to `notifications.manage`, and Telegram `last_test` to admins (`test_rbac_hierarchy_and_granular_permission_regressions`, `test_ssrf_push_redaction_and_scoped_counts_regressions`, SSE test: `PASSED`).
   - **Independently Verified:** **YES (VERIFIED)** (note SSE global event queue broadcasts non-PII alert metadata to authenticated `dashboard.view` holders).

9. **FND-009 (MEDIUM) — Unredacted Audit Details, Push Error URLs & Health Exceptions**
   - **Original/File:** [audit.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/audit.py), [browser_push_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/browser_push_service.py), [realtime.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/realtime.py).
   - **Fix & Test:** Recursive secret-key redaction in `record_audit_log`, URL masking in `sanitize_push_error`, generic error message in `/system/health` (`test_csv_xlsx_formula_injection_audit_redaction_and_sse_auth_regressions`: `PASSED`).
   - **Independently Verified:** **YES (VERIFIED)** (note `/system/health` DB failure fallback tested by inspection; live SQLite failure not injected).

10. **FND-010 (MEDIUM) — Concurrent Monitoring Cycle Job Clobbering**
    - **Original/File:** [monitor.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/scheduler/monitor.py).
    - **Fix & Test:** Added `_cycle_lock` mutex so overlapping scans return `SKIPPED` instead of marking active `SyncJob` rows `FAILED` (`test_scheduler_recovers_stale_running_jobs`: `PASSED`).
    - **Independently Verified:** **PARTIAL** (crash recovery verified via test; simultaneous multi-thread contention inferred from `threading.Lock(blocking=False)`).

11. **FND-011 (MEDIUM) — Matching / dpkg Version Eval / Cross-OS / Backport Bugs**
    - **Original/File:** [version_eval.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/matching/version_eval.py), [engine.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/matching/engine.py), [redhat_ghsa.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/collectors/redhat_ghsa.py), [collectors/base.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/collectors/base.py), [manager.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/collectors/manager.py), [os_identifier.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/os_identifier.py).
    - **Fix & Test:** Fixed dpkg alpha vs punctuation precedence, `STALE` clearing guard, distro-vs-upstream backport guard, cross-OS filtering, RedHat package splitting & GHSA `MODERATE` mapping, HTTP-date `Retry-After` parsing, rollback on collector failure, and OS asset non-overwrite (`test_matching_version_eval_and_outbox_recovery_regressions`, `test_matching_engine.py`: `PASSED`).
    - **Independently Verified:** **YES (VERIFIED)** for matching/dpkg/STALE; collector rollback & `Retry-After` date verified by inspection (`collectors` live external feeds not invoked).

12. **FND-012 (MEDIUM) — Outbox Push Retry, Stale `PROCESSING` Recovery, Telegram Retries**
    - **Original/File:** [browser_push_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/browser_push_service.py), [realtime_notifications.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/realtime_notifications.py), [telegram_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/telegram_service.py), [alert_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/notifications/alert_service.py).
    - **Fix & Test:** Implemented `retry_pending_push_deliveries`, `recover_stale_outbox_events` recovery of `PROCESSING` deliveries, Telegram `is_test == False` retry filter + exponential backoff + `FAILED` exhaustion, WhatsApp retry `template_params` (`test_matching_version_eval_and_outbox_recovery_regressions`: `PASSED`).
    - **Independently Verified:** **YES (VERIFIED)**

13. **FND-013 (MEDIUM) — Infrastructure / Nginx `/sw.js` Headers / Docker `--proxy-headers` / Healthcheck**
    - **Original/File:** [nginx.conf](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/reverse-proxy/nginx.conf), [nginx.prod.conf](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/reverse-proxy/nginx.prod.conf), [Dockerfile.backend](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/docker/Dockerfile.backend), [docker-compose.yml](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/docker-compose.yml).
    - **Fix & Test:** Re-declared security headers in `/sw.js`, updated HTTP/2 & TLS config + port-80 `/health` exception, added `--proxy-headers` and compose resource limits/`no-new-privileges`.
    - **Independently Verified:** **NOT EXECUTED (static inspection only — `docker` unavailable on workstation)**

14. **FND-014 (MEDIUM) — Frontend Contracts, CSS Classes, Stale Closures, URL Sanitization, SSE Refresh**
    - **Original/File:** [SystemHealthPage.tsx](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/pages/SystemHealthPage.tsx), [AlertsWorkflowPage.tsx](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/pages/AlertsWorkflowPage.tsx), [FindingsPage.tsx](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/pages/FindingsPage.tsx), [InventoryPage.tsx](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/pages/InventoryPage.tsx), [App.tsx](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/App.tsx), [client.ts](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/api/client.ts), [index.css](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/src/index.css), [sw.js](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/public/sw.js).
    - **Fix & Test:** Fixed `/reports/download` & `analyst_username`, sanitized external/notification URLs, added missing CSS classes, exported `tryRefreshSession`, debounced SSE refresh, and passed `npx tsc --noEmit` + `vite build`.
    - **Independently Verified:** **PARTIAL (TypeScript/build VERIFIED; interactive React browser E2E NOT TESTED without live browser)**

15. **FND-015 (MEDIUM) — Backup & Inventory Collection Scripts**
    - **Original/File:** [backup_db.sh](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/scripts/backup_db.sh), [collect_linux_inventory.sh](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/scripts/collect_linux_inventory.sh), [collect_windows_inventory.ps1](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/scripts/collect_windows_inventory.ps1).
    - **Fix & Test:** `umask 077` + `chmod 600` + atomic dump, safe `/etc/os-release` + APK fix + JSON escaping, `@(...)` array wrapping + composite PS dedup.
    - **Independently Verified:** **NOT EXECUTED (static inspection only)**

16. **FND-016 (MEDIUM) — Live Windows Chrome Browser Push Subscription**
    - **Status:** **BLOCKED** — `browser_push_subscriptions` contains `0` rows; Chrome DevTools MCP failed with missing `DevToolsActivePort`. Manual Chrome test required.

17. **FND-017 (LOW) — Accepted Risks / Pre-Prod Config**
    - **Status:** **ACCEPTED RISK / MITIGATED** — Local dev defaults in `.env` (enforced blocked in prod by `validate_production_safety`), Nginx root port 80 binding, process-local rate limiters (bounded eviction), JSON `access_token` returned for API client backwards compatibility (React SPA uses `HttpOnly` cookies only).

---

## 2. Security Scan Availability & Actual Results

| Tool | Available | Command Executed / Required | Actual Result |
|---|---|---|---|
| **pytest** | YES (`9.2.0`) | `.\.venv\Scripts\python.exe -m pytest -v` | **PASS** (`74 passed, 0 failed in 20.90s`) |
| **pip-audit** | YES (`2.10.1`) | `.\.venv\Scripts\pip-audit.exe --local --timeout 30` | **PASS** (after upgrades: `No known vulnerabilities found`; reduced from 64 vulns) |
| **npm audit** | YES | `npm audit --json` | **PASS** (`0` vulnerabilities across 122 dependencies) |
| **tsc / Vite build** | YES (`5.6.3` / `6.0.3`) | `npx tsc --noEmit` & `npm run build` | **PASS** (`exit 0`, `dist/sw.js` verified) |
| **Bandit** | NO | Install: `pip install bandit` \| Run: `bandit -r backend/app -x backend/tests` | **NOT EXECUTED** (unavailable) |
| **Ruff** | NO | Install: `pip install ruff` \| Run: `ruff check backend/app backend/tests` | **NOT EXECUTED** (unavailable) |
| **Gitleaks** | NO | Install: `winget install Gitleaks.Gitleaks` \| Run: `gitleaks detect --source . -v` | **NOT EXECUTED** (unavailable; custom regex scan found 0 hardcoded prod secrets) |
| **Trivy** | NO | Install: `winget install AquaSecurity.Trivy` \| Run: `trivy fs --scanners vuln,misconfig .` | **NOT EXECUTED** (unavailable) |
| **OWASP ZAP** | NO | Install: OWASP ZAP Desktop/Docker \| Run: `zap-baseline.py -t http://127.0.0.1:8001` | **NOT EXECUTED** (unavailable) |
| **ESLint** | NO | Install: `npm i -D eslint @eslint/js typescript-eslint` \| Run: `npx eslint src` | **NOT EXECUTED** (not configured) |
| **Vitest** | NO | Install: `npm i -D vitest @testing-library/react jsdom` \| Run: `npx vitest run` | **NOT EXECUTED** (not configured) |

---

## 3. Performance Verification (Before vs After on `cvewatch.db`, `25,535` Matches)

- **Alembic Indexes Added:** `66ffc6048721` (13 table indexes) + `119677f5a94d` (`ix_match_class_created`, `ix_match_tech_class`, `ix_risk_score_match`).
- **`GET /api/v1/matches?page=1&page_size=50`**:
  - **Before:** 5-run avg `266.28 ms` (`min 253.81 ms`, `max 280.61 ms`, sort query `254.60 ms`)
  - **After:** 5-run avg **`32.89 ms`** (`min 32.26 ms`, `max 34.28 ms`, `19.53 ms` late row lookup + `0.25 ms` payload fetch) — **8.1x faster (-87.6%)**
- **`GET /api/v1/dashboard/overview`**:
  - **Before:** 5-run avg `391.06 ms` (`35 SQL queries`, `new_findings_today = 50.42 ms`, 25k-row Python CVSS loop)
  - **After:** 5-run avg **`153.20 ms`** (`19 SQL queries`, `new_findings_today = 0.64 ms` via `COVERING INDEX ix_match_class_created`, single-pass SQL `CASE WHEN` aggregations) — **2.55x faster (-60.8%)**

---

## 4. Database Preservation & Integrity Verification (`before` vs `after`)

| Table | Before Backup (`cvewatch_full_audit_20261210_165052.db`) | Live After Verification (`cvewatch.db`) | Preserved |
|---|---:|---:|:---:|
| `users` | 1 | 1 | `True` |
| `roles` | 4 | 4 | `True` |
| `permissions` | 24 | 24 | `True` |
| `technologies` | 7042 | 7042 | `True` |
| `cves` | 4156 | 4156 | `True` |
| `technology_cve_matches` | 25535 | 25535 | `True` |
| `alerts` | 2296 | 2296 | `True` |
| `notification_outbox_events` | 348 | 348 | `True` |
| `notification_deliveries` | 223 | 223 | `True` |
| `telegram_recipients` | 1 | 1 | `True` |
| `audit_logs` | 79 | 79 | `True` |
| `browser_push_subscriptions` | 0 | 0 | `True` |

- `PRAGMA integrity_check`: `ok` | `PRAGMA foreign_key_check`: `[]` | Alembic version: `119677f5a94d`.

---

## 5. Exact Unique File Count Reconciliation
Excluding generated/dependency directories (`.venv`, `node_modules`, `.git`, `__pycache__`, `dist`, `backups`, `.pytest_cache`):
- `backend/app/`: `51` files
- `backend/alembic/` + `alembic.ini`: `14` files (after `119677f5a94d` migration)
- `backend/tests/`: `15` files (`14` test modules + `conftest.py`)
- `backend/` config/DB (`requirements.txt`, `pytest.ini`, `cvewatch.db`): `3` files
- `frontend/src/`, `public/`, `index.html`: `17` files
- `frontend/` configs (`package.json`, `package-lock.json`, `vite.config.ts`, `tsconfig.*`): `5` files
- `deployment/` & `docker-compose*.yml`: `6` files
- `scripts/`: `3` files
- Root configs & `data/` (`.env*`, `.gitignore`, `.dockerignore`, `data/*.txt`): `7` files
- **Subtotal (non-Markdown files): `121` files** (plus `70` `.md` documentation files prior to this report = `191`, or `192` including this report).

---

## 6. Windows Manual Browser Push Verification Procedure
1. Start Backend (`cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend; .\.venv\Scripts\python.exe -m alembic upgrade head; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --workers 1`) and Frontend (`cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\frontend; npm run dev -- --host localhost --port 5173`).
2. Open a **normal (non-Incognito)** Chrome window at `http://localhost:5173`. Ensure outbound HTTPS/TCP connectivity to `fcm.googleapis.com:443` and `mtalk.google.com:5228` is allowed (not blocked by VPN/proxy/antivirus HTTPS inspection) and Chrome push messaging is enabled.
3. Navigate to **Notifications -> Browser Push Notifications -> Enable Browser Notifications** and grant permission.
4. Confirm UI reaches **Subscription Saved (`ACTIVE`)** (and verify `browser_push_subscriptions` increments from `0` to `1`).
5. Click **Send Test Push** and confirm both `SENT_TO_PUSH_SERVICE` in history AND an actual Windows desktop notification toast appearing on screen (click it to verify focus/navigation).
