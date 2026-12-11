# SECURITY AUDIT REPORT — TechStack CVE Watch

## 1. Scope & Methodology
Inspected backend authentication/RBAC, all API routes, database schema/models, secrets configuration, React frontend, service worker, Docker/Nginx/Compose, and operational scripts, backed by static AST undefined-name scanning, regex secret/sink scanning, `pip-audit`, `npm audit`, and negative authorization tests.

**Note on Unavailable Scanners:** `bandit`, `ruff`, `eslint`, `gitleaks`, `trivy`, and `OWASP ZAP` were not installed in this environment and are therefore reported as NOT EXECUTED rather than claimed as passed.

## 2. Critical & High Security Findings Remediated & Verified

| ID | Title | Severity | Status | Fix Summary |
|---|---|---|---|---|
| SEC-01 | Privilege Escalation via Missing Role Rank Check in User Management | HIGH | VERIFIED | Enforced hierarchy rank check (`target_rank > actor_rank`) in `_assert_can_manage_target_user` ([users.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/users.py)). |
| SEC-02 | Missing CSRF Check on Cookie `/auth/refresh` & `/auth/logout` | HIGH | VERIFIED | Added `_enforce_csrf_for_cookie(request)` to `refresh_session` and cookie-authenticated `logout` ([auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py)). |
| SEC-03 | Low-Privilege SSRF via Web Push Subscription Endpoint | HIGH | VERIFIED | Added `validate_push_endpoint_url()` blocking non-HTTPS, localhost, `.internal`, `.local`, RFC1918, loopback, and metadata IPs at subscribe & send ([browser_push_service.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/browser_push_service.py), [browser_push.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/browser_push.py)). |
| SEC-04 | CSV & XLSX Formula Injection (CWE-1236) | HIGH | VERIFIED | Added `sanitize_spreadsheet_cell()` neutralizing leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` across `reports.py`, `cves.py`, and `inventory.py`. |
| SEC-05 | Pre-Auth User & Status Enumeration in `/auth/login` | HIGH | VERIFIED | Verified password (plus constant-time dummy check for unknown users) BEFORE disclosing locked/suspended/deactivated/pending statuses ([auth.py](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/api/routes/auth.py)). |
| SEC-06 | Locked Account Refresh Bypass & Token Purpose Confusion | MEDIUM | VERIFIED | Added `locked_until` check in `/auth/refresh`, atomic single-use conditional UPDATE on `UserSession` / `PasswordResetToken` / `TelegramLinkToken`, `expected_purpose` validation (`SETUP` vs `RESET`), and revocation of stale tokens on reset/suspend/change-password. |
| SEC-07 | Incomplete RBAC Enforcement on Secondary Mutations & Data | MEDIUM | VERIFIED | Required `users.reset_password` for `must_change_password`, `audit.view` for `GET /users/{id}` audit history, `findings.update_status` for `RESOLVE`/`REOPEN`, `inventory.manage` for `verified_version`, `dashboard.view` on SSE, `notifications.manage` for `scope=all` & admin Telegram status, and fixed `scope=mine` count aggregation. |
| SEC-08 | Unredacted Audit Details, Push Endpoint URLs, and Health DB Errors | MEDIUM | VERIFIED | Added recursive redaction in `record_audit_log()`, regex URL masking in `sanitize_push_error()`, and sanitized `/system/health` DB error output. |
| SEC-09 | Nginx `/sw.js` Security Header Inheritance Drop | MEDIUM | VERIFIED | Re-declared HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy` inside `location = /sw.js` in both Nginx configs. |
| SEC-10 | Unsanitized CVE Reference URLs & Notification Redirects | LOW | VERIFIED | Filtered `FindingsPage.tsx` links to `http:`/`https:` and enforced same-origin URL sanitization in `public/sw.js` `notificationclick`. |
| SEC-11 | Backup Script Permissions & Linux Inventory Shell Sourcing | MEDIUM | VERIFIED | Added `umask 077`, `chmod 600`, atomic temp write in `scripts/backup_db.sh`; replaced `. /etc/os-release` execution with safe key parsing & JSON escaping in `scripts/collect_linux_inventory.sh`. |

## 3. Secrets & Environment Hygiene
- No production secrets are hardcoded in source code (`static_scan.py`: all 5 token/PEM regex matches are inside `backend/tests/` fixtures).
- `.env` is excluded by `.gitignore`.
- **Action Required Before Production**: Rotate local development placeholders (`JWT_SECRET_KEY`, `BOOTSTRAP_ADMIN_PASSWORD`, `POSTGRES_PASSWORD`) marked `INSECURE_DEFAULT=True` in `.env` (`validate_production_safety` enforces this when `APP_ENV=production`).
