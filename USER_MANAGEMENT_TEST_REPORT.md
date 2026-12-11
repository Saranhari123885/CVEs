# TechStack CVE Watch — Enterprise User Management & RBAC Test Report

**Environment**: Windows, Python 3.12.10, SQLite (`pytest` in-memory isolated DB + verified live `cvewatch.db` migration), Vite 6.4.6 / TypeScript 5.x.  
**Execution Date**: Verified against final committed backend & frontend code.

---

## 1. Automated Backend Test Execution Summary

Command executed in `backend/`:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

**Observed Result**: **`62 passed, 0 failed` in `15.21s`**.

### Enterprise RBAC & User Management Test Coverage (`tests/test_enterprise_rbac_and_users.py`)

| Test Case | Verified Scenarios & Assertions | Result |
|---|---|---|
| `test_account_creation_validation_duplicates_and_authorization` | Option A CSPRNG temp pwd generation (`$argon2id$` hash check, `must_change_password=True`, zero plaintext hash/temp pwd in `GET /users`), Option B single-use `SETUP_LINK` (`PENDING` status, SHA-256 hashed token, `email_dispatched=False` when SMTP disabled), duplicate email (`409`), duplicate Employee ID (`409`), invalid role (`400`), unauthorized `SECURITY_ANALYST` / `VIEWER` / anon rejection (`403` / `401`). | **PASSED** |
| `test_login_first_login_pwd_change_lockout_cookies_and_sessions` | Login via Official Email & Employee ID, `HttpOnly` access/refresh + `cvewatch_csrf` cookie issuance, `must_change_password` blocks dashboard (`403`), missing `X-CSRF-Token` header blocks mutations (`403`), valid `/auth/change-password` invalidates temp pwd & unlocks dashboard, `/auth/refresh` rotation, `/auth/logout` immediate JWT revocation (`401`), Admin `/revoke-sessions` immediate session invalidation (`401`), `LOGIN_LOCKOUT_THRESHOLD` progressive `423` lockout. | **PASSED** |
| `test_suspended_deactivated_and_password_reset_lifecycle` | Pending user blocked before setup, `/auth/setup-password` single-use consumption & replay rejection (`400`), suspended account login blocked (`403`), deactivated account login blocked (`403`), non-enumerating `/auth/forgot-password` identical response for valid vs unknown identifier, active & expired `/reset-password` token validation, 30-min reset TTL independence from 90-day Telegram linking. | **PASSED** |
| `test_enterprise_rbac_hierarchy_anti_escalation_and_audit_redaction` | `SECURITY_ADMIN` blocked from self-escalation (`403`), blocked from creating/modifying/suspending `SUPER_ADMIN` (`403`), blocked from `roles.manage` & `system_config.manage` (`403`), allowed to create `SECURITY_ANALYST` (`201`); last active `SUPER_ADMIN` protected from suspend/demote (`400`/`409`); `SECURITY_ANALYST` blocked from `/users`, `/roles`, `/audit-logs` (`403`); `VIEWER` allowed read-only endpoints (`200`) & blocked from `/alerts/*/investigate` and `/inventory/os` POST (`403`); `SUPER_ADMIN` custom role creation (`AUDIT_EXAMINER`) enforced at runtime on `/audit-logs`, `/system/health`, `/users`, `/cves`; `AuditLog` checked for `USER_CREATED`, `ROLE_ASSIGNED`, `PERMISSION_CHANGED`, `FIRST_LOGIN_PASSWORD_CHANGED`, `LOGIN_SUCCESS` with **zero leaked passwords, hashes, or secrets**. | **PASSED** |
| `test_remove_notification_telegram_recipient_and_push_subscription` | Admin removes Telegram recipient (`DELETE /telegram/recipients/{id}`) while preserving historical `NotificationDelivery` rows (`recipient_id=NULL`), non-admin rejected (`403`); subscription owner or admin removes Browser Push subscription (`DELETE /push/subscriptions/{id}`), cross-user delete rejected (`403`). | **PASSED** |
| `test_notification_account_association_and_privacy_isolation` | 90-day Telegram linking token bound strictly to authenticated user (`ttl_days=90`), cross-user registration blocked (`403`), `TelegramRecipient.user_id` persisted, non-admin `/push/subscriptions?scope=all` rejected (`403`), `/telegram/history`, `/push/history`, and `/notifications/history` isolate non-admin users to their own records while admins view all. | **PASSED** |

---

## 2. Regression Suite Results (Existing Platform Modules)

All 56 pre-existing regression tests passed alongside the 6 enterprise RBAC, user management, and notification ownership tests (`62/62` total):

| Suite | Scope Covered | Result |
|---|---|---|
| `test_alert_format_and_90day_linking.py` | Structured Telegram/Push formats, static simulation isolation, 90-day linking lifecycle & session TTL independence | **7 / 7 PASSED** |
| `test_collectors_scheduler_and_api.py` | CISA KEV ETag sync, scheduler stale-job recovery, RBAC/audit logging, WhatsApp webhook verification | **4 / 4 PASSED** |
| `test_inventory_and_classifier.py` | Package TXT/CSV/JSON deduplication, `UNKNOWN` version safety, complete snapshot stale marking | **3 / 3 PASSED** |
| `test_matching_engine.py` | `dpkg` Ubuntu backport comparisons, alias matching, missing-version non-confirmation | **3 / 3 PASSED** |
| `test_privacy_and_reports.py` | Zero inventory leakage to collectors, log redaction, PDF/Excel/CSV export | **3 / 3 PASSED** |
| `test_realtime_push_and_platform.py` | Browser Push ownership & 410 expiry, transactional outbox recovery, unified policies, SSE stream | **5 / 5 PASSED** |
| `test_risk_alerts_and_whatsapp.py` | Alert deduplication, KEV escalation, mock WhatsApp retry handling | **3 / 3 PASSED** |
| `test_telegram_notifications.py` | Bot connectivity, recipient registration/approval/revocation, 429 retry, independent failures, token redaction | **20 / 20 PASSED** |
| `test_whatsapp_live_integration.py` | Live config guard without mock fallback, webhook delivery/read updates, cooldowns, Meta verify | **6 / 6 PASSED** |
| `test_whatsapp_recipient_and_mock.py` | `+91` validation, duplicate suppression, live safety checks | **2 / 2 PASSED** |

---

## 3. Frontend Production Build Verification

Command executed in `frontend/`:
```powershell
npm run build
```

**Observed Result**: **`tsc -b && vite build` exited with code `0` (`dist/index.html`, `dist/assets/index-DTi-jNGe.js`, built in `3.38s`)**.

---

## 4. Live Database (`cvewatch.db`) Migration Verification

Alembic revision `a772d1f1d998` applied cleanly via `alembic upgrade head` with zero data loss:
- Existing user preserved and upgraded: `(1, 'admin', 'EMP-0001', 'SUPER_ADMIN', 'ACTIVE', 1)`
- Seeded RBAC tables: `roles = 4` (`SUPER_ADMIN`, `SECURITY_ADMIN`, `SECURITY_ANALYST`, `VIEWER`), `permissions = 24`, `role_permissions = 63`
- Existing monitoring data preserved untouched: `technologies = 7042`, `cves = 3502`, `alerts = 2004`.

