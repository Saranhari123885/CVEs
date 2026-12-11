# Notification Test Report — Alert Formatting, Static Simulations & 90-Day Linking

**Report Date:** 2026-12-09  
**Project Root:** `C:\Users\samud\Downloads\CVE\techstack-cve-watch`  

---

## 1. Automated Backend Suite (`pytest -v`)

Command executed:
```powershell
cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
.\.venv\Scripts\python.exe -m pytest -v
```

Result: **56 passed, 0 failed** in 12.08s (`pytest 8.3.4`, Python 3.12.10).

### New Tests in `tests/test_alert_format_and_90day_linking.py` (7/7 Passed)
1. `test_structured_critical_cve_complete_details` — PASSED (all 6 sections + Detection Information, verified DB metrics, CVSS vector attack/impact parsing, CISA KEV, NVD & advisory URLs, valid dashboard URL, length <= 4096).
2. `test_high_missing_cvss_unknown_version_potential_and_missing_advisory` — PASSED (`CVSS Score: Not available`, `Installed Version: UNKNOWN`, `POTENTIAL_MATCH`, `Vendor Advisory: Not available`, invalid URL safely omitted).
3. `test_long_description_truncation_and_markdown_v2_escaping` — PASSED (oversized description truncated safely within 4,096 chars; MarkdownV2 escaping verified).
4. `test_browser_push_concise_format` — PASSED (concise `🚨 CRITICAL CVE Detected — CVE-2026-50005` format with finding deep-link).
5. `test_static_simulations_success_failure_and_zero_fake_cves` — PASSED (mocked Telegram & Web Push success + HTTP 400/403 failures, `is_test=True`, `initiated_by` stored, zero fake CVEs/matches/alerts inserted).
6. `test_90_day_link_token_lifecycle_revocation_and_legacy_15m_safety` — PASSED (`90`-day expiry, cross-account 403 rejection, Admin revocation, single-use rejection, expired rejection, legacy 15-min token untouched & expired safely).
7. `test_config_ttl_days_override_does_not_affect_session` — PASSED (`TELEGRAM_LINK_TOKEN_TTL_DAYS=90` leaves `JWT_ACCESS_TOKEN_EXPIRE_MINUTES=480` unchanged).

*(All external Telegram & Web Push network calls in automated tests were mocked; zero live external push notifications were transmitted during the automated test run.)*

---

## 2. Frontend Build (`npm run build`)

Command executed:
```powershell
cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\frontend
npm run build
```

Result: **PASSED** (`tsc -b && vite build`, 1587 modules transformed, built in 4.15s, 0 TypeScript errors).

---

## 3. Database Migration

- Upgraded cleanly: `ef8865608237 -> e4d889357e5f (add_90d_link_revocation_and_test_flag)`.
- Backfilled historical test deliveries (`UPDATE notification_deliveries SET is_test = TRUE WHERE test_ref IS NOT NULL`).
- All existing inventory, CVE intelligence, match, alert, and recipient records remain intact.

