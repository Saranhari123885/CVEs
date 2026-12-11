# BACKEND TEST REPORT — TechStack CVE Watch

## 1. Execution Summary
- **Command Executed:** `cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend; .\.venv\Scripts\python.exe -m pytest -v`
- **Python / Pytest Versions:** Python `3.12.10`, pytest `9.2.0`, pytest-asyncio `1.5.0`
- **Exit Status:** `0`
- **Total Tests Executed:** **74**
- **Passed:** **74**
- **Failed / Skipped:** **0**
- **Duration:** `21.51s` (verified after the final code edit in `operations.py` and `test_enterprise_audit_regressions.py`)

## 2. Static & Integrity Verification
- **AST Undefined-Name Scan (`ast_check.py`)**: `0` errors across all `.py` modules in `app/` and `tests/`.
- **Bytecode Compilation (`python -m compileall -q app tests`)**: Exited `0`.
- **Database Integrity**: `PRAGMA integrity_check` = `ok`, `PRAGMA foreign_key_check` = `[]`, Alembic head = `66ffc6048721`.

## 3. Test Modules Covered
- `test_alert_format_and_90day_linking.py` (7 tests)
- `test_browser_push_diagnostics_and_flow.py` (4 tests)
- `test_collectors_scheduler_and_api.py` (5 tests)
- `test_enterprise_audit_regressions.py` (5 multi-assertion regression tests added in this audit)
- `test_enterprise_rbac_and_users.py` (6 tests)
- `test_inventory_and_classifier.py` (3 tests)
- `test_matching_engine.py` (3 tests)
- `test_privacy_and_reports.py` (3 tests)
- `test_realtime_push_and_platform.py` (6 tests)
- `test_risk_alerts_and_whatsapp.py` (2 tests)
- `test_security_and_e2e_production.py` (2 tests)
- `test_telegram_notifications.py` (20 tests)
- `test_whatsapp_live_integration.py` (6 tests)
- `test_whatsapp_recipient_and_mock.py` (2 tests)
