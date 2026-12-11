# TechStack CVE Watch — WhatsApp Testing Guide

Use this guide to validate recipient configuration, mock notifications, failure handling, and history tracking **without sending any real WhatsApp messages**.

## 1. Prerequisites
Ensure `.env` has safe defaults:
```ini
WHATSAPP_MODE=mock
WHATSAPP_LIVE_AUTHORIZED=false
```

## 2. Testing in the Web Dashboard
1. Sign in as **Administrator** (`admin`).
2. Go to **10. Recipient Allowlist**:
   - Verify the top badge displays `Mode: MOCK (Simulated — No Real Messages Sent)`.
   - Add your first recipient using `+91` format (e.g., `+919876543210`).
   - Verify duplicate prevention by submitting the same number again (returns conflict error).
   - Verify invalid format rejection by submitting `9876543210` or `+9112345`.
3. Test **Send Test WhatsApp Message**:
   - Click **Send Test WhatsApp Message** on your enabled recipient.
   - Expected banner: `Simulated test notification recorded (MOCK / NOT SENT). No real WhatsApp message was sent.`
4. Verify **9. WhatsApp History**:
   - Open **9. WhatsApp History** in the sidebar.
   - Confirm the `TEST-...` entry appears with `Mode: mock`, `Status: MOCK / NOT SENT`, masked recipient number, UTC timestamp, and message preview.
5. Test **Simulate Fail** & **Disable**:
   - Click **Simulate Fail** in **10. Recipient Allowlist** and confirm `FAILED` status is recorded in **9. WhatsApp History**.
   - Click **Disable** on the recipient and verify **Send Test WhatsApp Message** is blocked until re-enabled.

## 3. Running Automated WhatsApp & Privacy Tests
```powershell
cd c:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
.\.venv\Scripts\pytest.exe -v tests/test_whatsapp_recipient_and_mock.py tests/test_risk_alerts_and_whatsapp.py
```
These tests use mocked HTTP transports (`httpx.MockTransport`) and verify:
- `+91` validation, duplicate rejection, enable/disable controls
- Mock test notification & WhatsApp History persistence
- Disabled recipient rejection
- Live-mode gate (`WHATSAPP_LIVE_AUTHORIZED=false`, missing credentials, missing confirmation)
- API token non-exposure in responses and logs

