# TechStack CVE Watch — WhatsApp Setup & Integration Guide

TechStack CVE Watch uses **only** the official Meta WhatsApp Business Platform Cloud API (never unofficial WhatsApp Web or browser automation).

## 1. Safe Default Configuration (`.env`)
By default, `.env.example` keeps live delivery disabled:
```ini
WHATSAPP_MODE=mock
WHATSAPP_LIVE_AUTHORIZED=false
WHATSAPP_API_VERSION=v21.0
WHATSAPP_PHONE_NUMBER_ID=
WHATSAPP_ACCESS_TOKEN=
WHATSAPP_APP_SECRET=
WHATSAPP_WEBHOOK_VERIFY_TOKEN=
WHATSAPP_TEMPLATE_NAME=cve_security_alert
WHATSAPP_TEMPLATE_LANG=en_US
```

## 2. Add Your First Personal Recipient (Indian `+91` or International E.164)
1. Start the backend and frontend, then sign in as an **Administrator**.
2. Open **10. Recipient Allowlist** in the left sidebar.
3. Fill in the form:
   - **Full Name**: Your name (e.g., `Security Lead`)
   - **Role**: Your role (e.g., `Security Analyst`)
   - **WhatsApp Number**: International E.164 format. For India, enter `+91` followed by your 10-digit mobile number (e.g., `+919876543210`).
   - **Severity Preference**: Choose `P1` (Critical), `P2` (High & Critical), `P3` (Medium+), or `P4` (All).
4. Click **Add Allowlisted Recipient**.
   - Numbers are validated, deduplicated, and stored without exposing the full raw number in UI tables (`+91-******3210`).
   - Additional authorized team members can be added at any time using the same form.

## 3. Set Up Meta WhatsApp Business Cloud API (For Future Live Mode)
1. Create a Meta Business Manager account and add a **WhatsApp** product inside a Meta Developer App.
2. Obtain your **Phone Number ID** (`WHATSAPP_PHONE_NUMBER_ID`) and generate a permanent **System User Access Token** (`WHATSAPP_ACCESS_TOKEN`) with `whatsapp_business_messaging` permission.
3. Create and get Meta approval for a **Utility** template (`cve_security_alert`, `en_US`) with 6 body variables:
   - `{{1}}` Alert/Test ID
   - `{{2}}` Priority (`P1`/`P2`/`P3`)
   - `{{3}}` CVE ID
   - `{{4}}` Affected package
   - `{{5}}` Match classification
   - `{{6}}` Recommended action
4. Configure Webhook in Meta Developer Portal:
   - **Callback URL**: `https://cve-watch.internal/api/v1/webhooks/whatsapp`
   - **Verify Token**: Matches `WHATSAPP_WEBHOOK_VERIFY_TOKEN` in `.env`
   - **Subscribed Field**: `messages` (validates `X-Hub-Signature-256` with `WHATSAPP_APP_SECRET`).

## 4. Enable Live Mode Safely
Live messages are **blocked** unless all of the following are true:
1. `WHATSAPP_MODE=live` in `.env`
2. `WHATSAPP_LIVE_AUTHORIZED=true` in `.env`
3. `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_ACCESS_TOKEN`, and `WHATSAPP_TEMPLATE_NAME` are populated
4. Recipient is `ENABLED` on the allowlist
5. For manual test sends, you explicitly confirm the live confirmation prompt in the UI (`confirm_live=true`).

Restart the backend after updating `.env`:
```bash
docker compose restart backend
```

## 5. Troubleshooting Delivery Failures
- **Phone Validation Error**: Ensure `+91` numbers have exactly 10 digits starting with `6`, `7`, `8`, or `9` (no missing `+`).
- **Recipient Disabled**: Click **Enable** on the recipient row before clicking **Send Test WhatsApp Message**.
- **HTTP 401/403 from Meta**: Verify your System User Access Token has not expired and has `whatsapp_business_messaging` permission.
- **Template Error (132001)**: Confirm `WHATSAPP_TEMPLATE_NAME` and `WHATSAPP_TEMPLATE_LANG` match an **Approved** template in Meta Business Manager.
- **Status Stuck at `ACCEPTED` / `SENT`**: Delivery confirmations (`DELIVERED`/`READ`/`FAILED`) require Meta webhook callbacks reaching `/api/v1/webhooks/whatsapp`.
