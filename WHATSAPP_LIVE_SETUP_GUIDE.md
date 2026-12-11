# TechStack CVE Watch — Live Meta WhatsApp Cloud API Setup Guide

## 1. Meta Business Account Requirements
1. A verified **Meta Business Manager** account (`business.facebook.com`).
2. A **Meta Developer App** (`developers.facebook.com`) with the **WhatsApp** product added.
3. A registered **WhatsApp Business Account (WABA)** and **Sender Phone Number** (either your business number or Meta's Sandbox Test Number during initial testing).
4. A permanent **System User Access Token** with `whatsapp_business_messaging` and `whatsapp_business_management` permissions (avoid temporary 24-hour tokens in production).

---

## 2. Configure Sender & Environment Variables (`.env`)
Copy `.env.example` to `.env` and populate your Meta values (**never commit `.env`**):

```ini
WHATSAPP_MODE=live
WHATSAPP_LIVE_AUTHORIZED=true
WHATSAPP_API_VERSION=v22.0
WHATSAPP_BUSINESS_ACCOUNT_ID=<your-waba-id>
WHATSAPP_PHONE_NUMBER_ID=<your-sender-phone-number-id>
WHATSAPP_ACCESS_TOKEN=<your-permanent-system-user-token>
WHATSAPP_APP_SECRET=<your-meta-app-secret>
WHATSAPP_WEBHOOK_VERIFY_TOKEN=<random-32-char-verify-token>
WHATSAPP_TEMPLATE_NAME=cve_security_alert
WHATSAPP_TEMPLATE_LANG=en_US
WHATSAPP_TEMPLATE_APPROVED=true
WHATSAPP_COOLDOWN_MINUTES=60
```

> **Startup Safety**: If `WHATSAPP_MODE=live` is set while `WHATSAPP_LIVE_AUTHORIZED=false` or any mandatory credential (`WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_TEMPLATE_NAME`) is missing, the backend **refuses to start** and never silently falls back to mock mode.

---

## 3. Configure Your First Personal Recipient (`+91`)
1. Start the backend and frontend, then sign in as **Administrator**.
2. Open **15. Settings & Config** to confirm **Live Readiness: READY**.
3. Open **10. Recipient Allowlist**.
4. Enter your **Full Name**, **Role**, your personal WhatsApp number in `+91` format (e.g. `+919876543210`), and **Severity Preference** (`P1` or `P2`).
5. Click **Add Allowlisted Recipient**. Only enabled allowlisted numbers receive alerts.

---

## 4. Test Actual WhatsApp Delivery
1. On **10. Recipient Allowlist**, click **Send Test WhatsApp Message** next to your number.
2. Review the recipient name and masked number in the confirmation prompt and confirm.
3. Check **9. WhatsApp History**:
   - Immediately after Meta responds `200 OK`, status shows **`ACCEPTED`** with the Meta `wamid...` ID.
   - Once your device receives the message and Meta calls your webhook, status updates to **`DELIVERED`** (and **`READ`** if read receipts are enabled).

---

## 5. Enable Automatic CVE Alerts
- Ensure `SCHEDULER_ENABLED=true` and `MONITOR_INTERVAL_MINUTES=5` in `.env`.
- Every 5 minutes, new qualifying findings (`P1`–`P3`, filtered by each recipient's `min_priority` and `WHATSAPP_COOLDOWN_MINUTES`) are automatically sent via Meta Cloud API `POST https://graph.facebook.com/{WHATSAPP_API_VERSION}/{WHATSAPP_PHONE_NUMBER_ID}/messages`.

