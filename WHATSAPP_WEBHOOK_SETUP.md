# TechStack CVE Watch — Meta Webhook Setup Guide

Webhooks are required to confirm **`SENT`**, **`DELIVERED`**, **`READ`**, and asynchronous **`FAILED`** statuses from Meta. Without webhooks, messages remain at **`ACCEPTED`** (API accepted, delivery unconfirmed).

## 1. Public HTTPS Callback Requirement
Meta's Cloud API servers require a **publicly reachable HTTPS endpoint** with a valid CA-signed TLS certificate (`443`):
```text
https://<your-approved-domain>/api/v1/webhooks/whatsapp
```
*(In local development behind a corporate/home NAT without public HTTPS, Meta cannot deliver callbacks directly unless an approved HTTPS reverse-proxy/tunnel endpoint forwards `/api/v1/webhooks/whatsapp`.)*

## 2. Configure Secrets in `.env`
- `WHATSAPP_WEBHOOK_VERIFY_TOKEN`: Any strong random string you choose.
- `WHATSAPP_APP_SECRET`: Found in **Meta App Dashboard → App Settings → Basic → App Secret**.

## 3. Register Webhook in Meta Developer Portal
1. Go to **WhatsApp → Configuration → Webhook → Edit**.
2. **Callback URL**: `https://<your-domain>/api/v1/webhooks/whatsapp`
3. **Verify Token**: Paste your `WHATSAPP_WEBHOOK_VERIFY_TOKEN`.
4. Click **Verify and Save** (`GET /api/v1/webhooks/whatsapp` validates `hub.verify_token` and returns `hub.challenge`).
5. Under **Webhook Fields**, subscribe to **`messages`**.

## 4. Security & Duplicate Protection
- Every `POST /api/v1/webhooks/whatsapp` request is verified using `X-Hub-Signature-256` HMAC-SHA256 against `WHATSAPP_APP_SECRET`; invalid signatures are rejected with `401`.
- Duplicate Meta webhook deliveries are idempotently ignored (`duplicates_ignored` logged in Audit Logs), and out-of-order events never downgrade `READ` back to `DELIVERED`.

