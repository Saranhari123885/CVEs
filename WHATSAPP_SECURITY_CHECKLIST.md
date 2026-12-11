# TechStack CVE Watch — Live WhatsApp Security Checklist

Verify every item before switching `WHATSAPP_MODE=live`:

- [ ] **Official API Only**: Uses `https://graph.facebook.com/{API_VERSION}/{PHONE_NUMBER_ID}/messages` exclusively.
- [ ] **No Hardcoded Secrets**: `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_APP_SECRET`, and `WHATSAPP_WEBHOOK_VERIFY_TOKEN` stored only in `.env` (`.gitignore` excludes `.env`).
- [ ] **Explicit Admin Authorization**: Both `WHATSAPP_MODE=live` and `WHATSAPP_LIVE_AUTHORIZED=true` intentionally set.
- [ ] **Approved Template**: `WHATSAPP_TEMPLATE_NAME` approved in Meta WhatsApp Manager and `WHATSAPP_TEMPLATE_APPROVED=true`.
- [ ] **Allowlist Least Privilege**: Only authorized security personnel enabled in **10. Recipient Allowlist**; phone numbers masked (`+91-******XXXX`) in UI and logs.
- [ ] **No Confidential Leaks in Messages**: Alerts contain Alert ID, CVE ID, technology name, severity/CVSS, Confirmed/Potential status, KEV status, and action—never internal server IPs, hostnames, credentials, or full inventories.
- [ ] **Webhook HMAC Verified**: `WHATSAPP_APP_SECRET` configured so forged `POST /api/v1/webhooks/whatsapp` requests are rejected (`401`).
- [ ] **RBAC Enforced**: Only `Administrator` can add/toggle recipients or send manual test messages.
- [ ] **Duplicate & Cooldown Controls**: Alert fingerprinting + `WHATSAPP_COOLDOWN_MINUTES` active; `AMBIGUOUS_TIMEOUT` never blindly retried.

