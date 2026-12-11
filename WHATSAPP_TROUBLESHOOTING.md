# TechStack CVE Watch — WhatsApp Live Troubleshooting Guide

| Issue / Status | Root Cause | Resolution |
| --- | --- | --- |
| Backend refuses to start with `WHATSAPP LIVE STARTUP ERROR` | `WHATSAPP_MODE=live` set without `WHATSAPP_LIVE_AUTHORIZED=true` or missing `WHATSAPP_PHONE_NUMBER_ID`/`WHATSAPP_ACCESS_TOKEN` | Complete `.env` with valid Meta credentials and `WHATSAPP_LIVE_AUTHORIZED=true`, or set `WHATSAPP_MODE=mock` while testing locally. |
| `Meta API rejected (401): Invalid OAuth access token` | Expired 24h temporary token or wrong `WHATSAPP_ACCESS_TOKEN` | Generate a permanent System User Access Token in Meta Business Settings with `whatsapp_business_messaging`. |
| `Meta API rejected (400): (#132001) Template name does not exist` | Template not yet created/approved or wrong `WHATSAPP_TEMPLATE_LANG` | Verify template `cve_security_alert` (`en_US`) is **Approved** in Meta WhatsApp Manager. |
| `Meta API rejected (400): (#131030) Recipient phone number not in allowed list` | Using Meta's free Sandbox Test Number and recipient isn't added inside Meta Developer Console | In Meta Developer Console → WhatsApp → API Setup, add your `+91` number to Meta's **To** test recipient list (or use a production business number). |
| Status stays `ACCEPTED` and never becomes `DELIVERED` | Meta webhook not configured or public HTTPS callback unreachable | Verify `/api/v1/webhooks/whatsapp` is reachable over public HTTPS and `WHATSAPP_APP_SECRET` matches Meta App Secret. |
| Status shows `AMBIGUOUS_TIMEOUT` | Network read timed out after POST was sent to Meta | TechStack CVE Watch intentionally suppresses blind retries to avoid duplicate alerts; check Meta/webhook delivery status before manually retrying. |
| Repeated alerts not sent for same CVE within an hour | `WHATSAPP_COOLDOWN_MINUTES=60` is suppressing duplicate bursts | Working as designed; escalations (`NEW_KEV_STATUS`, `ESCALATED_TO_CONFIRMED`) bypass cooldown automatically. |

