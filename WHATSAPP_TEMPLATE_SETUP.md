# TechStack CVE Watch — Meta WhatsApp Message Template Setup

Business-initiated alerts sent outside a 24-hour customer-initiated chat window **require an approved Meta Utility template**.

## 1. Create the Template in Meta WhatsApp Manager
1. Open **Meta Business Suite → WhatsApp Manager → Message Templates → Create Template**.
2. Choose **Category**: `Utility`
3. **Template Name**: `cve_security_alert` (must match `WHATSAPP_TEMPLATE_NAME` in `.env`)
4. **Language**: `English (US)` (`en_US`, must match `WHATSAPP_TEMPLATE_LANG`)

## 2. Body Text (6 Variables)
Paste the following body with 6 numbered parameters (`{{1}}` through `{{6}}`):

```text
SECURITY ALERT - TECHSTACK CVE WATCH

Alert ID: {{1}}
Priority: {{2}}
CVE ID: {{3}}
Affected Technology: {{4}}
Risk Status: {{5}}

Recommended Action:
{{6}}

Open the TechStack CVE Watch dashboard for complete findings and remediation details.
```

## 3. Sample Values for Meta Review
- `{{1}}`: `ALT-A1B2C3D4E5`
- `{{2}}`: `P1`
- `{{3}}`: `CVE-2024-12345`
- `{{4}}`: `openssl`
- `{{5}}`: `Potential`
- `{{6}}`: `Verify exact installed version and apply vendor security update.`

## 4. Activate After Approval
Once Meta sets the template status to **Active / Approved**, set `WHATSAPP_TEMPLATE_APPROVED=true` in `.env` and restart the backend.

