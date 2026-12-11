# Static Simulation Notification Guide

Static simulations allow Administrators to test **Telegram** and **Browser Push** delivery end-to-end without injecting fake vulnerabilities or skewing CVE detection metrics.

---

## Key Guarantees

1. **Zero Fake Vulnerabilities**: Simulation endpoints (`POST /api/v1/telegram/send-test`, `POST /api/v1/push/test`) never create records in `cves`, `technology_cve_matches`, or `alerts`, and never modify dashboard severity statistics.
2. **Clear Separation**: Simulations carry explicit **`Notification Type: STATIC SIMULATION`**, wording `"This is a test notification only. No actual vulnerability was detected."`, and database flag **`is_test = True`** + **`initiated_by`**.
3. **Honest Provider Status**:
   - **Telegram**: Records `ACCEPTED` when Telegram Bot API returns HTTP 200 `ok=true` (signifying API acceptance, not proof that the recipient opened or read the message).
   - **Browser Push**: Records `ACCEPTED` upon successful Web Push service submission (not proof that the OS rendered or the user saw it).
   - Failures record `FAILED` (or `RETRY_PENDING`) with sanitized error messages.

---

## How to Run a Static Simulation

1. Sign in as **Administrator** and open **6. Notifications**.
2. **Telegram**: Under Tab **1. Telegram Bot → Section C**, select an `APPROVED` active recipient and click **Send Telegram Test Alert**.
3. **Browser Push**: Under Tab **2. Browser Push Notifications**, ensure browser notifications are subscribed, then click **Send Browser Push Test Alert**.
4. Review results in **Notification History** (`TEST_ALERT` badge visually distinguished from `REAL_ALERT`).

