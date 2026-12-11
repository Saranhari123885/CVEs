# TechStack CVE Watch — Notification Verification Guide

Follow these steps to verify **Telegram**, **Browser Push**, and **Real-Time SSE** without creating fake vulnerability findings (`TEST_ALERT` static simulation only).

---

## 1. Telegram Verification

1. Sign in as `SUPER_ADMIN` or `SECURITY_ADMIN` at `http://localhost:5173`.
2. Open **6. Notifications -> 1. Telegram Bot**.
3. Click **Test Bot Connection (getMe)** -> confirm **Connected (@your_bot)** badge and updated **Last Successful API Call**.
4. Link your recipient (if not already linked & approved):
   - Click **Generate Linking Token (90 Days)**.
   - Send `/start <token>` to your bot in Telegram.
   - Click **Sync /start Updates from Bot** (or submit Token + Chat ID), then click **Approve**.
5. Under **C. Send Static Simulation Test Alert**, select your approved recipient and click **Send Telegram Test Alert**.
6. Verify:
   - UI shows `Test notification ACCEPTED ... (message_id=...)`.
   - Your Telegram app receives the `STATIC SIMULATION` test message.
   - Section **D. Telegram Notification Delivery History** shows `TEST_ALERT`, `STATIC SIMULATION`, status `ACCEPTED`.
   - *Note*: `ACCEPTED` confirms Telegram Bot API acceptance; it does not prove the recipient opened the chat.

---

## 2. Browser Push Verification (8-Stage Distinction)

1. Open **`http://localhost:5173`** (or **`https://your-production-domain`**) — Chrome/Edge require HTTPS or `localhost`.
2. Open **6. Notifications -> 2. Browser Push Notifications**.
3. Click **Enable Browser Notifications** -> click **Allow** when the browser prompts.
4. Confirm stages **`1. Permission: granted`**, **`2. SW: active`**, **`3. VAPID Key: 65B P-256 OK`**, **`4. Browser Sub: Created`**, and **`5. Saved in DB: ACTIVE`** all turn green, and your row appears in **Registered Browser Subscriptions**.
5. Click **Send Browser Push Test Alert** (or **Test** on your row).
6. Check stages **`6`–`8`**:
   - **`6. Push API: ACCEPTED (HTTP only)`**: Backend `pywebpush` received HTTP 200/201 from push service (not proof of OS display).
   - **`7. SW Push Event: Received`** & **`8. Displayed: Confirmed`**: Confirmed only once [sw.js](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/frontend/public/sw.js) executes `showNotification(...)` cleanly and posts telemetry back.
7. Click the desktop notification popup -> confirm your browser focuses/navigates cleanly to TechStack CVE Watch.

---

## 3. Automated Alert & Outbox Verification (Synthetic Safe Test)

- Automated E2E pytest (`test_end_to_end_synthetic_employee_inventory_cve_alert_and_notifications`) verified inventory import -> synthetic `CVE-2099-90001` match -> `P1` alert -> Transactional Outbox dispatch -> zero duplicate delivery on repeat scan (`64/64 passed`).
- **Live Outbox Check**: Go to **6. Notifications -> 4. Real-Time Outbox & History** to confirm `PENDING=0` and `FAILED=0`, and verify live `REAL_ALERT` entries only appear when newly synced/escalated `CRITICAL`/`HIGH` matches hit your inventory.

