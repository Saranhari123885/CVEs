# Notification Administrator Guide

---

## 1. Managing Notification Channels & Policies (**6. Notifications → 3. Policies & Preferences**)

- **Default Channel Matrix**:
  - **CRITICAL**: Telegram + Browser Push enabled
  - **HIGH**: Telegram + Browser Push enabled
  - **MEDIUM**: Disabled by default (Admin-configurable)
  - **LOW**: Dashboard only by default
- **Quiet Hours**: Configurable UTC window (`quiet_hours_start` – `quiet_hours_end`). `CRITICAL` vulnerabilities bypass quiet hours so active exploits are never delayed.
- **Retry Limits**: Bounded between `1` and `10` attempts (`max_retries`).
- **Personal Preferences**: Any authenticated user can enable/disable Telegram or Browser Push for their own account and set a personal severity floor (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`).

---

## 2. Managing Telegram Recipients (**6. Notifications → 1. Telegram Bot**)

1. Click **Test Bot Connection (`getMe`)** to confirm `@CVE_tech_bot` connectivity.
2. Have the team member generate a linking token (**Generate Linking Token**), press **Start** on `t.me/CVE_tech_bot`, and send `/start <token>`.
3. Click **Sync `/start` Updates from Bot**, locate the `PENDING` row, and click **Approve**.
4. Use **Disable**, **Re-enable**, or **Revoke** at any time to control access.

---

## 3. Monitoring Queue & Manual Actions

- **6. Notifications → 4. Real-Time Outbox & History**: Inspect `PENDING`, `PROCESSING`, `COMPLETED`, `PARTIAL`, and `FAILED` outbox events, click **Process Pending Queue Now**, or click **Retry Pending Deliveries** on Telegram.
- **5. Alert Management**: Filter by priority/status and use **Telegram**, **Push**, or **WhatsApp** buttons for explicit administrator resends.

