# TechStack CVE Watch — Monitoring & Troubleshooting Runbook

---

## 1. Starting & Checking Services Locally (Windows)

- **Backend (Port `8001` — avoid Windows Hyper-V excluded port `8000`)**:
  ```powershell
  cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
  .\.venv\Scripts\python.exe -m alembic upgrade head
  .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --workers 1
  ```
- **Frontend (Port `5173`)**:
  ```powershell
  cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\frontend
  npm run dev
  ```
- **Access Dashboard**: Open **`http://localhost:5173`** (use `localhost`, not `127.0.0.1`, for Browser Push Service Worker support).

---

## 2. Health Monitoring Endpoints & UI

- **Liveness**: `GET /health` -> returns `{"status": "ok", "app": "TechStack CVE Watch", "version": "1.0.0"}`.
- **Deep Health (`10. System Health` / `GET /api/v1/system/health`)**: Verifies DB query (`SELECT 1`), `APScheduler` state + next UTC run, Notification Outbox backlog (`PENDING`, `PROCESSING`, `FAILED`), Telegram API config/last check, VAPID config + active device count, failed `SyncJob` count, and last CVE/inventory timestamps.

---

## 3. Common Issues & Exact Resolutions

| Symptom | Cause | Resolution |
|---|---|---|
| `WinError 10013` / `10048` on port `8000` or `8001` | Port reserved by Hyper-V/WinNAT or an existing `uvicorn` process is already running | Run on port `8001`, or stop stale Python/Uvicorn process (`Stop-Process -Id <PID>`) via `Get-NetTCPConnection -LocalPort 8001`. |
| `PRODUCTION SAFETY ERROR` on startup | Missing PostgreSQL URL, insecure `JWT_SECRET_KEY`, weak admin password, `DEBUG=true`, or wildcard `ALLOWED_ORIGINS=*` with `APP_ENV=production` | Configure valid `.env` values from `.env.prod.example` before starting with `APP_ENV=production`. |
| `TELEGRAM STARTUP ERROR` | `TELEGRAM_ENABLED=true` with missing or malformed `TELEGRAM_BOT_TOKEN` | Verify `@BotFather` token in `.env` or set `TELEGRAM_ENABLED=false`. |
| `Chat not found` on Telegram send | Recipient never sent `/start` to the bot, or entered phone number instead of numeric Chat ID | Recipient opens bot in Telegram, sends `/start <token>`, then Admin clicks **Sync /start Updates from Bot** and **Approve**. |
| `No active browser push subscription found for your account` | Test clicked before subscribing browser via **Enable Browser Notifications** | Open `http://localhost:5173` -> **6. Notifications -> 2. Browser Push Notifications** -> **Enable Browser Notifications** -> click **Allow**. |
| SSE status shows `Stream Reconnecting` behind Nginx | Reverse proxy buffering enabled or read timeout too short | Ensure `location = /api/v1/realtime/events` uses `proxy_buffering off` and `proxy_read_timeout 3600s` ([nginx.prod.conf](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/reverse-proxy/nginx.prod.conf)). |
| `423 Locked` on Login | `LOGIN_LOCKOUT_THRESHOLD=5` consecutive wrong passwords | Wait `LOGIN_LOCKOUT_MINUTES=15`, or ask an Admin to click **Reactivate** / **Reset Password** in **7. User Management**. |
| `403 Forbidden` with `CSRF validation failed` | Mutation request missing `X-CSRF-Token` matching `cvewatch_csrf` cookie | Ensure `credentials: 'include'` and no custom code strips the `X-CSRF-Token` header; refresh page if cookies cleared. |

