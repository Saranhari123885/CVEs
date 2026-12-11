# Browser Push Notifications Setup Guide (Web Push / VAPID)

TechStack CVE Watch supports real-time **Browser Push Notifications** using the W3C **Push API**, **Service Worker** (`frontend/public/sw.js`), and **VAPID** authentication (`pywebpush`).

---

## Step 1: Generate VAPID Keys (One-Time Setup)

Run this in your backend virtual environment to generate a fresh VAPID keypair without writing secrets to code:

```powershell
cd C:\Users\samud\Downloads\CVE\techstack-cve-watch\backend
.\.venv\Scripts\python.exe -c "from py_vapid import Vapid02; v=Vapid02(); v.generate_keys(); print('VAPID_PUBLIC_KEY=' + v.public_key_urlsafe_base64); print('VAPID_PRIVATE_KEY=' + v.private_key_urlsafe_base64)"
```

*(If `public_key_urlsafe_base64` / `private_key_urlsafe_base64` differs by version, use `vapid --gen` CLI installed in `.venv\Scripts\vapid.exe` to generate `public_key.pem` / `private_key.pem` or applicationServerKey.)*

---

## Step 2: Configure `.env`

Add the generated keys to `techstack-cve-watch/.env`:

```env
BROWSER_PUSH_ENABLED=true
VAPID_PUBLIC_KEY=<your_generated_public_key>
VAPID_PRIVATE_KEY=<your_generated_private_key>
VAPID_CLAIMS_SUBJECT=mailto:secops@example.internal
```

Restart the backend (`uvicorn app.main:app --host 127.0.0.1 --port 8001`).

---

## Step 3: Subscribe Your Browser

1. Open `http://localhost:5173` (or HTTPS in production — Web Push requires HTTPS on non-localhost domains).
2. Navigate to **6. Notifications → 2. Browser Push Notifications**.
3. Enter a device label (e.g., `SecOps Chrome`) and click **Enable Browser Notifications**.
4. Click **Allow** when your browser asks for notification permission.
5. Click **Send Test Push** to verify a desktop notification appears. Clicking any notification opens TechStack CVE Watch directly to the alert.

---

## Troubleshooting

- **HTTP 410 Gone / 404 Not Found**: Subscription expired or browser cleared site data. The backend automatically marks it `EXPIRED` (`is_active=false`). Re-click **Enable Browser Notifications** to register a fresh subscription.
- **No `PushManager` support**: Ensure you access the site over `http://localhost:5173` (development) or HTTPS (production). Plain HTTP on remote IP addresses is blocked by browsers.

