# TechStack CVE Watch — Environment Configuration Reference

Store secrets only in `.env` (gitignored) or an enterprise secrets manager. Never commit `.env` or expose backend secrets in frontend code, URLs, or logs. Templates exist in [.env.example](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/.env.example) (dev) and [.env.prod.example](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/.env.prod.example) (production).

---

## 1. Core Application & Database

| Variable | Mandatory? | Default / Example | Purpose |
|---|---|---|---|
| `APP_NAME` | No | `TechStack CVE Watch` | Application title returned by `/health` and reports. |
| `APP_ENV` | Yes (Prod) | `development` / `production` | Activates `validate_production_safety()` enforcement when set to `production`. |
| `DEBUG` | Yes (Prod) | `false` | Enables `/api/docs` when `true`. Must be `false` in production. |
| `LOG_LEVEL` | No | `INFO` | Python root logger threshold (`INFO`, `WARNING`, etc.). |
| `DATABASE_URL` | **Yes** | `postgresql+psycopg://user:pass@db:5432/cvewatch` | SQLAlchemy DB URL. SQLite is rejected when `APP_ENV=production`. |
| `POSTGRES_DB` | Docker only | `cvewatch` | PostgreSQL DB name used by `docker-compose.yml`. |
| `POSTGRES_USER` | Docker only | `cvewatch` | PostgreSQL user used by `docker-compose.yml`. |
| `POSTGRES_PASSWORD` | Docker only | *(strong random)* | PostgreSQL password used by `docker-compose.yml`. |

---

## 2. Authentication, Sessions & Password Policies

| Variable | Mandatory? | Default / Example | Purpose |
|---|---|---|---|
| `JWT_SECRET_KEY` | **Yes** | 64-hex random string | Signs access JWT tokens. Must be ≥32 chars without dev markers in production. |
| `JWT_ALGORITHM` | No | `HS256` | JWT signing algorithm. |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | No | `480` (recommend `60` in prod) | Access cookie (`cvewatch_access`) lifetime in minutes. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | No | `7` | Refresh cookie (`cvewatch_refresh`) lifetime in days (rotates on use). |
| `PASSWORD_RESET_TOKEN_TTL_MINUTES` | No | `30` | Single-use expiry for admin reset/setup tokens (**separate from 90-day Telegram linking**). |
| `LOGIN_RATE_LIMIT_PER_MINUTE` | No | `15` | Per-IP login/reset request rate cap (`429`). |
| `LOGIN_LOCKOUT_THRESHOLD` | No | `5` | Consecutive wrong passwords before temporary lockout (`423`). |
| `LOGIN_LOCKOUT_MINUTES` | No | `15` | Lockout duration after threshold reached. |
| `COOKIE_SECURE` | **Yes (Prod)** | `false` (`true` in HTTPS prod) | Marks auth & CSRF cookies `Secure` (also forced automatically if `APP_ENV=production`). |
| `SMTP_ENABLED` | No | `false` | Indicates whether outbound mail is configured for Option B / reset links (`false` avoids false email claims). |
| `BOOTSTRAP_ADMIN_USERNAME` | Initial boot | `admin` | Seeded `SUPER_ADMIN` username if `users` table is empty. |
| `BOOTSTRAP_ADMIN_EMAIL` | Initial boot | `secops@your-company.com` | Seeded `SUPER_ADMIN` email if `users` table is empty. |
| `BOOTSTRAP_ADMIN_PASSWORD` | **Yes (Boot)** | *(16+ char secret)* | Initial admin password. Must be ≥12 chars without dev markers in prod; rotate after login. |

---

## 3. Monitoring Scheduler & Public CVE Feeds

| Variable | Mandatory? | Default / Example | Purpose |
|---|---|---|---|
| `SCHEDULER_ENABLED` | No | `true` | Starts 5-minute `BackgroundScheduler`. Keep `true` on **one** backend instance only. |
| `MONITOR_INTERVAL_MINUTES` | No | `5` (1..1440) | Interval between incremental monitoring cycles. |
| `NVD_API_KEY` | Recommended | *(blank)* | Raises NVD API rate limits during continuous polling. |
| `GITHUB_ADVISORY_TOKEN` | Optional | *(blank)* | Authenticated GHSA polling quota (no scope needed beyond public read). |
| `HTTP_TIMEOUT_SECONDS` | No | `30` | Outbound HTTP request timeout. |
| `HTTP_MAX_RETRIES` | No | `3` | Retry count for transient HTTP/Push errors. |

---

## 4. Notifications: Telegram, Browser Push & WhatsApp

| Variable | Mandatory? | Default / Example | Purpose |
|---|---|---|---|
| `TELEGRAM_ENABLED` | If using TG | `false` / `true` | Enables Telegram Bot API channel (validates token on startup). |
| `TELEGRAM_BOT_TOKEN` | If TG enabled | `<bot_id>:<secret>` | BotFather token kept backend-only & redacted from logs. |
| `TELEGRAM_PARSE_MODE` | No | `HTML` | Supports `HTML`, `MarkdownV2`, `Markdown`. |
| `TELEGRAM_MAX_RETRIES` | No | `3` | Retry cap for Telegram transient failures / HTTP `429`. |
| `TELEGRAM_LINK_TOKEN_TTL_DAYS` | No | `90` (1..365) | Telegram single-use account-linking token lifetime (**isolated from session/reset TTLs**). |
| `NOTIFICATION_TIMEZONE` | No | `UTC` | IANA timezone name rendered inside notification timestamps. |
| `BROWSER_PUSH_ENABLED` | If using Push | `false` / `true` | Enables Web Push VAPID notifications. |
| `VAPID_PUBLIC_KEY` | If Push enabled | *(87-char base64url P-256)* | Application server public key exposed safely to authenticated browsers. |
| `VAPID_PRIVATE_KEY` | If Push enabled | *(base64url/PEM secret)* | Private VAPID key kept strictly backend-only for WebPush JWT signing. |
| `VAPID_CLAIMS_SUBJECT` | If Push enabled | `mailto:secops@your-company.com` | Contact URI included in VAPID `sub` JWT claim. |
| `WHATSAPP_MODE` | No | `mock` / `live` | `live` refuses silent mock fallback if credentials are incomplete. |
| `WHATSAPP_LIVE_AUTHORIZED` | If WA live | `false` | Explicit operator safeguard before sending real WhatsApp messages. |
| `WHATSAPP_API_VERSION` | If WA live | `v22.0` | Meta Graph API version (`vXX.0`). |
| `WHATSAPP_BUSINESS_ACCOUNT_ID` | If WA live | *(Meta WABA ID)* | Meta Business Account ID for template verification. |
| `WHATSAPP_PHONE_NUMBER_ID` | If WA live | *(Meta Phone ID)* | Sender phone number ID in Meta Cloud API. |
| `WHATSAPP_ACCESS_TOKEN` | If WA live | *(Meta token)* | Bearer token for Meta Cloud API (never logged or returned to UI). |
| `WHATSAPP_APP_SECRET` | If WA live | *(Meta App Secret)* | Verifies `X-Hub-Signature-256` on incoming Meta webhooks. |
| `WHATSAPP_WEBHOOK_VERIFY_TOKEN` | If WA live | *(random token)* | Verifies Meta webhook `GET` subscription handshake. |
| `WHATSAPP_TEMPLATE_NAME` | If WA live | `cve_security_alert` | Meta-approved WhatsApp message template name. |
| `WHATSAPP_TEMPLATE_LANG` | No | `en_US` | Approved template language code. |
| `WHATSAPP_TEMPLATE_APPROVED` | If WA live | `false` | Operator confirmation gate that Meta approved the template. |
| `WHATSAPP_COOLDOWN_MINUTES` | No | `60` | Per-CVE + package family + recipient burst cooldown. |
| `DASHBOARD_PUBLIC_URL` | **Yes (Prod)** | `https://cve-watch.your-company.com` | Base HTTPS URL embedded in notification alert links. |
| `ALLOWED_ORIGINS` | **Yes (Prod)** | `https://cve-watch.your-company.com` | Comma-separated CORS origins (wildcard `*` rejected in production). |
| `RATE_LIMIT_REQUESTS_PER_MINUTE` | No | `120` | General API per-IP rate limit per minute. |

