# TechStack CVE Watch — Production Deployment Guide

Deploy TechStack CVE Watch on an **always-on** host/VM or container platform using **PostgreSQL**, **HTTPS TLS**, **single-scheduler coordination**, and environment variables outside version control.

---

## Option A: Docker Compose Production Deployment (Recommended)

### 1. Prepare Certificates & Production `.env`
1. Copy the production template (never commit `.env` to Git):
   ```bash
   cp .env.prod.example .env
   ```
2. Generate strong secrets and fill `.env`:
   - `JWT_SECRET_KEY`: `python3 -c "import secrets; print(secrets.token_hex(32))"`
   - `POSTGRES_PASSWORD`: strong 24+ character random database password
   - `BOOTSTRAP_ADMIN_PASSWORD`: unique ≥16-character initial admin password
   - `ALLOWED_ORIGINS` & `DASHBOARD_PUBLIC_URL`: exact HTTPS domain (e.g., `https://cve-watch.your-company.com`)
   - `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` / `VAPID_CLAIMS_SUBJECT`
   - `TELEGRAM_ENABLED=true` & `TELEGRAM_BOT_TOKEN`
3. Place valid TLS certificates (internal CA or Let's Encrypt) at:
   - `deployment/reverse-proxy/certs/server.crt`
   - `deployment/reverse-proxy/certs/server.key`
4. Update `server_name` in [nginx.prod.conf](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/reverse-proxy/nginx.prod.conf) to match your domain.

### 2. Build, Migrate & Launch
```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```
- `Dockerfile.backend` runs `alembic upgrade head` automatically before starting `uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1`.
- Verify health:
  ```bash
  docker compose ps
  curl -fsS https://your-domain/health
  ```

---

## Option B: Non-Docker Bare-Metal / Linux VM Deployment (When Docker Is Unavailable)

1. **PostgreSQL 16**: Create database `cvewatch` and user `cvewatch` with least privilege, and set `DATABASE_URL=postgresql+psycopg://...` in `.env`.
2. **Backend Service (`systemd`)**:
   - Create Python 3.12 virtualenv in `backend/.venv`, install `pip install -r requirements.txt`.
   - Run migrations: `alembic upgrade head`.
   - Run **one** single-worker Uvicorn process (`--workers 1` so `APScheduler` & SSE broker do not duplicate):
     ```ini
     ExecStart=/opt/cvewatch/backend/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8001 --workers 1
     Restart=always
     ```
3. **Frontend & Reverse Proxy (`Nginx` / `Caddy`)**:
   - Build static assets once: `cd frontend && npm ci && npm run build`.
   - Serve `frontend/dist/` over HTTPS (ports `80 -> 443`) using the rules in [nginx.prod.conf](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/deployment/reverse-proxy/nginx.prod.conf) (critical: unbuffered `location = /api/v1/realtime/events` for SSE and `no-store` for `location = /sw.js`).
4. **Multi-Instance Scaling Rule**:
   - If you ever run multiple backend API containers, set `SCHEDULER_ENABLED=true` on **exactly one** designated worker instance and `SCHEDULER_ENABLED=false` on all other API instances to prevent duplicate 5-minute CVE scans.

---

## Post-Deployment Verification & Rollback

1. Open `https://your-domain`, sign in as `admin`, and **immediately change the bootstrap password** (Key icon in top bar).
2. Verify **10. System Health**: confirm Backend `HEALTHY`, Database `HEALTHY` (`postgresql`), 5-Min Scheduler `RUNNING`, Telegram & VAPID `CONFIGURED`/`HEALTHY`.
3. **Rollback Procedure**: Stop containers (`docker compose down`), restore pre-upgrade PostgreSQL dump (`pg_restore`/`psql`), checkout previous Git tag, and re-run `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`.
