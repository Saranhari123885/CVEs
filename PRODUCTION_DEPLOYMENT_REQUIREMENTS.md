# TechStack CVE Watch — Production Deployment Requirements

Complete these requirements before deploying to an organization-approved internal server:

1. **Dedicated Linux Host / Container Runtime**: Docker Engine 24+ and Docker Compose v2 (or Podman/Compose equivalent) on an approved internal server.
2. **Production `.env` Secrets (Never Committed)**:
   - `APP_ENV=production`
   - `DEBUG=false`
   - `JWT_SECRET_KEY` (64-char random hex via `openssl rand -hex 32`)
   - `POSTGRES_PASSWORD` (unique strong password)
   - `BOOTSTRAP_ADMIN_PASSWORD` (strong >=12-char password; rotate immediately after first login)
   - `ALLOWED_ORIGINS=https://cve-watch.internal`
   - `DASHBOARD_PUBLIC_URL=https://cve-watch.internal`
3. **Internal CA TLS Certificates**:
   - Place `server.crt` and `server.key` in `deployment/reverse-proxy/certs/`.
   - Deploy using the production Compose override:
     ```bash
     docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
     ```
   - This activates `deployment/reverse-proxy/nginx.prod.conf` (HTTP -> HTTPS redirect, TLS 1.2/1.3, HSTS, CSP, `25m` upload limit).
4. **Network & Database Access Restrictions**:
   - PostgreSQL (`db`) has no host port exposed; accessible only over `cvewatch_net`.
   - Backend (`backend`) binds only to `127.0.0.1:8000` (proxied internally via Nginx).
   - Outbound firewall allows HTTPS (443) only to approved CVE feeds (and `graph.facebook.com` if live WhatsApp is authorized).
5. **WhatsApp Live Authorization (Optional)**:
   - Remains `WHATSAPP_MODE=mock` and `WHATSAPP_LIVE_AUTHORIZED=false` until Meta Business credentials, approved template, webhook `X-Hub-Signature-256` secret, and recipient allowlist are verified per `WHATSAPP_SETUP_GUIDE.md`.
6. **Scheduled Backups**:
   - Configure cron to run `scripts/backup_db.sh` and periodically test restore into a staging instance.

