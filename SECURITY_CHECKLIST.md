# TechStack CVE Watch — Pre-Production Security Checklist

Review and verify every item before exposing the platform on your internal network:

- [ ] **Unique Secrets Configured**: `JWT_SECRET_KEY` (>=32 random chars), `POSTGRES_PASSWORD`, and `BOOTSTRAP_ADMIN_PASSWORD` updated from `.env.example` defaults.
- [ ] **Production Mode Active**: `APP_ENV=production` and `DEBUG=false` set in `.env` (verified to fail safely if insecure defaults remain).
- [ ] **Admin Password Rotated**: Changed initial bootstrap admin password after first login and created least-privilege `Security Analyst` / `Read-only Auditor` accounts in **14. Users & Roles**.
- [ ] **HTTPS / TLS Enabled**: Internal CA certificate & key mounted in `deployment/reverse-proxy/certs/` and `443` SSL block active in `nginx.conf`.
- [ ] **Network Isolation**: Backend (`8000`) bound to `127.0.0.1` / Docker internal network; PostgreSQL (`5432`) not exposed to external host interfaces.
- [ ] **CORS Restricted**: `ALLOWED_ORIGINS` restricted strictly to `https://cve-watch.internal` (no wildcard `*`).
- [ ] **WhatsApp Safety Gates**: `WHATSAPP_MODE=mock` unless live messaging is explicitly authorized (`WHATSAPP_LIVE_AUTHORIZED=true`), `WHATSAPP_APP_SECRET` is configured for webhook HMAC validation, and only authorized recipients are enabled in **10. Recipient Allowlist**.
- [ ] **Dependency Hygiene**: Run `pip check` / `pip-audit` on `backend/` and `npm audit` on `frontend/` before each release.
- [ ] **Automated Backups Scheduled**: Cron or backup job running `scripts/backup_db.sh` with tested restore procedure.
- [ ] **Audit Logging Monitored**: Regularly review **16. Audit Logs** for failed logins, recipient changes, and manual sync triggers.

