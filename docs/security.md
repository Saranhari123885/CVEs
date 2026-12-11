# Security Hardening Guide

## Built-In Controls
- **Authentication & Password Storage**: Argon2id hashing (`argon2-cffi`) with JWT bearer tokens.
- **Role-Based Access Control (RBAC)**:
  - `Administrator`: Full system configuration, user creation, WhatsApp recipient allowlist, source toggles.
  - `Security Analyst`: Inventory imports, manual CVE syncs, alert investigations, OS registration.
  - `Read-only Auditor`: Read-only access to dashboards, findings, reports, and audit logs.
- **Secret Hygiene**: Tokens, API keys, and phone numbers are read from `.env` or encrypted/masked (`whatsapp_number_masked`) in API responses; log redaction filter strips `Bearer` tokens and `apiKey` parameters.
- **Data Privacy**: Full organizational package inventories are never sent to external AI services and never included in WhatsApp alerts.
- **Reverse Proxy & Transport**: Production `nginx.conf` includes `X-Frame-Options`, `X-Content-Type-Options`, `CSP`, and TLS 1.2/1.3 termination.

## Production Checklist
1. Change `BOOTSTRAP_ADMIN_PASSWORD` immediately after first login.
2. Generate `JWT_SECRET_KEY` using `openssl rand -hex 32`.
3. Set `DEBUG=false` (disables Swagger `/api/docs` in production).
4. Restrict backend port `8000` to `127.0.0.1` / Docker internal network only; expose only Nginx HTTPS `443`.
5. Restrict PostgreSQL port `5432` to the internal Docker network.
6. Run `pip-audit` (Python) and `npm audit` (Frontend) regularly.

