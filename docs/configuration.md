# Configuration Reference

All secrets and runtime settings live in `.env` (never committed to Git).

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./cvewatch.db` | SQLite for local dev; `postgresql+psycopg://...` for production |
| `JWT_SECRET_KEY` | *(required)* | Random 32+ byte secret used to sign JWT tokens |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `480` | Session token lifetime in minutes |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | Initial admin username created on empty DB |
| `BOOTSTRAP_ADMIN_PASSWORD` | *(change immediately)* | Initial admin password |
| `SCHEDULER_ENABLED` | `true` | Enable 5-minute background monitoring cycle |
| `MONITOR_INTERVAL_MINUTES` | `5` | Monitoring cycle interval (1-1440) |
| `NVD_API_KEY` | `""` | Optional NIST NVD API key for higher rate limits |
| `GITHUB_ADVISORY_TOKEN` | `""` | Optional GitHub PAT for GHSA API rate limits |
| `WHATSAPP_MODE` | `mock` | `mock` (safe local logging) or `live` (Meta Cloud API) |
| `WHATSAPP_PHONE_NUMBER_ID` | `""` | Meta WhatsApp Business Cloud Phone Number ID |
| `WHATSAPP_ACCESS_TOKEN` | `""` | Meta WhatsApp Business System User Token |
| `DASHBOARD_PUBLIC_URL` | `https://cve-watch.internal` | Base URL included in WhatsApp alert links |
| `ALLOWED_ORIGINS` | `http://localhost:5173` | Comma-separated CORS origins |
| `RATE_LIMIT_REQUESTS_PER_MINUTE` | `120` | Per-IP API rate limit |

## Upgrading Pinned Dependencies
1. Review security advisories with `pip-audit` or `npm audit`.
2. Update pins in `backend/requirements.txt` or `frontend/package.json`.
3. Re-run `pytest -v` and `npm run build` before deploying.

