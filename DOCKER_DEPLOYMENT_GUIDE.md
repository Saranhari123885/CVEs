# TechStack CVE Watch — Docker Deployment Guide

## Services in `docker-compose.yml`
1. **`db` (`cvewatch-postgres`)**: `postgres:16-alpine` with persistent volume `pgdata` and `pg_isready` health check. No external host port exposed by default (internal `cvewatch_net` bridge network only).
2. **`backend` (`cvewatch-backend`)**: Python `3.12-slim` + `libpq5` + `curl`, non-root `appuser`, waits for `db` `service_healthy`, runs `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000`, bound to `127.0.0.1:8000`.
3. **`frontend` (`cvewatch-frontend`)**: Multi-stage Node `22-alpine` build served by `nginx:1.27-alpine`, waits for `backend` `service_healthy`, mapped to `${FRONTEND_HTTP_PORT:-8080}:80` for local HTTP development.

`.dockerignore` excludes `.venv/`, `node_modules/`, `*.db`, `.env`, and caches so local Windows artifacts never pollute Linux containers.

---

## Exact Local Docker Commands

```powershell
cd c:\Users\samud\Downloads\CVE\techstack-cve-watch
Copy-Item .env.example .env

# 1. Validate rendered Compose configuration
docker compose config

# 2. Build and start all services in background
docker compose up -d --build

# 3. Inspect container status and health
docker compose ps
docker compose logs --tail=100
```

### Expected Output
- `cvewatch-postgres`: `Up (healthy)`
- `cvewatch-backend`: `Up (healthy)` — logs show Alembic running upgrades `0cd27d4a5012` -> `37ce2859a3f6` -> `6c5a2e06cb13`, seeding `7,042` inventory entries from `/app/data/raw_inventory.txt`, and `Uvicorn running on http://0.0.0.0:8000`.
- `cvewatch-frontend`: `Up (healthy)` — accessible at `http://localhost:8080`.

### Verify Endpoints
```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://localhost:8080/health
```

### Stop & Restart Safely (Preserves `pgdata` Volume)
```powershell
docker compose down
docker compose up -d
```
*(Never run `docker compose down -v` unless you intentionally want to wipe the `pgdata` PostgreSQL volume.)*

