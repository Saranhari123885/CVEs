# TechStack CVE Watch — PostgreSQL Setup & Operations Guide

## Containerized PostgreSQL Configuration
PostgreSQL runs inside the `db` service (`postgres:16-alpine`, container `cvewatch-postgres`) defined in `docker-compose.yml`:
- **Database**: `${POSTGRES_DB:-cvewatch}`
- **User**: `${POSTGRES_USER:-cvewatch}`
- **Password**: `${POSTGRES_PASSWORD}` (set in `.env`)
- **Persistent Volume**: `pgdata:/var/lib/postgresql/data`
- **Backend Connection String**: `postgresql+psycopg://<user>:<password>@db:5432/<db>`

## Running `psql` Without Installing PostgreSQL on Windows
Execute `psql` directly inside the running `db` container:

```powershell
# Open interactive psql shell
docker compose exec db psql -U cvewatch -d cvewatch

# List all 19 tables created by Alembic
docker compose exec db psql -U cvewatch -d cvewatch -c "\dt"

# Check Alembic migration head
docker compose exec backend alembic current

# Verify imported inventory row count
docker compose exec db psql -U cvewatch -d cvewatch -c "SELECT COUNT(*) FROM technologies;"
```

## Database Migrations
Backend startup automatically runs `alembic upgrade head`:
1. `0cd27d4a5012_initial_schema` (19 normalized tables + indexes + constraints)
2. `37ce2859a3f6_add_reconciliation_fields_and_sync_cadence`
3. `6c5a2e06cb13_allow_test_alert_deliveries`

## Backup & Restore
### Backup (PowerShell)
```powershell
New-Item -ItemType Directory -Force -Path backups | Out-Null
docker compose exec -T db pg_dump -U cvewatch cvewatch > backups\cvewatch_backup.sql
```
### Restore (PowerShell)
```powershell
Get-Content backups\cvewatch_backup.sql -Raw | docker compose exec -T db psql -U cvewatch -d cvewatch
```
*(For Linux servers, `scripts/backup_db.sh` creates gzipped `.sql.gz` dumps automatically.)*

