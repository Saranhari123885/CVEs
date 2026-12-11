# Operations, Backup & Troubleshooting Guide

## Routine Operations
- **Monitoring Interval**: Runs automatically every 5 minutes via APScheduler. View job history under **9. Monitoring Activity**.
- **Collecting Verified Host Versions (Read-Only)**:
  - Linux hosts: `bash scripts/collect_linux_inventory.sh > host.json`
  - Windows hosts: `powershell -ExecutionPolicy Bypass -File scripts/collect_windows_inventory.ps1 > host.json`
  - Upload `host.json` in **2. Technology Inventory -> Import File** to upgrade `UNKNOWN` versions to `EXPLICIT_VERIFIED`.

## Database Backup & Recovery
- **Create Backup**:
  ```bash
  bash scripts/backup_db.sh ./backups
  ```
- **Restore Backup**:
  ```bash
  gunzip -c ./backups/cvewatch_backup_YYYYMMDD_HHMMSS.sql.gz | docker exec -i cvewatch-postgres psql -U cvewatch cvewatch
  ```
- **Alembic Migrations**:
  ```bash
  cd backend && alembic upgrade head
  ```

## Troubleshooting
1. **NVD API Rate Limit (HTTP 429)**: Set `NVD_API_KEY` in `.env`; the collector honors `Retry-After` and backs off automatically.
2. **WhatsApp Messages Not Sent**:
   - Check `WHATSAPP_MODE` (`mock` logs locally and records `SENT` in `mock` mode; `live` requires `WHATSAPP_PHONE_NUMBER_ID` and `WHATSAPP_ACCESS_TOKEN`).
   - Verify the recipient is added in **13. Settings & Allowlist** and their `min_priority` covers the alert priority.
   - Check **8. WhatsApp History** for `FAILED` error messages; failed deliveries are retried automatically on the next cycle.
3. **Many `POTENTIAL_MATCH` Entries**: Expected when `installed_version` is `UNKNOWN`. Use the read-only host scripts or Investigation workflow (`Verify Installed Version`) to confirm or rule out exposure.

