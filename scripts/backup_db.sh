#!/usr/bin/env bash
# TechStack CVE Watch - PostgreSQL Backup & Restore Helper
set -euo pipefail
umask 077

BACKUP_DIR="${1:-./backups}"
mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

if [ -f ".env" ]; then
  POSTGRES_USER="${POSTGRES_USER:-$(grep -E '^POSTGRES_USER=' .env | head -n1 | cut -d= -f2- | tr -d '[:space:]"')}"
  POSTGRES_DB="${POSTGRES_DB:-$(grep -E '^POSTGRES_DB=' .env | head -n1 | cut -d= -f2- | tr -d '[:space:]"')}"
fi

TIMESTAMP="$(date -u +"%Y%m%d_%H%M%S")"
OUT_FILE="${BACKUP_DIR}/cvewatch_backup_${TIMESTAMP}.sql.gz"
TMP_FILE="${OUT_FILE}.tmp"

trap 'rm -f "${TMP_FILE}"' EXIT
docker exec cvewatch-postgres pg_dump -U "${POSTGRES_USER:-cvewatch}" "${POSTGRES_DB:-cvewatch}" | gzip > "${TMP_FILE}"
chmod 600 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${OUT_FILE}"
echo "Backup written securely to ${OUT_FILE}"

