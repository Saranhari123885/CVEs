# TechStack CVE Watch

**Privacy-First Organizational CVE Intelligence & Vulnerability Early-Warning Platform**

TechStack CVE Watch monitors 9 official public vulnerability intelligence sources, downloads and stores CVE feeds locally, matches them locally against your private software inventory (**never transmitting package names, versions, hostnames, or IPs outbound**), prioritizes findings with explainable risk scoring (`P1`–`P4`), exports PDF/Excel/CSV reports, and sends authorized WhatsApp Business Cloud API alerts—without depending on Wazuh, Tenable, or Qualys.

---

## Inventory Assessment (`Inventary.xlsx` → `data/raw_inventory.txt`)

- **Total entries**: `7,042` unique software/package names (`0` blanks, `0` exact duplicates, 100% ASCII).
- **Heterogeneous multi-OS footprint**: Debian/Ubuntu APT packages, SUSE/RPM packages, and Windows desktop/server applications.
- **Version availability**:
  - `6,527` entries have `UNKNOWN` installed version (never fabricated).
  - `515` entries contain partial/embedded versions in their display name (`EMBEDDED_IN_NAME`).
  - `0` entries have host-verified versions until collected via the read-only scripts in `scripts/`.

---

## Key Documentation

- [DATA_PRIVACY_ARCHITECTURE.md](./DATA_PRIVACY_ARCHITECTURE.md) — Privacy-first data-flow guarantee & outbound vs. internal matrix
- [CVE_SOURCE_INTEGRATION.md](./CVE_SOURCE_INTEGRATION.md) — 9 official pull-only CVE sources, cadences & caching
- [MATCHING_ENGINE_DOCUMENTATION.md](./MATCHING_ENGINE_DOCUMENTATION.md) — Multi-signal matching, dpkg backports & false-positive prevention
- [DEPLOYMENT_GUIDE.md](./DEPLOYMENT_GUIDE.md) — Docker Compose, PostgreSQL & HTTPS Nginx deployment
- [WHATSAPP_SETUP_GUIDE.md](./WHATSAPP_SETUP_GUIDE.md) — Mock mode & Meta WhatsApp Business Cloud API setup
- [INVENTORY_COLLECTION_GUIDE.md](./INVENTORY_COLLECTION_GUIDE.md) — Read-only Linux/Windows host collection scripts
- [SECURITY_CHECKLIST.md](./SECURITY_CHECKLIST.md) — Pre-production hardening checklist
- [PROJECT_AUDIT_REPORT.md](./PROJECT_AUDIT_REPORT.md) & [SECURITY_TEST_REPORT.md](./SECURITY_TEST_REPORT.md) — Audit & test results

---

## Quick Start (Local Development)

### 1. Start the Backend
```powershell
cd techstack-cve-watch
Copy-Item .env.example .env
cd backend
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2. Start the Frontend
```powershell
cd techstack-cve-watch\frontend
npm run dev
```
Open `http://localhost:5173` and sign in using the bootstrap credentials in `.env.example` (or your `.env`).

### 3. Run Automated Tests
```powershell
cd techstack-cve-watch\backend
.\.venv\Scripts\pytest.exe -v
```
