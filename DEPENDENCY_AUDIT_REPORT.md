# DEPENDENCY AUDIT REPORT — TechStack CVE Watch

## 1. Python Backend (`pip-audit 2.10.1`)
- **Command:** `.\.venv\Scripts\pip-audit.exe --local --timeout 30 --format json`
- **Before Remediation:** Exit status `1` — **64 known vulnerabilities across 6 packages**:
  - `fpdf2==2.8.2` (2 vulns, e.g., `CVE-2026-114610` SVG `<use>` resource exhaustion) -> Upgraded to `2.9.0`.
  - `python-multipart==0.0.20` (12 vulns) -> Upgraded to `0.0.34`.
  - `PyJWT==2.10.1` (22 vulns) -> Upgraded to `2.15.1`.
  - `starlette==0.41.3` / `fastapi==0.115.6` (14 vulns, e.g., `GHSA-7f5h-v6xp-fcq8`, `CVE-2026-48818`) -> Upgraded to `fastapi==0.166.0` + `starlette==1.10.0`.
  - `pytest==8.3.4` (2 vulns) -> Upgraded to `9.2.0` + `pytest-asyncio==1.5.0`.
  - `pip==25.0.1` (12 vulns) -> Upgraded to `26.3.1`.
- **After Remediation (`backend/requirements.txt` updated & installed):** Exit status `0` — **`No known vulnerabilities found`** (`0` vulnerabilities across 91 installed packages).

## 2. Node.js Frontend (`npm audit`)
- **Command:** `npm audit --json`
- **Exit Status:** `0`
- **Vulnerabilities:** `0` across `122` dependencies (`7` prod, `116` dev, `53` optional).
