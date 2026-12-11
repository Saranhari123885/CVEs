# TechStack CVE Watch — Read-Only Inventory Collection Guide

Currently, **6,527** entries imported from `Inventary.xlsx` / `data/raw_inventory.txt` have `version_status = UNKNOWN`. To confirm whether those packages are truly vulnerable or already patched by OS maintainers (e.g. Ubuntu/Debian backports), administrators should collect exact package versions from authorized hosts using the provided read-only scripts.

> **Authorization Rule**: Never run collection scripts on systems you are not explicitly authorized to administer. These scripts are 100% read-only, install no agents, and collect no credentials.

---

## 1. Linux Hosts (Ubuntu, Debian, RHEL, Rocky, AlmaLinux, Fedora, Alpine)
Copy `scripts/collect_linux_inventory.sh` to an authorized host and run:
```bash
bash collect_linux_inventory.sh > "$(hostname)_inventory.json"
```
This uses standard read-only OS commands (`cat /etc/os-release`, `uname -r`, `uname -m`, `dpkg-query -W`, `rpm -qa`, or `apk info -v`) to output structured JSON containing:
- `collection_date` (UTC)
- `hostname`
- `operating_system` (`distribution_name`, `distribution_version`, `release_codename`, `architecture`, `kernel_version`, `package_manager`)
- `packages` (`name`, `version`, `architecture`, `ecosystem`)

## 2. Windows Hosts (Windows Server / Workstations)
Copy `scripts/collect_windows_inventory.ps1` to an authorized Windows host and run:
```powershell
powershell -ExecutionPolicy Bypass -File .\collect_windows_inventory.ps1 > "$env:COMPUTERNAME`_inventory.json"
```
This reads standard Windows registry Uninstall keys and `Win32_OperatingSystem` metadata into structured JSON.

## 3. Importing Collected JSON Safely
1. Sign in to TechStack CVE Watch as an **Administrator** or **Security Analyst**.
2. Go to **2. Technology Inventory**.
3. Keep the reconciliation selector on **Partial / Host Upload** (`partial_update`) when uploading a single server's JSON so packages from other servers are NOT marked `STALE`.
4. Use **Complete Snapshot** (`complete_snapshot`) only when uploading a full organization-wide baseline; missing entries are safely marked `STALE` rather than deleted.
5. Matching findings automatically re-evaluate with `EXPLICIT_VERIFIED` versions and `VERIFIED_HOST` OS profiles.

