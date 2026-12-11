# TechStack CVE Watch — Security & Validation Test Report

**Report Date**: 2026-12-06  
**Backend Test Suite**: `16 passed` (`pytest -v`, 4.83s)  
**Frontend Build & Audit**: `tsc -b && vite build` (`PASS`, 0 errors) | `npm audit` (`0 vulnerabilities`)  
**Python Dependency Check**: `pip check` (`No broken requirements found.`)

---

## 1. Privacy Guarantee Test Results

| Test Case | Outcome | Verification Details |
| --- | --- | --- |
| Zero inventory package names in outbound CVE requests | **PASS** | `test_privacy_zero_inventory_leakage_across_all_collectors` inspected every outbound request across all 9 collectors (`CISA_KEV`, `NVD`, `UBUNTU_USN`, `OSV`, `DEBIAN_TRACKER`, `REDHAT_RHSA`, `GITHUB_GHSA`, `MSRC`, `FIRST_EPSS`) and confirmed zero package names leaked. |
| Zero installed versions in outbound CVE requests | **PASS** | Verified secret version `99.88.77-internal1` never appeared in any URL, query param, header, or body. |
| Zero hostnames or IP addresses in outbound CVE requests | **PASS** | Verified secret hostname `vault-prod-internal-01.corp` and IP `10.240.19.88` never left the server. |
| Local-only feed matching after bulk download | **PASS** | Verified OSV ZIP archive downloaded locally and matched `secret-internal-payment-pkg` locally in SQLite. |
| Log secret & credential redaction | **PASS** | `test_log_redaction_and_mock_whatsapp_no_network` verified `RedactingFilter` scrubs `Bearer`, `apiKey=`, and `password=`. |
| Mock WhatsApp sends zero outbound requests | **PASS** | Verified `WHATSAPP_MODE=mock` never executes HTTP calls (`MockTransport` raises on call). |
| Frontend makes zero external API calls | **PASS** | Verified `frontend/src/api/client.ts` routes exclusively through local `/api/v1`. |

---

## 2. Live Public CVE Feed Synchronization Results (Local DB `cvewatch.db`)

Executed pull-only sync against official public endpoints (zero private inventory sent outbound):

| Source | Status | Records Processed |
| --- | --- | --- |
| `CISA_KEV` | `HEALTHY` | `1,814` |
| `NVD` | `HEALTHY` | `600` |
| `OSV` (Alpine Bulk ZIP) | `HEALTHY` | `250` |
| `DEBIAN_TRACKER` | `HEALTHY` | `200` |
| `MSRC` | `HEALTHY` | `120` |
| `UBUNTU_USN` | `HEALTHY` | `60` |
| `REDHAT_RHSA` | `HEALTHY` | `50` |
| `GITHUB_GHSA` | `HEALTHY` | `50` |
| `FIRST_EPSS` | `HEALTHY` | Enriched in bulk |

**Total Unique Real CVEs Stored Locally**: `3,117` (including `1,814` CISA KEV records).

---

## 3. Local Matching & Risk Evaluation Results Against Private Inventory

- **Inventory Packages Analyzed**: `7,042` (`6,527` `UNKNOWN` version, `515` `EMBEDDED_IN_NAME`, `0` `EXPLICIT_VERIFIED`)
- **Evaluated Candidate Pairs**: `21,029`
- **Confirmed Affected (`CONFIRMED_AFFECTED`)**: `0` *(accurately `0` because `0` packages have host-verified versions and distro backports are not assumed vulnerable)*
- **Potential Matches (`POTENTIAL_MATCH`)**: `20,240` *(including `107` KEV potential matches awaiting host version verification)*
- **Not Affected (`NOT_AFFECTED`)**: `13` *(embedded standalone versions confirmed patched)*
- **Unknown (`UNKNOWN`)**: `0` match rows (`6,527` inventory packages retain `version_status = UNKNOWN`)
- **Alerts Created**: `1,747` unique deduplicated alerts (`18,006` duplicate package/scope combinations suppressed)
- **PDF & Excel Exports Verified**: `kev_findings.pdf` (`11,305` bytes, HTTP 200) and `potential_matches.xlsx` (`751,805` bytes, HTTP 200).

---

## 4. Remaining Blocked / Requires Authorization Items

1. **Docker & PostgreSQL Runtime**: `NOT EXECUTED` (Docker and `psql` are not installed on this Windows workstation).
2. **Live Meta WhatsApp Cloud API Sending**: `REQUIRES AUTHORIZATION` (`WHATSAPP_MODE=mock`, `WHATSAPP_LIVE_AUTHORIZED=false`).
3. **Host Version Collection (`6,527` UNKNOWN versions)**: `REQUIRES AUTHORIZATION` (run `scripts/collect_linux_inventory.sh` or `scripts/collect_windows_inventory.ps1` on authorized servers and upload JSON).

