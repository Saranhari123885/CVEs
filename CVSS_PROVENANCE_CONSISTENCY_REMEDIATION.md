# CVSS Provenance & Consistency Separation Remediation Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 3 — Decoupling `provenance_status` from `consistency_status`, reversible Alembic migration `e9f2a7c83b14`, API/UI compatibility, and `CVE-2026-147502` regression verification.

---

## 1. Schema & Code Architecture Changes

- **`provenance_status` (`VERIFIED | INFERRED | UNKNOWN`):** Strictly measures origin authenticity (direct upstream payload vs reconstructed legacy vs unknown/non-CVSS source). No longer overwritten by conflict reconciliation.
- **`consistency_status` (`CONSISTENT | CONFLICTED | NOT_COMPARABLE`):** Strictly measures whether `>= 2` `VERIFIED` scored metrics in the same `(cve_pk, cvss_version)` group agree on `base_score`.
- **Modified Backend Files:**
  - `backend/app/models/cve.py`: Added `CVECVSSMetric.consistency_status` (`String(24)`, `NOT NULL`, `server_default='NOT_COMPARABLE'`, indexed).
  - `backend/app/collectors/cvss_utils.py`: Split `CONSISTENCY_STATUSES` from `PROVENANCE_STATUSES`; updated `reconcile_cvss_provenance()`, `summarize_cvss_provenance()`, `build_cvss_details_map()`, `serialize_cvss_metrics_list()`, and legacy normalization in `metric_from_orm()`.
  - `backend/app/collectors/base.py`: Persisted `consistency_status` in `_sync_cve_cvss_metrics()` while preserving authentic `provenance_reason`.
  - `backend/alembic/versions/e9f2a7c83b14_separate_cvss_provenance_and_consistency.py`: Reversible Alembic migration separating the two dimensions.
- **Modified Frontend & Compatibility Files:**
  - `frontend/src/utils/cvssProvenance.ts`, `frontend/src/pages/FindingsPage.tsx`, `frontend/src/pages/AlertsWorkflowPage.tsx`, `frontend/src/utils/cvssProvenance.test.ts`: Added `consistencyBadgeClass` / `consistencyLabel` and updated `summarizeConflictingMetrics()` so `VERIFIED` and `CONFLICTED` badges render side-by-side cleanly while preserving backward compatibility.

---

## 2. Isolated & Live Alembic Migration Results (`e9f2a7c83b14`)

- **Pre-Remediation Backup Verified:** `backend/backups/cvewatch_pre_remediation_20261213T151107Z.db` (`PRAGMA integrity_check = ok`, `PRAGMA foreign_key_check = []`).
- **Isolated Copy Round-Trip Test (`test_migration.db`):**
  1. `upgrade head` (`c7d9e4f12b08 -> e9f2a7c83b14`): Completed cleanly; `integrity_check = ok`, `fk = []`.
  2. `downgrade -1` (`e9f2a7c83b14 -> c7d9e4f12b08`): Restored exact pre-migration state (`CONFLICTED: 5`, `INFERRED: 8,394`, `UNKNOWN: 272`, `VERIFIED: 5,726`), `integrity_check = ok`, `fk = []`.
  3. `upgrade head` (re-upgrade): Cleanly converged back to `('e9f2a7c83b14',)` with exact orthogonal distribution.
- **Active DB (`backend/cvewatch.db`) Revision:** `e9f2a7c83b14` | `PRAGMA integrity_check = [('ok',)]` | `PRAGMA foreign_key_check = []`.

### Post-Migration Provenance x Consistency Distribution (`14,397` metrics)

| `provenance_status` | `consistency_status` | Metric Count |
|---|---|---:|
| `INFERRED` | `NOT_COMPARABLE` | 8,394 |
| `UNKNOWN` | `NOT_COMPARABLE` | 272 |
| `VERIFIED` | `CONFLICTED` | 5 |
| `VERIFIED` | `CONSISTENT` | 17 |
| `VERIFIED` | `NOT_COMPARABLE` | 5,709 |

---

## 3. Regression Case: `CVE-2026-147502` (NFS-Ganesha)

All `10` metrics on `CVE-2026-147502` were preserved without overwriting any vendor score, vector, or historical backfill row:

| Metric ID | Version | Source | Type | Score | Severity | `provenance_status` | `consistency_status` | Vector |
|---:|---|---|---|---:|---|---|---|---|
| 14387 | `v3.1` | `GITHUB_GHSA` | `Vendor` | 9.8 | `CRITICAL` | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 14388 | `v3.1` | `MSRC` | `Vendor` | 9.8 | `CRITICAL` | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 14384 | `v3.1` | `NVD` | `Secondary` | 9.8 | `CRITICAL` | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 14385 | `v3.1` | `REDHAT_RHSA` | `Vendor` | 7.5 | `HIGH` | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| 1176 | `v3.1` | `UBUNTU_USN` | `Primary` | 9.8 | `CRITICAL` | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 14390 | `v3.1` | `UBUNTU_USN` | `Vendor` | 9.8 | `CRITICAL` | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| 14386 | `v4.0` | `GITHUB_GHSA` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` |
| 14383 | `v4.0` | `NVD` | `Secondary` | 9.3 | `CRITICAL` | `VERIFIED` | `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` |
| 14391 | `v4.0` | `OSV` | `Vendor` | NULL | `UNKNOWN` | `VERIFIED` | `NOT_COMPARABLE` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| 14389 | `v4.0` | `UBUNTU_USN` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |

- All `5` verified v3.1 sources (`NVD`, `GITHUB_GHSA`, `MSRC`, `REDHAT_RHSA`, `UBUNTU_USN Vendor`) now report **`provenance_status = VERIFIED`** AND **`consistency_status = CONFLICTED`** (`7.5` vs `9.8`).
- Historical `UBUNTU_USN Primary` backfill artifact (`#1176`) stays `UNKNOWN` / `NOT_COMPARABLE`.
- Verified v4.0 sources (`NVD`, `GITHUB_GHSA`, `UBUNTU_USN`) report `VERIFIED` / `CONSISTENT` (`9.3`), and `OSV` vector-only stays `VERIFIED` / `NOT_COMPARABLE`.
