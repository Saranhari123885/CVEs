# UNKNOWN Provenance Remediation Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 4 — Investigation and upstream recovery for the `455` `INSUFFICIENT_UNKNOWN_PROVENANCE` findings (`96` unique CVEs) and `272` `UNKNOWN`-provenance metrics.

---

## 1. Root Cause & Attribution Integrity

- **Origin of the `272` `UNKNOWN` Metrics:** Prior to multi-metric tracking, `NVD` and `MSRC` merges updated `cves.cvss_score` on existing `CISA_KEV` (`70` rows), `DEBIAN_TRACKER` (`51` rows), `OSV` (`73` rows), and CVSS-empty `UBUNTU_USN` (`78` rows) records without creating source-attributed `CVECVSSMetric` rows; subsequent backfill attributed those scores to `cves.primary_source_name`.
- **Policy Enforced:** Zero historical `UNKNOWN` rows were deleted (`Phase 8` constraint) and zero CVSS scores were attributed to `CISA_KEV` or `DEBIAN_TRACKER`. Instead, authentic upstream `VERIFIED` metrics (`MSRC`, `UBUNTU_USN Vendor`, `NVD`, `REDHAT_RHSA`) were retrieved alongside them so `resolve_risk_cvss_evidence()` selects Tier-1 `VERIFIED` evidence cleanly.

---

## 2. Recovery Results Across Upstream Authorities

- **MSRC (`2026-Nov`, `2026-Sep`, `2026-Dec`, `2026-May`, `2019-Oct`, `2026-Jun`):** Supplied verified `MSRC Vendor` metrics for `56+` CVEs previously appearing only under `DEBIAN_TRACKER`, `OSV`, `CISA_KEV`, and `UBUNTU_USN`.
- **Ubuntu Security API (`ubuntu.com/security/cves/{id}.json`):** Checked `132` CVEs; recovered `126` official `UBUNTU_USN Vendor` `VERIFIED` metrics (and `26` additional metrics across `MISSING_CVSS` findings).
- **Red Hat Security Data API (`access.redhat.com/.../CVE-2026-58577.json`):** `CVE-2026-58577` (the last remaining `UNKNOWN` finding CVE, affecting `4` `apache2*` matches, where NVD reported `Received` without metrics and Ubuntu had `cvss3: null`) was recovered directly from Red Hat's `status: verified` advisory (`3.7 LOW`, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L`).

### Before vs After Finding Coverage
| Metric | Before Recovery (Dry Run V2) | After Recovery (Dry Run V3) |
|---|---:|---:|
| `INSUFFICIENT_UNKNOWN_PROVENANCE` Findings | **455** (`96` CVEs) | **`0`** (**100% resolved**) |
| `INFERRED_UNCERTAIN` Findings | **2,376** (`138` CVEs) | **`0`** (**100% resolved**) |

### Preserved Historical `UNKNOWN` Audit Rows (`cve_cvss_metrics`)
All historical non-CVSS attribution rows remain intact with explicit `UNKNOWN` provenance (never promoted or deleted):

| Source Name | Preserved `UNKNOWN` Rows | Vectors Present |
|---|---:|---:|
| `CISA_KEV` | 70 | 70 |
| `DEBIAN_TRACKER` | 51 | 51 |
| `OSV` | 73 | 73 |
| `UBUNTU_USN` | 78 | 47 |
