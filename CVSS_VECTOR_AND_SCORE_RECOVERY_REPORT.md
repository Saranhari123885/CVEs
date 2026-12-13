# CVSS Vector-Only and Unscored Metrics Recovery Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 5 — Investigation & recovery across the `1,723` unscored/vector-only findings (`12` `MISSING_SCORE_VECTOR_ONLY` + `1,711` `MISSING_CVSS`) and all `810` `OSV` vector-only `cve_cvss_metrics` rows.

---

## 1. Resolution of All `12` `MISSING_SCORE_VECTOR_ONLY` Findings (`10` Unique CVEs)

All `10` vector-only CVEs affecting inventory findings (`CVE-2014-4616`, `CVE-2020-15703`, `CVE-2021-20180`, `CVE-2022-1941`, `CVE-2022-2806`, `CVE-2022-3697`, `CVE-2023-0286`, `CVE-2025-69534`, `CVE-2026-41066`, `CVE-2026-41205`) were queried against live NVD API 2.0:
- **Upstream NVD Recovery Rate:** **`10 / 10` (`100.0%`)** returned official `VERIFIED` NVD CVSS numeric scores and vectors.
- **Remaining `MISSING_SCORE_VECTOR_ONLY` Findings in Dry Run V3:** **`0`**.

---

## 2. Deterministic FIRST.org CVSS v3.x Base Score Calculator Verification & Application

- **Implementation:** Added `calculate_cvss3_base_score()` to `backend/app/collectors/cvss_utils.py` implementing the exact FIRST.org CVSS v3.0 & v3.1 Base Score equations and Roundup function.
- **Empirical Validation Against Real Upstream Vectors:** Tested against **`8,186`** real `VERIFIED` CVSS v3.0 & v3.1 base-only vectors already stored in `cvewatch.db` (from NVD, MSRC, Red Hat, GHSA, and Ubuntu) -> **`8,186 / 8,186` exact matches (`100.00%`, `0` mismatches)**.
- **Application to Remaining Unscored `OSV` Vector-Only Metrics (Mostly Unmatched CVEs):**
  - Eligible `v3.0`/`v3.1` vectors lacking any scored metric on their CVE: **`748`**
  - Deterministic `Calculated` metrics added (`metric_type='Calculated'`, `provenance_status='INFERRED'`, `provenance_reason='Calculated per FIRST.org CVSS v3.x Base specification from verified OSV vector (no upstream numeric score)'`): **`748`**
  - Unscored `v4.0` vector-only rows left uncalculated for manual/upstream triage (`cvss4` calculation not fabricated): **`35`**
  - Parse failures: **`0`**

| `metric_type='Calculated'` Breakdown | Version | Source | Count |
|---|---|---|---:|
| `Calculated` (`INFERRED`) | `v3.0` | `OSV` | 160 |
| `Calculated` (`INFERRED`) | `v3.1` | `OSV` | 588 |

### Preserved Unscored Vector-Only Rows (`base_score IS NULL`)
| CVSS Version | Source | Total Vector-Only Rows | CVEs With Other Scored Metric | Still Unscored (v4.0 Manual Review) |
|---|---|---:|---:|---:|
| `v3.0` | `OSV` | 161 | 161 | 0 |
| `v3.1` | `OSV` | 612 | 612 | 0 |
| `v4.0` | `OSV` | 37 | 2 | 35 |

---

## 3. Unscored `MISSING_CVSS` Findings Outcome (`1,711 -> 1,475`)

- Refreshed `26` Ubuntu advisories, `3/3` GHSA advisories, `76` NVD lookups (`CVE-2026-105494` MSRC + `73` unscored `CISA_KEV` CVEs).
- **`MISSING_CVSS` reduced from `1,711` -> `1,475` (`236` findings newly scored with `VERIFIED` upstream CVSS, including 100% of KEV findings)**.
- The remaining `1,475` `MISSING_CVSS` findings belong solely to non-KEV `DEBIAN_TRACKER` and `UBUNTU_USN` / `OSV` advisories that currently omit CVSS upstream; they remain conservatively scored (`P4`, `review_required = True`) with zero fabricated scores.
