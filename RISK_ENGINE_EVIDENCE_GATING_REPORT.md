# Risk Engine Evidence Gating & Safety Report

**Project:** TechStack CVE Watch  
**Policy Reviewed & Hardened:** `CVSS_V31_PRIMARY_WITH_V40_FALLBACK_AND_MULTI_VERSION_CONTEXT` (`backend/app/risk/engine.py`)

---

## 1. Evidence Eligibility Tiering Implemented (`resolve_risk_cvss_evidence`)

1. **Tier 1 (`VERIFIED` / `VERIFIED_WITH_CONFLICT`):** Uses `VERIFIED` scored metrics exclusively selected by documented policy order (`3.1 > 4.0 > 3.0 > 2.0` and `NVD > REDHAT_RHSA > GITHUB_GHSA > MSRC > UBUNTU_USN > OSV`). When `consistency_status == CONFLICTED`, never chooses arbitrary min/max; selects policy-precedence winner while setting `evidence_status = 'VERIFIED_WITH_CONFLICT'`, `review_required = True`, `has_conflict = True`, and full `conflict_details` in `factors_json` & `rationale`.
2. **Tier 2 (`INFERRED_UNCERTAIN`):** Selected only when zero `VERIFIED` scored metrics exist; preserves `INFERRED` scores alongside explicit `review_required = True` and `uncertainty_reason` in `factors_json` & `rationale`.
3. **Tier 3 (`INSUFFICIENT_UNKNOWN_PROVENANCE`):** When only `UNKNOWN`-provenance metrics exist (`VERIFIED` and `INFERRED` absent), numeric `UNKNOWN` CVSS scores and merged scalar severities are **excluded** from numeric prioritization (`cvss_score = None`, `base_points = 20.0`, `review_required = True`, `excluded_unknown_metrics` logged for audit visibility). KEV status and `CONFIRMED_AFFECTED` vs `POTENTIAL_MATCH` classification remain preserved independently.
4. **Tier 4 (`MISSING_CVSS` / `MISSING_SCORE_VECTOR_ONLY`):** Applies conservative baseline `20.0` (`P4` for non-KEV `POTENTIAL_MATCH`), preserves vector context if available, and sets `review_required = True`.

---

## 2. Impact on `P1`, `P2`, `P3`, and `P4` Prioritization

| Priority Level | Behavior Under New Evidence Gating |
|---|---|
| **`P1` (Critical)** | Assigned only from: (a) `is_kev=True` + `CONFIRMED_AFFECTED` (independent of CVSS provenance), (b) `CONFIRMED_AFFECTED` + `VERIFIED`/`INFERRED` CVSS `>= 9.0`, or (c) `is_kev=True` + `VERIFIED`/`INFERRED` CVSS `>= 8.0`. **`UNKNOWN`-provenance scores >= 8.0 no longer promote KEV `POTENTIAL_MATCH` findings to `P1`.** |
| **`P2` (High)** | Preserved automatically for any `is_kev=True` finding regardless of CVSS provenance, and for `VERIFIED`/`INFERRED` CVSS `>= 7.0` (or `HIGH`/`CRITICAL` non-CVSS editorial severity). Conflicted `CVE-2026-147502` remains `P2` (`POTENTIAL_MATCH` + `NVD 9.8`) with `review_required=True`. |
| **`P3` (Medium)** | Assigned for `VERIFIED`/`INFERRED` CVSS `4.0–6.9` or verified non-`UNKNOWN` `MEDIUM` severity. Findings previously pushed from `P4 -> P3` solely via `UNKNOWN`-provenance metrics remain conservative `P4` (`review_required=True`). |
| **`P4` (Low)** | Conservative baseline (`16.4` for `POTENTIAL_MATCH`, `20.0` for `CONFIRMED_AFFECTED`) whenever CVSS is missing, vector-only, or `INSUFFICIENT_UNKNOWN_PROVENANCE` without KEV. Zero unverified `P4 -> P2/P3` escalations can occur. |

---

## 3. Verification Summary & Preserved Database Baseline

- **Backend Pytest Suite:** **`89 passed, 1 warning in 25.16s`** (`tests/test_risk_and_notification_safety_remediation.py` + full existing suite).
- **Frontend Validation (`eslint`, `vitest`, `tsc -b && vite build`):** **`6/6 tests passed`**, zero lint or TypeScript errors, clean bundle.
- **Database Integrity (`backend/cvewatch.db`):** `PRAGMA integrity_check = [('ok',)]`, `PRAGMA foreign_key_check = []`.
- **Preserved Core Table Counts:** `cves=20,569`, `cve_cvss_metrics=14,397`, `technology_cve_matches=28,211`, `risk_assessments=28,211`, `alerts=2,748`, `notification_outbox_events=365`, `notification_deliveries=228`, `technologies=7,042`, `audit_logs=103`.
- **Preserved Risk Assessment Priorities:** `{'Informational': 133, 'P1': 10, 'P2': 14206, 'P3': 12204, 'P4': 1658}` | **Preserved Alert Priorities (`OPEN`):** `{'P1': 10, 'P2': 1515, 'P3': 1223}`.

| Outbox ID | Event UID | Event Type | Status | Priority | Attempt Count | Last Error |
|---:|---|---|---|---|---:|---|
| 359 | `EVT-179585DA39` | `ALERT_ESCALATED` | `PENDING` | `P1` | 0 | `None` |
| 360 | `EVT-9D412325CB` | `ALERT_ESCALATED` | `PENDING` | `P2` | 0 | `None` |
| 361 | `EVT-90F7CDE8C6` | `ALERT_ESCALATED` | `PENDING` | `P2` | 0 | `None` |
| 362 | `EVT-A61BB87B46` | `ALERT_ESCALATED` | `PENDING` | `P2` | 0 | `None` |
| 363 | `EVT-1D10153882` | `ALERT_ESCALATED` | `PENDING` | `P2` | 0 | `None` |
| 364 | `EVT-73FE924676` | `ALERT_ESCALATED` | `PENDING` | `P2` | 0 | `None` |
| 365 | `EVT-2EE0B2BFA2` | `ALERT_CREATED` | `PENDING` | `P2` | 0 | `None` |

---

## 4. Final Decision

> [!CAUTION]
> # **NOT READY FOR RISK REASSESSMENT**

**Evidence Supporting Decision:** While all four code-level safety controls (transition classification, 48-hour recency gate, orthogonal `provenance_status` vs `consistency_status`, and `UNKNOWN`-provenance risk exclusion) are implemented and verified by automated tests, Read-Only Dry Run V2 against `backend/cvewatch.db` establishes that executing `run_risk_prioritization()` across the current database snapshot would immediately de-escalate **`58` existing findings**—including **CISA KEV `P1` findings** (`CVE-2026-123158` `openssh*`, `CVE-2026-111497`, `CVE-2025-13223`, `CVE-2025-10585` dropping `P1 -> P2`) and **`CVE-2026-125628` (`samba*`, `P2 -> P4`)**—because historical NVD/MSRC backfills have not yet supplied verified CVSS metrics for those `455` `INSUFFICIENT_UNKNOWN_PROVENANCE` findings (plus `2,376` `INFERRED_UNCERTAIN` and `1,723` unscored findings, totaling `4,555` `review_required` findings).
