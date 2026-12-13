# CVSS Provenance Model Review

**Project:** TechStack CVE Watch  
**Audit Type:** Architecture & Data Model Review (Read-Only / No Unapproved Schema Changes Applied)  
**Target Revision Inspected:** Alembic `c7d9e4f12b08 (head)`

---

## 1. Inspected Components

- **ORM Model:** `backend/app/models/cve.py` (`CVE`, `CVECVSSMetric` mapped to `cves` and `cve_cvss_metrics`)
- **Normalization & Provenance Policy:** `backend/app/collectors/cvss_utils.py`
- **Ingestion & Merge Logic:** `backend/app/collectors/base.py` (`_collect_incoming_cvss_metrics`, `_sync_cve_cvss_metrics`, `upsert_normalized_cve_with_outcome`) and collectors (`nvd.py`, `redhat_ghsa.py`, `msrc.py`, `debian_ubuntu.py`, `osv.py`, `cisa_kev.py`)
- **Migration History:** `backend/alembic/versions/c7d9e4f12b08_add_cvss_provenance_classification.py`
- **API Endpoints:** `backend/app/api/routes/cves.py` (`/cves`, `/cves/{cve_id}`, `/matches`) & `backend/app/api/routes/operations.py` (`/alerts`, `/alerts/{alert_uid}`)
- **Frontend UI:** `frontend/src/utils/cvssProvenance.ts`, `frontend/src/pages/FindingsPage.tsx`, `frontend/src/pages/AlertsWorkflowPage.tsx`

---

## 2. Finding: `VERIFIED` and `CONFLICTED` Are Currently Mutually Exclusive

In the current schema and code, provenance authenticity and inter-source score agreement are collapsed into a single 4-state column (`cve_cvss_metrics.provenance_status`):

- Allowed values (`cvss_utils.py`): `VERIFIED`, `INFERRED`, `UNKNOWN`, `CONFLICTED`.
- Mechanism (`reconcile_cvss_provenance`, `cvss_utils.py`): When >= 2 metrics with `provenance_status in ("VERIFIED", "CONFLICTED")` for the same `(cve_pk, cvss_version)` report differing non-null `base_score` values, the loop **overwrites** `m.provenance_status = "CONFLICTED"`, replacing `"VERIFIED"`!
- Downstream impact (`summarize_cvss_provenance`, APIs, and `cve_cvss_metrics` queries):
  1. On `CVE-2026-147502` (v3.1), all `5` verified source metrics (`NVD`, `GITHUB_GHSA`, `MSRC`, `REDHAT_RHSA`, `UBUNTU_USN Vendor`) store `provenance_status = "CONFLICTED"` rather than `"VERIFIED"`.
  2. Any downstream consumer or risk-engine gate checking `provenance_status == "VERIFIED"` excludes conflicted verified metrics and treats them alongside unverified states (`INFERRED`/`UNKNOWN`) unless it parses free-text `provenance_reason`.
  3. Conversely, at CVE level (`summarize_cvss_provenance`), a conflict on `v3.1` sets `overall_status = "CONFLICTED"` even when `v4.0` on the same CVE (`9.3 CRITICAL` across 3 sources) is verified and consistent—or masks co-existing `UNKNOWN` historical backfill rows (such as `CVE-2026-149676` having `overall_status = "VERIFIED"` despite holding `1` `UNKNOWN` `UBUNTU_USN Primary` row).

**Verified Database Evidence (`14,397` metrics in `cvewatch.db`):**
- Current `cve_cvss_metrics.provenance_status` distribution: `INFERRED = 8,394`, `VERIFIED = 5,726`, `UNKNOWN = 272`, `CONFLICTED = 5`.
- Version-group comparability (`14,376` distinct `(cve_pk, cvss_version)` groups):
  - `>= 2` verified scored sources (`CONSISTENT` or `CONFLICTED` comparable): **`7`** groups (`7` total across target CVEs).
  - Exactly `1` verified scored source (`NOT_COMPARABLE`): **`4,899`** groups.
  - `0` verified scored sources (`NOT_COMPARABLE` / only `INFERRED` or `UNKNOWN` or vector-only): **`9,470`** groups.

---

## 3. Recommended Orthogonal 2-Dimension Model

Separating **data provenance (how a metric was obtained)** from **cross-source consistency (whether verified sources agree)** eliminates mutual exclusivity:

### Proposed Dimensions
1. **`provenance_status` (Origin Evidence):**
   - `VERIFIED`: Supported directly by an authentic upstream source payload (including metrics that disagree with another vendor).
   - `INFERRED`: Reconstructed from historical database columns without retained independent source payload (e.g., `8,356` legacy MSRC rows with `raw_payload = NULL`).
   - `UNKNOWN`: Original score attribution cannot be established or source does not publish CVSS (`CISA_KEV`, `DEBIAN_TRACKER`, CVSS-less `UBUNTU_USN`, numeric-score `OSV` backfill).
2. **`consistency_status` (Agreement Across Verified Scored Metrics in Same Version Group):**
   - `CONSISTENT`: `>= 2` `VERIFIED` scored metrics exist for `(cve_pk, cvss_version)` and all agree on `base_score` (rounded to 1 decimal). *(Note: if policy optionally allows single-verified to remain `NOT_COMPARABLE`, multi-source agreement vs single-source lack of peer verification stays explicit.)*
   - `CONFLICTED`: `>= 2` `VERIFIED` scored metrics exist for `(cve_pk, cvss_version)` and report differing `base_score` values (e.g., `CVE-2026-147502` v3.1 `7.5` vs `9.8`).
   - `NOT_COMPARABLE`: `< 2` `VERIFIED` scored metrics exist for `(cve_pk, cvss_version)` (single source, vector-only `base_score = NULL`, or only `INFERRED`/`UNKNOWN` rows exist).

---

## 4. Impact, Migration Strategy & Backward Compatibility Analysis

| Surface | Impact of Splitting `provenance_status` + `consistency_status` | Backward-Compatibility Mitigation |
|---|---|---|
| **Database (`cve_cvss_metrics`)** | Add nullable-then-NOT-NULL `consistency_status` (`String(24)`, default `"NOT_COMPARABLE"`) + index; rewrite `CONFLICTED` rows in `provenance_status` back to `"VERIFIED"` where `provenance_reason` / evidence confirms upstream origin. | Keep `cves.cvss_details_json` and `cves.cvss_score` / `cvss_version` untouched in structure; additive columns only; reversible `downgrade()` maps `consistency_status='CONFLICTED'` back if needed. |
| **Migration Risks** | Existing SQLite DB (`20,569` CVEs) has `14,397` metrics (`5` currently `CONFLICTED`). Must test `upgrade -> downgrade -> upgrade` on a verified backup copy first to avoid locking active scheduler transactions or corrupting `cvss_details_json`. | Run migration only when scheduler is paused; verify row counts, `PRAGMA integrity_check`, and `foreign_key_check`; preserve all raw evidence and timestamps. |
| **Collectors (`base.py`, `cvss_utils.py`)** | `reconcile_cvss_provenance` updates `consistency_status` (`CONSISTENT` / `CONFLICTED` / `NOT_COMPARABLE`) **without mutating** `provenance_status` (`VERIFIED` stays `VERIFIED`). | `NormalizedCVSSMetric` keeps `provenance_status` default `"VERIFIED"` and adds `consistency_status: str = "NOT_COMPARABLE"`. |
| **API (`cves.py`, `operations.py`)** | Existing clients reading `cvss_provenance.overall_status == "CONFLICTED"` or `cm.provenance_status == "CONFLICTED"` could break if `"CONFLICTED"` disappears abruptly without transition fields. | Expose **both** `provenance_status` (`VERIFIED`/`INFERRED`/`UNKNOWN`) and `consistency_status` (`CONSISTENT`/`CONFLICTED`/`NOT_COMPARABLE`) on each metric, plus keep `cvss_provenance.has_conflict` (`bool`) and `conflicting_versions` intact; deprecate `"CONFLICTED"` in `overall_status` gradually or compute `legacy_status` helper if needed. |
| **Risk Engine (`engine.py`)** | Enables clean gating: `allow = m.provenance_status == "VERIFIED"` (or configurable `ALLOW_INFERRED` excluding `UNKNOWN`), regardless of whether `consistency_status == "CONFLICTED"`. | Record both `cvss_provenance` and `cvss_consistency` inside `RiskAssessment.factors_json`. |
| **Frontend (`FindingsPage.tsx`, `AlertsWorkflowPage.tsx`)** | Users immediately see two clear badges when relevant: `Verified` + `Conflicted (7.5 vs 9.8)` instead of losing the `Verified` signal on conflicted metrics. | `cvssProvenance.ts` helpers render `provenance_status` badge independently alongside a `Conflicted` warning badge when `consistency_status === 'CONFLICTED'`. |

---

## 5. Other Model Observations

1. **CVE-Level vs Version-Level Mixed Provenance:** `7` CVEs in `cvewatch.db` contain mixed provenance statuses across rows (e.g., `CVE-2026-147502`: `UNKNOWN, VERIFIED, CONFLICTED`; `CVE-2026-149676`: `UNKNOWN, VERIFIED`; `CVE-2026-123978`/`123980`/`141137`/`141260`: `VERIFIED, INFERRED`). Having `summarize_cvss_provenance` report per-version provenance + selected-metric provenance (`selected_provenance`) explicitly prevents hiding `INFERRED`/`UNKNOWN` secondary metrics.
2. **Retention of Historical Backfill Duplicates:** Because `CVECVSSMetric` has unique key `(cve_pk, cvss_version, source_name, metric_type)`, `CVE-2026-147502` preserves both `UBUNTU_USN (Primary)` (`UNKNOWN` backfill) and `UBUNTU_USN (Vendor)` (`VERIFIED`/`CONFLICTED` live). That audit trail is safe and preserves history cleanly as long as `resolve_risk_cvss()` filters out `UNKNOWN` metrics when verified metrics exist.
