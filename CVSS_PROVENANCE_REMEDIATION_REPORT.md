# CVSS Provenance Remediation Report

**Project:** TechStack CVE Watch (`c:\Users\samud\Downloads\CVE\techstack-cve-watch`)  
**Companion Deliverables:**
- `HISTORICAL_CVSS_PROVENANCE_AUDIT.md`
- `CVSS_RISK_CONSISTENCY_DRY_RUN.md`

---

## 1. Summary of Remediation & Provenance Model

Introduced explicit CVSS metric provenance tracking across database schema, collectors, API endpoints, and frontend UI without deleting or overwriting historical data or altering any pending notifications.

### Provenance Classification States
- **`VERIFIED`**: Metric is confirmed by an actual upstream source payload (`cves.raw_payload` match or verified live collector ingestion).
- **`INFERRED`**: Metric reconstructed from legacy database columns without independent upstream payload confirmation (e.g., `8,356` historical MSRC rows where CVRF `raw_payload` had not been retained).
- **`UNKNOWN`**: Original score provenance cannot be established (metrics backfilled under non-CVSS feeds `CISA_KEV` and `DEBIAN_TRACKER`, numeric scores attributed to vector-only `OSV`, or `UBUNTU_USN` rows whose stored Ubuntu `raw_payload` omits CVSS).
- **`CONFLICTED`**: Multiple verified sources report differing CVSS base scores on the same `(cve_pk, cvss_version)` (all genuine source scores, vectors, and provenance reasons remain preserved).

---

## 2. Files Changed & Left Untouched

### Modified / Added Files
- **Database Model & Reversible Migration**
  - `backend/app/models/cve.py` — Added `provenance_status` (indexed `String(24)`, default `"INFERRED"`) and `provenance_reason` (`String(255)`) to `CVECVSSMetric`.
  - `backend/alembic/versions/c7d9e4f12b08_add_cvss_provenance_classification.py` — Reversible Alembic migration (`upgrade()` adds columns/index, audits all `14,397` metrics strictly against `cves.raw_payload` & source capabilities, reconciles conflicts, and rebuilds `cves.cvss_details_json`; `downgrade()` drops the index and columns via `batch_alter_table`).
- **Collector Provenance Rules & Normalization**
  - `backend/app/collectors/cvss_utils.py` — Added `PROVENANCE_*` constants, `NON_CVSS_SOURCES` (`CISA_KEV`, `DEBIAN_TRACKER`), `VECTOR_ONLY_SOURCES` (`OSV`), `reconcile_cvss_provenance`, `summarize_cvss_provenance`, and provenance inclusion in `build_cvss_details_map` and `serialize_cvss_metrics_list`.
  - `backend/app/collectors/base.py` — Enforced future ingestion rules: block CVSS assignment to non-CVSS feeds, force `base_score = None` for `OSV` while keeping vectors, drop unset `{score: 0.0, vector: null}` placeholders, persist `provenance_status`/`provenance_reason`, prevent downgrading `VERIFIED`/`CONFLICTED` rows to `INFERRED`, and keep repeated ingestion idempotent (`DEDUPED`).
  - `backend/app/collectors/msrc.py` — Persist compact `CVSSScoreSets` provenance `raw_payload` on future MSRC CVRF ingests.
  - `backend/app/collectors/redhat_ghsa.py` & `backend/app/collectors/debian_ubuntu.py` — Ignore GitHub `0.0 + vector_string: null` unset placeholders; extract Ubuntu `impact.baseMetricV3` / `impact.baseMetricV4` scores and vectors cleanly.
- **API & Frontend Exposure**
  - `backend/app/api/routes/cves.py` & `backend/app/api/routes/operations.py` — Exposed `cvss_provenance` summary (`overall_status`, `selected_provenance`, `has_conflict`, `conflicting_versions`, `counts`) and per-metric `provenance_status`/`provenance_reason` across `/api/v1/cves`, `/api/v1/cves/{cve_id}`, `/api/v1/matches`, `/api/v1/alerts`, and `/api/v1/alerts/{alert_uid}` while preserving `CVSS_V31_PRIMARY_THEN_V40_BY_SOURCE_PRECEDENCE`.
  - `frontend/src/utils/cvssProvenance.ts` & `frontend/src/utils/cvssProvenance.test.ts` — Shared typed provenance badge styling, labels, and conflict summary helper + Vitest coverage.
  - `frontend/src/pages/FindingsPage.tsx` & `frontend/src/pages/AlertsWorkflowPage.tsx` — Exposed clear provenance badges (`Verified`, `Conflicted`, `Inferred (Historical)`, `Unknown Provenance`), provenance reasons, and source disagreement summaries in **CVE Intelligence**, **Vulnerability Findings**, and **Alert Management**.
- **Tests**
  - `backend/tests/test_cve_pipeline_and_e2e_workflow.py` — Added `test_cvss_provenance_guards_conflicts_and_api_exposure`.

### Explicitly Left Untouched (Preservation Policy)
- **Stored `risk_assessments`, `technology_cve_matches`, and `alerts`:** Left unchanged per dry-run requirement (no bulk risk reassessment, no alert creation/escalation/closing/deletion, no `POTENTIAL_MATCH` promotions).
- **Pending Outbox Events `359`–`365`, Notification Deliveries, and Recipients:** Untouched and undispatched.
- **Historical `INFERRED` / `UNKNOWN` Metrics Outside Targeted Live Checks:** Preserved without fabrications or deletion (e.g., `8,356` historical MSRC `INFERRED` rows, `70` `CISA_KEV` `UNKNOWN` rows, `51` `DEBIAN_TRACKER` `UNKNOWN` rows, `78` `UBUNTU_USN` `UNKNOWN` rows, `73` `OSV` `UNKNOWN` rows).

---

## 3. Database Migration & Preservation Results

- **Pre-Audit Backup:** `backups/cvewatch_pre_provenance_audit_20261213_184612.db` (`296,251,392` bytes, `PRAGMA integrity_check = [('ok',)]`, `PRAGMA foreign_key_check = []`).
- **Migration Roundtrip Verification (on isolated backup copy):**
  - `upgrade head` (`b4c8e2d19a05 -> c7d9e4f12b08`): passed (`integrity_check = ok`, `FK = []`).
  - `downgrade b4c8e2d19a05`: passed (cleanly dropped index and added columns; `integrity_check = ok`, `FK = []`).
  - `re-upgrade head`: passed with identical row counts.
- **Active Database Migration (`backend/cvewatch.db`):** Upgraded to `c7d9e4f12b08 (head)` followed by targeted live sync of `CVE-2026-149676`, `CVE-2026-126983`, `CVE-2026-147502`, and `CVE-2026-149763`.
- **Table Counts Before -> After Remediation:**

| Table | Before | After | Status |
|---|---:|---:|---|
| `cves` | 20,569 | 20,569 | Preserved |
| `cve_cvss_metrics` | 14,397 | 14,397 | Preserved (`VERIFIED`: 5,726, `INFERRED`: 8,394, `UNKNOWN`: 272, `CONFLICTED`: 5) |
| `technology_cve_matches` | 28,211 | 28,211 | Preserved |
| `risk_assessments` | 28,211 | 28,211 | Preserved |
| `alerts` | 2,748 | 2,748 | Preserved |
| `notification_outbox_events` | 365 | 365 | Preserved (359–365 remain `PENDING`, `attempt_count = 0`, `last_error = None`) |
| `notification_deliveries` | 228 | 228 | Preserved (`211 ACCEPTED`, `17 FAILED`) |
| `technologies` | 7,042 | 7,042 | Preserved |
| `audit_logs` | 103 | 103 | Preserved |

- **SQLite Integrity & Foreign-Key Check (Post-Remediation):** `PRAGMA integrity_check = [('ok',)]`, `PRAGMA foreign_key_check = []`.

---

## 4. Source Conflicts & Target CVE Summary

- **Verified Source Disagreement (`CVE-2026-147502` — NFS-Ganesha):**
  - CVSS v3.1: `REDHAT_RHSA` scores `7.5 HIGH` (`C:N/I:N/A:H`) while `NVD`, `GITHUB_GHSA`, `MSRC`, and `UBUNTU_USN (Vendor)` score `9.8 CRITICAL` (`C:H/I:H/A:H`) -> all `5` verified v3.1 rows are classified `CONFLICTED` with both scores retained.
  - CVSS v4.0: `NVD`, `GITHUB_GHSA`, `UBUNTU_USN (Vendor)` report `9.3 CRITICAL` and `OSV` reports vector-only `base_score = NULL` -> all `4` v4.0 rows are classified `VERIFIED`.
  - Historical `UBUNTU_USN (Primary)` backfill row remains classified `UNKNOWN`.
- **Historical Ubuntu Backfill Artifacts (`CVE-2026-149676` & `CVE-2026-149763`):**
  - Historical `UBUNTU_USN (Primary)` rows (`8.1` and `7.5`) remain preserved as **`UNKNOWN`** (`Stored Ubuntu raw payload omits CVSS; score cannot be attributed to Ubuntu`), while live-synced `NVD`, `GITHUB_GHSA`, `MSRC`, and `OSV` metrics (`v3.1` and `v4.0`) are classified **`VERIFIED`**.
- **`CVE-2026-126983` (Samba):**
  - All `5` v3.1 metrics (`NVD`, `REDHAT_RHSA`, `GITHUB_GHSA`, `MSRC` at `7.4 HIGH`, plus `OSV` vector-only) agree and are classified **`VERIFIED`**.

---

## 5. Risk Consistency Dry-Run Results

- Full read-only dry-run across all `28,211` findings found **`65` differences** (`60` priority-tier changes, `5` score-only deltas) and **`0` changes** on the `4` target CVEs (`CVE-2026-149676`, `126983`, `147502`, `149763`).
- `61` of those `65` diffs stem from historical scores classified **`UNKNOWN`** (`DEBIAN_TRACKER`: `45`, `OSV`: `15`, `CISA_KEV`: `1`); the remaining `4` (`REDHAT_RHSA`) stem from `CVSS_V31_PRIMARY_WITH_V40_FALLBACK_AND_MULTI_VERSION_CONTEXT` preferring CVSS v3.1 over v4.0. Full per-finding breakdown is documented in `CVSS_RISK_CONSISTENCY_DRY_RUN.md`.

---

## 6. Test & Verification Results

- **Backend `pytest -v`:** **85 passed, 0 failed, 0 skipped** (`23.85s`, 1 Starlette `TestClient` deprecation warning).
- **Backend `pyright` (all changed/added Python files & migration):** **0 errors, 0 warnings, 0 informations**.
- **Backend `ruff check --select E,F,W --ignore E501` (all changed/added Python files & migration):** **All checks passed**.
- **Frontend `eslint src` (`npm run lint`):** **0 errors/warnings**.
- **Frontend `vitest run` (`npm test`):** **2 test files, 6 tests passed** (`client.test.ts` + `cvssProvenance.test.ts`).
- **Frontend `npx tsc --noEmit` & `npm run build`:** **Passed** (`1,590` modules transformed, built in `4.88s`).

---

## 7. Remaining Limitations

1. **`8,394` `INFERRED` & `272` `UNKNOWN` Historical Metrics:** Existing historical metrics (`MSRC` without retained `raw_payload`, `CISA_KEV`, `DEBIAN_TRACKER`, CVSS-less `UBUNTU_USN`, numeric `OSV`) cannot be retroactively verified from local DB data alone; they will gradually resolve as scheduled collectors complete upstream backfills from saved cursors (`NVD` is currently backfilling 2024; `MSRC` has `4/195` monthly documents processed).
2. **`RiskAssessment` Snapshots & `UNKNOWN`-Source Reassessment:** All `28,211` `risk_assessments` reflect pre-policy snapshots (`missing cvss_scoring_policy`). Bulk reassessment should only be evaluated once NVD/vendor sources backfill the `61` findings currently holding `UNKNOWN`-provenance scores.
3. **Notification Restrictions Respected:** Zero Telegram, Browser Push, or WhatsApp notifications were sent, and outbox events `359`–`365` remain `PENDING` with `attempt_count = 0`. Further operational validation of live scheduling/notification delivery is intentionally out of scope for this remediation phase.
