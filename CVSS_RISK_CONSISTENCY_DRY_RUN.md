# CVSS Risk Consistency Dry-Run Audit

**Mode:** Strictly READ-ONLY Dry-Run (no `risk_assessments`, `alerts`, or `notification_outbox_events` were modified, created, escalated, closed, or deleted)  
**Risk Engine Policy:** `CVSS_V31_PRIMARY_WITH_V40_FALLBACK_AND_MULTI_VERSION_CONTEXT`  
**Findings Evaluated:** `28,211` `technology_cve_matches` + `risk_assessments` in `backend/cvewatch.db`

---

## 1. Dry-Run Summary

- **Total findings audited:** `28,211`
- **Assessments missing `cvss_scoring_policy` metadata (legacy snapshot before policy tracking):** `28,211`
- **Findings with priority or numeric risk score delta (`>= 0.05`):** **`65`**
  - Priority-level changes: **`60`** ({('P2', 'P2'): 3, ('P4', 'P3'): 35, ('P4', 'P4'): 1, ('P4', 'P2'): 24, ('P3', 'P3'): 1, ('P2', 'P3'): 1})
  - Score-only deltas (same priority tier): **`5`**
- **Target CVEs (`CVE-2026-149676`, `126983`, `147502`, `149763`) risk delta:** **`0`** (all stored `priority_level` and `risk_score` values remain identical under `CVSS_V31_PRIMARY_WITH_V40_FALLBACK_AND_MULTI_VERSION_CONTEXT`).
- **Selected CVSS source breakdown among the 65 diffs:** `{'CISA_KEV': 1, 'DEBIAN_TRACKER': 45, 'OSV': 15, 'REDHAT_RHSA': 4}`

> [!IMPORTANT]
> **Provenance Warning Before Any Future Bulk Reassessment:** `61` of the `65` dry-run differences rely on historical backfill scores attributed to `DEBIAN_TRACKER` (`45`), `OSV` (`15`), or `CISA_KEV` (`1`), whose provenance in `cve_cvss_metrics` is now explicitly classified **`UNKNOWN`**. Only the `4` `REDHAT_RHSA` findings (`CVE-2026-141260`, `141137`, `123978`, `123980`) reflect verified v3.1-vs-v4.0 scoring selection changes. Automated reassessment should wait for upstream NVD/vendor verification on those `UNKNOWN`-provenance CVEs rather than escalating alerts blindly.

---

## 2. All 65 Findings With Recalculated Priority or Score Differences

| Match ID | CVE ID | Package | Classification | Stored Risk | Latest CVSS | Ver | Selected Source (Provenance) | Secondary CVSS | Recalculated Risk | Reason |
|---:|---|---|---|---|---:|---|---|---|---|---|
| 6 | `CVE-2026-46300` | `kernel` | `POTENTIAL_MATCH` | `P2` (41.0) | 7.8 | `v3.1` | `CISA_KEV` (`UNKNOWN`) | None | `P2` (56.58) | Stored assessment predated CVSS population (stored factor null vs latest 7.8 v3.1 via CISA_KEV) |
| 19947 | `CVE-2026-90781` | `alsa-lib` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.4 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (18.04) | Stored assessment predated CVSS population (stored factor null vs latest 4.4 v3.1 via DEBIAN_TRACKER) |
| 19948 | `CVE-2026-96674` | `alsa-lib` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.4 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (18.04) | Stored assessment predated CVSS population (stored factor null vs latest 4.4 v3.1 via DEBIAN_TRACKER) |
| 19949 | `CVE-2026-96675` | `alsa-lib` | `POTENTIAL_MATCH` | `P4` (16.4) | 3.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P4` (13.53) | Stored assessment predated CVSS population (stored factor null vs latest 3.3 v3.1 via DEBIAN_TRACKER) |
| 19991 | `CVE-2026-78254` | `ant` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.4 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.34) | Stored assessment predated CVSS population (stored factor null vs latest 7.4 v3.1 via DEBIAN_TRACKER) |
| 20179 | `CVE-2026-96512` | `sudo` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.8 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (31.98) | Stored assessment predated CVSS population (stored factor null vs latest 7.8 v3.1 via OSV) |
| 20196 | `CVE-2026-9538` | `perl` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via OSV) |
| 20200 | `CVE-2026-94286` | `libXtst` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.1 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (29.11) | Stored assessment predated CVSS population (stored factor null vs latest 7.1 v3.1 via OSV) |
| 20201 | `CVE-2026-94285` | `libX11` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.1 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (20.91) | Stored assessment predated CVSS population (stored factor null vs latest 5.1 v3.1 via OSV) |
| 20202 | `CVE-2026-94284` | `libX11` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (22.55) | Stored assessment predated CVSS population (stored factor null vs latest 5.5 v3.1 via OSV) |
| 20203 | `CVE-2026-94283` | `libX11` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20204 | `CVE-2026-94282` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.6 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (22.96) | Stored assessment predated CVSS population (stored factor null vs latest 5.6 v3.1 via OSV) |
| 20205 | `CVE-2026-94281` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20210 | `CVE-2026-93990` | `expat` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via OSV) |
| 20216 | `CVE-2026-93545` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20217 | `CVE-2026-93544` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20218 | `CVE-2026-93543` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.4 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (30.34) | Stored assessment predated CVSS population (stored factor null vs latest 7.4 v3.1 via OSV) |
| 20219 | `CVE-2026-93542` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20220 | `CVE-2026-93541` | `libXi` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via OSV) |
| 20235 | `CVE-2026-9256` | `nginx` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.1 | `v3.1` | `OSV` (`UNKNOWN`) | None | `P2` (33.21) | Stored assessment predated CVSS population (stored factor null vs latest 8.1 v3.1 via OSV) |
| 20315 | `CVE-2026-141260` | `cargo` | `POTENTIAL_MATCH` | `P2` (31.57) | 8.8 | `v3.1` | `REDHAT_RHSA` (`VERIFIED`) | v4.0: 7.7 (HIGH) | `P2` (36.08) | CVSS factor changed (7.7 -> 8.8 v3.1 under v3.1-first policy via REDHAT_RHSA) |
| 20316 | `CVE-2026-141137` | `cargo` | `POTENTIAL_MATCH` | `P2` (31.57) | 8.8 | `v3.1` | `REDHAT_RHSA` (`VERIFIED`) | v4.0: 7.7 (HIGH) | `P2` (36.08) | CVSS factor changed (7.7 -> 8.8 v3.1 under v3.1-first policy via REDHAT_RHSA) |
| 27867 | `CVE-2026-123978` | `hplip` | `POTENTIAL_MATCH` | `P3` (28.29) | 5.3 | `v3.1` | `REDHAT_RHSA` (`VERIFIED`) | v4.0: 6.9 (MEDIUM) | `P3` (21.73) | CVSS factor changed (6.9 -> 5.3 v3.1 under v3.1-first policy via REDHAT_RHSA) |
| 27869 | `CVE-2026-123980` | `hplip` | `POTENTIAL_MATCH` | `P2` (35.26) | 6.8 | `v3.1` | `REDHAT_RHSA` (`VERIFIED`) | v4.0: 8.6 (HIGH) | `P3` (27.88) | CVSS factor changed (8.6 -> 6.8 v3.1 under v3.1-first policy via REDHAT_RHSA) |
| 28016 | `CVE-2026-23918` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (36.08) | Stored assessment predated CVSS population (stored factor null vs latest 8.8 v3.1 via DEBIAN_TRACKER) |
| 28017 | `CVE-2026-23918` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (36.08) | Stored assessment predated CVSS population (stored factor null vs latest 8.8 v3.1 via DEBIAN_TRACKER) |
| 28018 | `CVE-2026-23918` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (36.08) | Stored assessment predated CVSS population (stored factor null vs latest 8.8 v3.1 via DEBIAN_TRACKER) |
| 28019 | `CVE-2026-23918` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (36.08) | Stored assessment predated CVSS population (stored factor null vs latest 8.8 v3.1 via DEBIAN_TRACKER) |
| 28020 | `CVE-2026-24072` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28021 | `CVE-2026-24072` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28022 | `CVE-2026-24072` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28023 | `CVE-2026-24072` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28032 | `CVE-2026-29168` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (29.93) | Stored assessment predated CVSS population (stored factor null vs latest 7.3 v3.1 via DEBIAN_TRACKER) |
| 28033 | `CVE-2026-29168` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (29.93) | Stored assessment predated CVSS population (stored factor null vs latest 7.3 v3.1 via DEBIAN_TRACKER) |
| 28034 | `CVE-2026-29168` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (29.93) | Stored assessment predated CVSS population (stored factor null vs latest 7.3 v3.1 via DEBIAN_TRACKER) |
| 28035 | `CVE-2026-29168` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (29.93) | Stored assessment predated CVSS population (stored factor null vs latest 7.3 v3.1 via DEBIAN_TRACKER) |
| 28036 | `CVE-2026-29169` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28037 | `CVE-2026-29169` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28038 | `CVE-2026-29169` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28039 | `CVE-2026-29169` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28044 | `CVE-2026-33006` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (19.68) | Stored assessment predated CVSS population (stored factor null vs latest 4.8 v3.1 via DEBIAN_TRACKER) |
| 28045 | `CVE-2026-33006` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (19.68) | Stored assessment predated CVSS population (stored factor null vs latest 4.8 v3.1 via DEBIAN_TRACKER) |
| 28046 | `CVE-2026-33006` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (19.68) | Stored assessment predated CVSS population (stored factor null vs latest 4.8 v3.1 via DEBIAN_TRACKER) |
| 28047 | `CVE-2026-33006` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 4.8 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (19.68) | Stored assessment predated CVSS population (stored factor null vs latest 4.8 v3.1 via DEBIAN_TRACKER) |
| 28048 | `CVE-2026-33007` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28049 | `CVE-2026-33007` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28050 | `CVE-2026-33007` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28051 | `CVE-2026-33007` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28052 | `CVE-2026-33523` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28053 | `CVE-2026-33523` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28054 | `CVE-2026-33523` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28055 | `CVE-2026-33523` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 6.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (26.65) | Stored assessment predated CVSS population (stored factor null vs latest 6.5 v3.1 via DEBIAN_TRACKER) |
| 28056 | `CVE-2026-33857` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28057 | `CVE-2026-33857` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28058 | `CVE-2026-33857` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28059 | `CVE-2026-33857` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28060 | `CVE-2026-34032` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28061 | `CVE-2026-34032` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28062 | `CVE-2026-34032` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28063 | `CVE-2026-34032` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 5.3 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P3` (21.73) | Stored assessment predated CVSS population (stored factor null vs latest 5.3 v3.1 via DEBIAN_TRACKER) |
| 28064 | `CVE-2026-34059` | `apache2-utils` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28065 | `CVE-2026-34059` | `apache2-bin` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28066 | `CVE-2026-34059` | `apache2-data` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28067 | `CVE-2026-34059` | `apache2` | `POTENTIAL_MATCH` | `P4` (16.4) | 7.5 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (30.75) | Stored assessment predated CVSS population (stored factor null vs latest 7.5 v3.1 via DEBIAN_TRACKER) |
| 28210 | `CVE-2026-87874` | `ansible` | `POTENTIAL_MATCH` | `P4` (16.4) | 8.1 | `v3.1` | `DEBIAN_TRACKER` (`UNKNOWN`) | None | `P2` (33.21) | Stored assessment predated CVSS population (stored factor null vs latest 8.1 v3.1 via DEBIAN_TRACKER) |
