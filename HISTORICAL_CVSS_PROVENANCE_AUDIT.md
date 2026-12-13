# Historical CVSS Provenance Audit

**Project:** TechStack CVE Watch  
**Database Audited:** `backend/cvewatch.db`  
**Audit Scope:** All `14,397` rows in `cve_cvss_metrics` across `20,569` `cves` records

---

## 1. Executive Summary & Provenance Distribution

Prior to multi-version CVSS normalization (`b4c8e2d19a05`), `cves` stored only a single scalar `cvss_score`, `cvss_version`, `cvss_vector`, and `primary_source_name` even when multiple feeds merged into the same CVE record. During initial backfill, legacy scalar scores were attributed to `cves.primary_source_name`, causing metrics from non-CVSS feeds (`CISA_KEV`, `DEBIAN_TRACKER`), vector-only feeds (`OSV`), and CVSS-empty Ubuntu advisories (`UBUNTU_USN`) to inherit scores originating from another merged source.

Following reversible Alembic migration `c7d9e4f12b08` and strict payload verification against `cves.raw_payload` and live target lookups:

| Provenance Status | Metric Row Count | Meaning |
|---|---|---|
| `INFERRED` | 8,394 | Reconstructed from historical `cves` columns without retained independent source confirmation (e.g., `8,356` historical MSRC rows lacking CVRF `raw_payload`) |
| `VERIFIED` | 5,726 | Supported by an actual upstream source payload (`raw_payload` match or verified live collector fetch) |
| `UNKNOWN` | 272 | Original score provenance cannot be established (non-CVSS feeds `CISA_KEV`/`DEBIAN_TRACKER`, OSV with merged numeric score, or Ubuntu rows whose stored `raw_payload` omits CVSS) |
| `CONFLICTED` | 5 | Multiple verified sources report differing CVSS base scores on the same `(cve_pk, cvss_version)` |

---

## 2. Detailed Breakdown by Source, Version, Metric Type, and Provenance

| Source | Version | Metric Type | Provenance | Rows | Missing Vector | Missing Score |
|---|---|---|---|---:|---:|---:|
| `MSRC` | `3.1` | `Primary` | `INFERRED` | 8,312 | 0 | 0 |
| `NVD` | `3.1` | `Primary` | `VERIFIED` | 3,870 | 0 | 0 |
| `OSV` | `3.1` | `Primary` | `VERIFIED` | 611 | 0 | 611 |
| `NVD` | `2.0` | `Primary` | `VERIFIED` | 294 | 0 | 0 |
| `REDHAT_RHSA` | `3.1` | `Vendor` | `VERIFIED` | 191 | 0 | 0 |
| `UBUNTU_USN` | `3.1` | `Primary` | `VERIFIED` | 183 | 183 | 0 |
| `GITHUB_GHSA` | `3.1` | `Primary` | `VERIFIED` | 177 | 0 | 0 |
| `OSV` | `3.0` | `Primary` | `VERIFIED` | 161 | 0 | 161 |
| `NVD` | `4.0` | `Primary` | `VERIFIED` | 133 | 0 | 0 |
| `UBUNTU_USN` | `3.1` | `Primary` | `UNKNOWN` | 78 | 31 | 0 |
| `OSV` | `3.1` | `Primary` | `UNKNOWN` | 73 | 0 | 0 |
| `CISA_KEV` | `3.1` | `Primary` | `UNKNOWN` | 63 | 0 | 0 |
| `DEBIAN_TRACKER` | `3.1` | `Primary` | `UNKNOWN` | 51 | 0 | 0 |
| `NVD` | `3.0` | `Primary` | `VERIFIED` | 50 | 0 | 0 |
| `MSRC` | `3.0` | `Primary` | `INFERRED` | 44 | 0 | 0 |
| `OSV` | `4.0` | `Primary` | `VERIFIED` | 35 | 0 | 35 |
| `NVD` | `3.1` | `Primary` | `INFERRED` | 33 | 0 | 0 |
| `CISA_KEV` | `3.0` | `Primary` | `UNKNOWN` | 5 | 0 | 0 |
| `REDHAT_RHSA` | `4.0` | `Vendor` | `INFERRED` | 4 | 0 | 0 |
| `GITHUB_GHSA` | `3.1` | `Vendor` | `VERIFIED` | 3 | 0 | 0 |
| `GITHUB_GHSA` | `4.0` | `Primary` | `VERIFIED` | 3 | 0 | 0 |
| `GITHUB_GHSA` | `4.0` | `Vendor` | `VERIFIED` | 3 | 0 | 0 |
| `MSRC` | `3.1` | `Vendor` | `VERIFIED` | 3 | 0 | 0 |
| `NVD` | `4.0` | `Secondary` | `VERIFIED` | 3 | 0 | 0 |
| `NVD` | `3.1` | `Secondary` | `VERIFIED` | 2 | 0 | 0 |
| `OSV` | `4.0` | `Vendor` | `VERIFIED` | 2 | 0 | 2 |
| `CISA_KEV` | `2.0` | `Primary` | `UNKNOWN` | 1 | 0 | 0 |
| `CISA_KEV` | `4.0` | `Primary` | `UNKNOWN` | 1 | 0 | 0 |
| `GITHUB_GHSA` | `3.1` | `Primary` | `INFERRED` | 1 | 0 | 0 |
| `GITHUB_GHSA` | `3.1` | `Vendor` | `CONFLICTED` | 1 | 0 | 0 |
| `MSRC` | `3.1` | `Vendor` | `CONFLICTED` | 1 | 0 | 0 |
| `NVD` | `3.1` | `Secondary` | `CONFLICTED` | 1 | 0 | 0 |
| `OSV` | `3.1` | `Vendor` | `VERIFIED` | 1 | 0 | 1 |
| `REDHAT_RHSA` | `3.1` | `Vendor` | `CONFLICTED` | 1 | 0 | 0 |
| `UBUNTU_USN` | `3.1` | `Vendor` | `CONFLICTED` | 1 | 0 | 0 |
| `UBUNTU_USN` | `4.0` | `Vendor` | `VERIFIED` | 1 | 0 | 0 |

---

## 3. Historical Attribution Discrepancies Identified

1. **`CISA_KEV` (`70` rows -> reclassified `UNKNOWN`):** CISA Known Exploited Vulnerabilities catalog publishes exploitation metadata, not CVSS scores or vectors. `69` rows belong to multi-source records merged with `MSRC` or `NVD` (e.g., `CVE-2026-123158`, `CVE-2026-61500`); `1` legacy record (`CVE-2026-140097`, CVSS v4.0 `9.1`) has `["CISA_KEV"]` in `source_names_json` without an NVD payload retained.
2. **`DEBIAN_TRACKER` (`51` rows -> reclassified `UNKNOWN`):** Debian Security Tracker JSON publishes package/release fix statuses without CVSS numeric scores or vectors (`49` multi-source merged records + `2` single-source legacy records `CVE-2026-123036`, `CVE-2026-89091`).
3. **`UBUNTU_USN` (`78` rows `UNKNOWN`, `184` rows `VERIFIED`, `1` `CONFLICTED`):** `78` historical Ubuntu rows—including backfill rows on `CVE-2026-149676` (`8.1`) and `CVE-2026-149763` (`7.5`)—had Ubuntu `raw_payload` containing `cvss3: null` and `impact: null`, proving Ubuntu did not supply those scalar scores (they originated from co-listed `MSRC`). `184` rows (`including CVE-2026-147502 v4.0`) match real `cvss3` or `impact` CVSS payloads cleanly (`VERIFIED`).
4. **`OSV` (`73` rows `UNKNOWN`, `810` rows `VERIFIED`):** `810` rows preserve authentic vector-only OSV entries (`base_score = None`, `VERIFIED`). `73` multi-source rows (`["OSV", "MSRC"]`) carried numeric scores attributed to `OSV` during initial backfill even though OSV feeds only supply vectors (`UNKNOWN`).
5. **`MSRC` (`8,356` historical rows `INFERRED`, `3` live-verified `VERIFIED`, `1` `CONFLICTED`):** Legacy `MSRCCollector` runs did not persist `raw_payload` on `cves`. Per strict provenance rules, these `8,356` historical MSRC rows remain marked `INFERRED` rather than falsely promoted to `VERIFIED`. `MSRCCollector` has now been updated to retain compact `CVSSScoreSets` `raw_payload` on future ingests.

---

## 4. Targeted CVE Audit (`CVE-2026-149676`, `CVE-2026-126983`, `CVE-2026-147502`, `CVE-2026-149763`)

### `CVE-2026-126983`
- **Display CVSS:** `7.4` (`v3.1`, `HIGH`) | **Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **Merged Sources:** `["MSRC", "REDHAT_RHSA", "UBUNTU_USN", "NVD", "GITHUB_GHSA", "OSV"]` | **CVE Timestamps:** `published=2026-12-11 10:25:37.000000`, `last_modified=2026-12-13 10:12:46.084122`

| Version | Source | Type | Score | Severity | Provenance | Reason | Vector | Published | Updated |
|---|---|---|---:|---|---|---|---|---|---|
| `v3.1` | `GITHUB_GHSA` | `Vendor` | 7.4 | `HIGH` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 2026-12-11 12:30:45.000000 | 2026-12-11 12:30:55.000000 |
| `v3.1` | `MSRC` | `Vendor` | 7.4 | `HIGH` | `VERIFIED` | Direct MSRC collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 2026-12-08 08:00:00.000000 | 2026-12-13 01:09:55.000000 |
| `v3.1` | `NVD` | `Secondary` | 7.4 | `HIGH` | `VERIFIED` | Direct NVD collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 2026-12-11 12:19:56.450000 | 2026-12-11 17:20:34.333000 |
| `v3.1` | `OSV` | `Vendor` | NULL | `UNKNOWN` | `VERIFIED` | Direct OSV collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 2026-12-11 11:55:08.892000 | 2026-12-13 10:12:46.084122 |
| `v3.1` | `REDHAT_RHSA` | `Vendor` | 7.4 | `HIGH` | `VERIFIED` | Verified Red Hat Security Data API CVSS payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` | 2026-12-11 10:25:37.000000 | 2026-12-12 08:00:00.000000 |

### `CVE-2026-147502`
- **Display CVSS:** `9.8` (`v3.1`, `CRITICAL`) | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Merged Sources:** `["UBUNTU_USN", "MSRC", "NVD", "REDHAT_RHSA", "GITHUB_GHSA", "OSV"]` | **CVE Timestamps:** `published=2026-12-09 00:00:00.000000`, `last_modified=2026-12-13 01:09:55.000000`

| Version | Source | Type | Score | Severity | Provenance | Reason | Vector | Published | Updated |
|---|---|---|---:|---|---|---|---|---|---|
| `v3.1` | `GITHUB_GHSA` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | Verified source score conflict on CVSS v3.1 (7.5 vs 9.8 across GITHUB_GHSA, NVD, REDHAT_RHSA) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 18:33:12.000000 | 2026-12-08 18:33:21.000000 |
| `v3.1` | `MSRC` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | Verified source score conflict on CVSS v3.1 (7.5 vs 9.8 across GITHUB_GHSA, MSRC, NVD, REDHAT_RHSA) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 08:00:00.000000 | 2026-12-13 01:09:55.000000 |
| `v3.1` | `NVD` | `Secondary` | 9.8 | `CRITICAL` | `CONFLICTED` | Verified source score conflict on CVSS v3.1 (7.5 vs 9.8 across NVD, REDHAT_RHSA) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 17:17:36.600000 | 2026-12-08 18:24:17.360000 |
| `v3.1` | `REDHAT_RHSA` | `Vendor` | 7.5 | `HIGH` | `CONFLICTED` | Verified source score conflict on CVSS v3.1 (7.5 vs 9.8 across NVD, REDHAT_RHSA) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-08 16:50:54.000000 | N/A |
| `v3.1` | `UBUNTU_USN` | `Primary` | 9.8 | `CRITICAL` | `UNKNOWN` | Stored Ubuntu raw payload omits CVSS; score cannot be attributed to Ubuntu | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-09 00:00:00.000000 | 2026-12-12 08:00:00.000000 |
| `v3.1` | `UBUNTU_USN` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | Verified source score conflict on CVSS v3.1 (7.5 vs 9.8 across GITHUB_GHSA, MSRC, NVD, REDHAT_RHSA, UBUNTU_USN) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-09 00:00:00.000000 | 2026-12-10 06:00:57.945476 |
| `v4.0` | `GITHUB_GHSA` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-08 18:33:12.000000 | 2026-12-08 18:33:21.000000 |
| `v4.0` | `NVD` | `Secondary` | 9.3 | `CRITICAL` | `VERIFIED` | Direct NVD collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-08 17:17:36.600000 | 2026-12-08 18:24:17.360000 |
| `v4.0` | `OSV` | `Vendor` | NULL | `UNKNOWN` | `VERIFIED` | Direct OSV collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 2026-12-08 16:50:54.812000 | 2026-12-10 21:02:51.258023 |
| `v4.0` | `UBUNTU_USN` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | Direct UBUNTU_USN collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 2026-12-09 00:00:00.000000 | 2026-12-10 06:00:57.945476 |

### `CVE-2026-149676`
- **Display CVSS:** `8.1` (`v3.1`, `HIGH`) | **Vector:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Merged Sources:** `["UBUNTU_USN", "MSRC", "NVD", "GITHUB_GHSA"]` | **CVE Timestamps:** `published=2026-12-11 00:00:00.000000`, `last_modified=2026-12-13 01:09:55.000000`

| Version | Source | Type | Score | Severity | Provenance | Reason | Vector | Published | Updated |
|---|---|---|---:|---|---|---|---|---|---|
| `v3.1` | `GITHUB_GHSA` | `Vendor` | 8.1 | `HIGH` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-10 18:31:53.000000 | 2026-12-10 18:32:03.000000 |
| `v3.1` | `MSRC` | `Vendor` | 8.1 | `HIGH` | `VERIFIED` | Direct MSRC collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 08:00:00.000000 | 2026-12-13 01:09:55.000000 |
| `v3.1` | `NVD` | `Secondary` | 8.1 | `HIGH` | `VERIFIED` | Direct NVD collector payload | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-10 16:17:50.643000 | 2026-12-11 20:28:11.370000 |
| `v3.1` | `UBUNTU_USN` | `Primary` | 8.1 | `HIGH` | `UNKNOWN` | Stored Ubuntu raw payload omits CVSS; score cannot be attributed to Ubuntu | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-11 00:00:00.000000 | 2026-12-12 08:00:00.000000 |
| `v4.0` | `GITHUB_GHSA` | `Vendor` | 9.2 | `CRITICAL` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-10 18:31:53.000000 | 2026-12-10 18:32:03.000000 |
| `v4.0` | `NVD` | `Secondary` | 9.2 | `CRITICAL` | `VERIFIED` | Direct NVD collector payload | `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-10 16:17:50.643000 | 2026-12-11 20:28:11.370000 |

### `CVE-2026-149763`
- **Display CVSS:** `7.5` (`v3.1`, `HIGH`) | **Vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`
- **Merged Sources:** `["UBUNTU_USN", "MSRC", "NVD", "GITHUB_GHSA", "OSV"]` | **CVE Timestamps:** `published=2026-12-11 00:00:00.000000`, `last_modified=2026-12-13 01:09:55.000000`

| Version | Source | Type | Score | Severity | Provenance | Reason | Vector | Published | Updated |
|---|---|---|---:|---|---|---|---|---|---|
| `v3.1` | `GITHUB_GHSA` | `Vendor` | 7.5 | `HIGH` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-10 21:34:24.000000 | 2026-12-10 21:34:32.000000 |
| `v3.1` | `MSRC` | `Vendor` | 7.5 | `HIGH` | `VERIFIED` | Direct MSRC collector payload | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-08 08:00:00.000000 | 2026-12-13 01:09:55.000000 |
| `v3.1` | `NVD` | `Primary` | 7.5 | `HIGH` | `VERIFIED` | Direct NVD collector payload | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-10 19:21:45.380000 | 2026-12-11 17:16:44.043000 |
| `v3.1` | `UBUNTU_USN` | `Primary` | 7.5 | `HIGH` | `UNKNOWN` | Stored Ubuntu raw payload omits CVSS; score cannot be attributed to Ubuntu | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-11 00:00:00.000000 | 2026-12-12 08:00:00.000000 |
| `v4.0` | `GITHUB_GHSA` | `Vendor` | 8.7 | `HIGH` | `VERIFIED` | Direct GITHUB_GHSA collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-10 21:34:24.000000 | 2026-12-10 21:34:32.000000 |
| `v4.0` | `NVD` | `Secondary` | 8.7 | `HIGH` | `VERIFIED` | Direct NVD collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-10 19:21:45.380000 | 2026-12-11 17:16:44.043000 |
| `v4.0` | `OSV` | `Vendor` | NULL | `UNKNOWN` | `VERIFIED` | Direct OSV collector payload | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N` | 2026-12-10 18:11:15.840000 | 2026-12-11 01:01:17.702095 |

**Key Target CVE Findings:**
- **`CVE-2026-149676` (dnsmasq) & `CVE-2026-149763` (Sudo):** Live `NVD`, `GITHUB_GHSA`, and `MSRC` metrics (`v3.1` + `v4.0`) are `VERIFIED`; `OSV` vector-only `v4.0` on Sudo is `VERIFIED` (`base_score = NULL`). The pre-existing `UBUNTU_USN (Primary)` rows remain preserved and explicitly classified `UNKNOWN` because Ubuntu's upstream JSON omits CVSS for both CVEs.
- **`CVE-2026-126983` (Samba):** `NVD`, `REDHAT_RHSA`, `GITHUB_GHSA`, `MSRC` (`7.4 HIGH`, `v3.1`), and `OSV` (vector-only `base_score = NULL`) are all `VERIFIED` and agree.
- **`CVE-2026-147502` (NFS-Ganesha):** Genuine verified vendor disagreement preserved cleanly: on `v3.1`, `REDHAT_RHSA` reports `7.5 HIGH` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`) while `NVD`, `GITHUB_GHSA`, `MSRC`, and `UBUNTU_USN (Vendor)` report `9.8 CRITICAL` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) -> all verified `v3.1` rows are marked `CONFLICTED`, while `v4.0` (`9.3 CRITICAL` across `NVD`/`GITHUB_GHSA`/`UBUNTU_USN`, plus `OSV` vector-only) remains `VERIFIED`. Historical `UBUNTU_USN (Primary)` backfill row stays `UNKNOWN`.
