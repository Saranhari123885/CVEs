# CVSS Conflict & Multi-Source Disagreement Analysis

**Primary Case Study:** `CVE-2026-147502` (NFS-Ganesha)  
**Database Checked:** `backend/cvewatch.db` (Read-Only Audit + Live Upstream Snapshot Verification)

---

## 1. Complete Verification of `CVE-2026-147502` (NFS-Ganesha)

Every upstream feed ingested into `cve_cvss_metrics` for `CVE-2026-147502` (`10` total rows) was verified independently against its upstream response payload (`scratch/live_upstream_snapshot.json`) and database record:

| ID | Version | Source | Type | Score | Severity | Current `provenance_status` | Orthogonal Classification Should Be | Vector | Published | Updated |
|---:|---|---|---|---:|---|---|---|---|---|---|
| 14387 | `v3.1` | `GITHUB_GHSA` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | `VERIFIED` / `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 18:33:12.000000 | 2026-12-08 18:33:21.000000 |
| 14388 | `v3.1` | `MSRC` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | `VERIFIED` / `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 08:00:00.000000 | 2026-12-13 01:09:55.000000 |
| 14384 | `v3.1` | `NVD` | `Secondary` | 9.8 | `CRITICAL` | `CONFLICTED` | `VERIFIED` / `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-08 17:17:36.600000 | 2026-12-08 18:24:17.360000 |
| 14385 | `v3.1` | `REDHAT_RHSA` | `Vendor` | 7.5 | `HIGH` | `CONFLICTED` | `VERIFIED` / `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 2026-12-08 16:50:54.000000 | N/A |
| 1176 | `v3.1` | `UBUNTU_USN` | `Primary` | 9.8 | `CRITICAL` | `UNKNOWN` | `UNKNOWN` / `NOT_COMPARABLE` (backfill artifact) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-09 00:00:00.000000 | 2026-12-12 08:00:00.000000 |
| 14390 | `v3.1` | `UBUNTU_USN` | `Vendor` | 9.8 | `CRITICAL` | `CONFLICTED` | `VERIFIED` / `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 2026-12-09 00:00:00.000000 | 2026-12-10 06:00:57.945476 |
| 14386 | `v4.0` | `GITHUB_GHSA` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | `VERIFIED` / `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-08 18:33:12.000000 | 2026-12-08 18:33:21.000000 |
| 14383 | `v4.0` | `NVD` | `Secondary` | 9.3 | `CRITICAL` | `VERIFIED` | `VERIFIED` / `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` | 2026-12-08 17:17:36.600000 | 2026-12-08 18:24:17.360000 |
| 14391 | `v4.0` | `OSV` | `Vendor` | NULL | `UNKNOWN` | `VERIFIED` | `VERIFIED` / `NOT_COMPARABLE` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 2026-12-08 16:50:54.812000 | 2026-12-10 21:02:51.258023 |
| 14389 | `v4.0` | `UBUNTU_USN` | `Vendor` | 9.3 | `CRITICAL` | `VERIFIED` | `VERIFIED` / `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 2026-12-09 00:00:00.000000 | 2026-12-10 06:00:57.945476 |

### Independent Evidence Verification (v3.1 `7.5` vs `9.8` + v4.0 `9.3`)

1. **Red Hat (`REDHAT_RHSA`) — `7.5 HIGH` (CVSS v3.1):**
   - Upstream endpoint `https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-147502.json` (`threat_severity: Important`, `status: draft`, `public_date: 2026-12-08T16:50:54Z`) reports `cvss3_base_score: 7.5` and vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (Availability-only impact in Red Hat's assessment).
2. **NVD (`NVD`) — `9.8 CRITICAL` (v3.1) & `9.3 CRITICAL` (v4.0):**
   - Upstream NVD API 2.0 (`vulnStatus: Deferred`, CNA/Secondary `disclosure@vulncheck.com`) reports both `cvssMetricV31` = `9.8` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) and `cvssMetricV40` = `9.3` (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/...`).
3. **GitHub Advisory (`GITHUB_GHSA` / `GHSA-v7cm-wm6r-g7rh`) — `9.8 CRITICAL` (v3.1) & `9.3 CRITICAL` (v4.0):**
   - Upstream GitHub Advisory API (`published_at: 2026-12-08T18:33:12Z`) provides matching `cvss_v3` (`9.8`) and `cvss_v4` (`9.3`) with full vectors.
4. **MSRC (`MSRC`) — `9.8 CRITICAL` (v3.1):**
   - Upstream MSRC CVRF `2026-Dec` (`2026-12-08T08:00:00Z` / `2026-12-13T01:09:55Z`) carries `CVSSScoreSets` with `BaseScore: 9.8` and full vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
5. **Ubuntu (`UBUNTU_USN`) — `9.8 CRITICAL` (v3.1) & `9.3 CRITICAL` (v4.0):**
   - Live `https://ubuntu.com/security/cves/CVE-2026-147502.json` exposes `cvss3: 9.8`, `impact.baseMetricV3.cvssV3` (`9.8` + full vector), and `impact.baseMetricV4.cvssV4` (`9.3` + full vector). *(Separately, the historical `UBUNTU_USN Primary` row created before Ubuntu updated its feed had an earlier `raw_payload` with `cvss3: null` and stays `UNKNOWN`.)*
6. **OSV (`OSV`) — v4.0 Vector-Only (`base_score = NULL`):**
   - Live `https://api.osv.dev/v1/vulns/CVE-2026-147502` provides `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` (`base_score = NULL`, preserved cleanly).

### Preservation & Representation Assessment
- **Preservation Check:** PASS — None of Red Hat's `7.5`, NVD's `9.8`/`9.3`, GitHub's `9.8`/`9.3`, MSRC's `9.8`, Ubuntu's `9.8`/`9.3`, or OSV's v4.0 vector are overwritten or deleted. Display policy (`NVD > REDHAT_RHSA > ...`) deterministically selects `NVD` (`9.8 v3.1`) while preserving `REDHAT_RHSA: 7.5` inside `cvss_details_json["3.1"]["sources"]` and `cve_cvss_metrics`.
- **Unverified-Classification Defect Found:** PARTIAL FAIL in model labeling — Because `provenance_status` overwrites `"VERIFIED"` with `"CONFLICTED"`, the `5` verified v3.1 scores on `CVE-2026-147502` no longer carry an explicit `provenance_status == "VERIFIED"` value in the database column (`VERIFIED` count for v3.1 becomes `0` while `CONFLICTED` count is `5`). An automated consumer filtering strictly on `provenance_status == "VERIFIED"` would **incorrectly treat `CVE-2026-147502`'s conflicting v3.1 scores as unverified**.

---

## 2. Other Multi-Version & Cross-Source Comparison Findings in `cvewatch.db`

- **Multi-version version disagreements (`v3.1` vs `v4.0`) within `REDHAT_RHSA`:**
  `CVE-2026-141260` (`cargo`: v3.1 `8.8` vs v4.0 `7.7`), `CVE-2026-141137` (`cargo`: v3.1 `8.8` vs v4.0 `7.7`), `CVE-2026-123978` (`hplip`: v3.1 `5.3` vs v4.0 `6.9`), and `CVE-2026-123980` (`hplip`: v3.1 `6.8` vs v4.0 `8.6`). These are cross-version differences (v3.1 vs v4.0), **not** same-version conflicts—however, their v4.0 rows remain `INFERRED` because Red Hat Hydra list payloads lacked `cvss4` evidence.
- **Upstream Samba disagreement context (`CVE-2026-126983`):**
  Red Hat CNA, NVD (`secalert@redhat.com`), GitHub Advisory (`GHSA-9m5f-hvxc-99h5`), and MSRC (`2026-Dec`) all report `7.4 HIGH` (`A:N`), while OSV provides vector-only `7.4` equivalent (`A:N`). Local DB matches all upstream JSON feeds accurately (noting upstream Samba Bugzilla advisory commentary elsewhere discusses `8.1` with `A:H`).
- **Cross-source comparability gap:** Across all `14,376` `(cve_pk, cvss_version)` pairs in `cvewatch.db`, `4,899` have only a single verified source (`NOT_COMPARABLE`) and `9,470` have zero verified sources (`INFERRED`/`UNKNOWN` only), largely because NVD historical backfill is still in 2024 and MSRC backfill is at `4/195` documents.
- **Finding/Alert Linkage on `CVE-2026-147502`:** Match `22010` (`nfs-ganesha`, `POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, alerts `ALT-60327BACF0` and `ALT-79A0849ABE` both `OPEN`) remains untouched at `P2` (`risk_score = 40.18`).
