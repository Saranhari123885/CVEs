# MSRC Historical Evidence Recovery Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 3 — Verification & recovery of the `8,356` historical `MSRC` `INFERRED` CVSS rows using official Microsoft Security Response Center CVRF v3.0 documents (`https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{doc_id}`).

---

## 1. Recovery Execution & Document Coverage

All `8,356` historical `MSRC INFERRED` rows traced to `6` official MSRC CVRF documents where `raw_payload` had originally been stored as SQL JSON `'null'`. Fetching those `6` official documents yielded:

| MSRC CVRF Document | HTTP Status | Vulnerabilities in Upstream Doc |
|---|---|---:|
| `2026-Nov` | `OK` | 3,379 |
| `2026-Sep` | `OK` | 3,495 |
| `2026-Dec` | `OK` | 2,556 |
| `2026-May` | `OK` | 1,232 |
| `2019-Oct` | `OK` | 78 |
| `2026-Jun` | `OK` | 1,448 |

### Recovery Outcome Summary
- **Historical `MSRC INFERRED` rows inspected:** `8,356`
- **Verified & upgraded `INFERRED -> VERIFIED`:** **`8,354` (`99.98%`)** (matching exact `(cve_id, base_score, vector_string, cvss_version)` against official `CVSSScoreSets` in the live Microsoft CVRF JSON, plus `8,354` `raw_payload` records recovered cleanly).
- **Cross-CVE MSRC Metric Addition:** Recovered official `MSRC Vendor VERIFIED` metrics for historical CVEs where MSRC had previously merged onto non-MSRC primary records (including `CVE-2026-123158` OpenSSH `8.1` and `CVE-2026-125628` Samba `7.5` in `2026-Nov`, plus historical Apache/7zip/OpenSSL advisories).
- **Honestly Retained as `INFERRED` (`still_inferred = 2`):**
  - `CVE-2026-118738` (`2026-Dec`, `4.7`) and `CVE-2026-122187` (`2026-Dec`, `7.4`): live MSRC `2026-Dec` CVRF currently returns `CVSSScoreSets: []` (`msrc_unmatched_detail`), so both metrics were **honestly retained as `INFERRED`** rather than upgraded without live upstream support.

---

## 2. Remaining MSRC Scheduled Backfill Scope

- `vulnerability_sources` (`MSRC`) checkpoint remains safely preserved at `backfill_status=IN_PROGRESS`, `backfill_processed=4/195` (`processed_ids`: `2026-Dec`, `2026-Nov`, `2026-May`, `2026-Sep`) for ongoing scheduled historical collection of older Microsoft CVRF documents.
