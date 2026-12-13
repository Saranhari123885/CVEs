# KEV & Priority Validation Report

**Project:** TechStack CVE Watch  
**Scope:** Phase 6 — Independent KEV verification and target regression review (`CVE-2026-123158`, `CVE-2026-111497`, `CVE-2025-13223`, `CVE-2025-10585`, `CVE-2026-125628`) plus full `CISA_KEV` finding audit.

---

## 1. Aggregate CISA KEV Validation Across All `28,211` Findings

- **Total KEV Findings (`is_kev = True`):** `112` findings across the inventory.
- **CVSS Evidence Coverage After NVD/MSRC/Ubuntu Recovery:** **`112 / 112` (`100.0%`)** carry `VERIFIED` upstream CVSS (`MISSING_CVSS = 0`, `INSUFFICIENT_UNKNOWN_PROVENANCE = 0`).
- **Hypothetical KEV Transitions (Dry Run V3):** `0` `ALERT_DEESCALATED`, `53` `ALERT_ESCALATED`, `51` `RISK_SCORE_UPDATED` (zero KEV alerts would ever lose urgency on reassessment).
- **Independence Guarantee:** `compute_risk_for_match()` continues to evaluate `cve.is_kev` independently (`+30` risk weight, `P1` if `CONFIRMED_AFFECTED` or `verified/inferred CVSS >= 8.0`, minimum `P2` otherwise), keeping `CONFIRMED_AFFECTED` vs `POTENTIAL_MATCH` (`MISSING_INSTALLED_VERSION`, `0.82` confidence weight) intact.

---

## 2. Targeted Five-CVE Forensic Verification

### `CVE-2026-123158` (`is_kev=True`, `kev_date_added=2026-11-09`, `primary=CISA_KEV`, `stored_alerts=8`)
| Source | Version | Type | Score | Provenance | Consistency | Vector |
|---|---|---|---:|---|---|---|
| `CISA_KEV` | `v3.1` | `Primary` | 8.1 | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `MSRC` | `v3.1` | `Vendor` | 8.1 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `NVD` | `v3.1` | `Secondary` | 8.1 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `UBUNTU_USN` | `v3.1` | `Vendor` | 8.1 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
- **Matched Findings (4):** `FND-1` `openssh-sftp-server` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `57.81`), `FND-2` `openssh-server` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `57.81`), `FND-3` `openssh-client` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `57.81`), `FND-4` `openssh` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `57.81`)
- **Dry Run V3 Priority Diffs:** `0` (stored priorities & scores preserved identically without regression).

### `CVE-2026-111497` (`is_kev=True`, `kev_date_added=2026-10-27`, `primary=CISA_KEV`, `stored_alerts=3`)
| Source | Version | Type | Score | Provenance | Consistency | Vector |
|---|---|---|---:|---|---|---|
| `CISA_KEV` | `v3.1` | `Primary` | 9.8 | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `NVD` | `v3.1` | `Primary` | 9.8 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `UBUNTU_USN` | `v3.1` | `Vendor` | 9.8 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `NVD` | `v4.0` | `Secondary` | 9.2 | `VERIFIED` | `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X` |
| `UBUNTU_USN` | `v4.0` | `Vendor` | 9.2 | `VERIFIED` | `CONSISTENT` | `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
- **Matched Findings (2):** `FND-7` `python3-brotli` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `64.78`), `FND-22181` `Node.js` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `64.78`)
- **Dry Run V3 Priority Diffs:** `0` (stored priorities & scores preserved identically without regression).

### `CVE-2025-13223` (`is_kev=True`, `kev_date_added=2025-11-19`, `primary=CISA_KEV`, `stored_alerts=2`)
| Source | Version | Type | Score | Provenance | Consistency | Vector |
|---|---|---|---:|---|---|---|
| `CISA_KEV` | `v3.1` | `Primary` | 8.8 | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| `NVD` | `v3.1` | `Secondary` | 8.8 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| `UBUNTU_USN` | `v3.1` | `Vendor` | 8.8 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
- **Matched Findings (2):** `FND-20416` `google-chrome-stable` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `60.68`), `FND-20417` `Google Chrome` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `60.68`)
- **Dry Run V3 Priority Diffs:** `0` (stored priorities & scores preserved identically without regression).

### `CVE-2025-10585` (`is_kev=True`, `kev_date_added=2025-09-23`, `primary=CISA_KEV`, `stored_alerts=2`)
| Source | Version | Type | Score | Provenance | Consistency | Vector |
|---|---|---|---:|---|---|---|
| `CISA_KEV` | `v3.1` | `Primary` | 9.8 | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `NVD` | `v3.1` | `Primary` | 9.8 | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `NVD` | `v3.1` | `Secondary` | 8.8 | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| `UBUNTU_USN` | `v3.1` | `Vendor` | 9.8 | `VERIFIED` | `CONFLICTED` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
- **Matched Findings (2):** `FND-20418` `google-chrome-stable` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `64.78`), `FND-20419` `Google Chrome` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P1`** `64.78`)
- **Dry Run V3 Priority Diffs:** `0` (stored priorities & scores preserved identically without regression).

### `CVE-2026-125628` (`is_kev=False`, `kev_date_added=None`, `primary=UBUNTU_USN`, `stored_alerts=6`)
| Source | Version | Type | Score | Provenance | Consistency | Vector |
|---|---|---|---:|---|---|---|
| `MSRC` | `v3.1` | `Vendor` | 7.5 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| `NVD` | `v3.1` | `Secondary` | 7.5 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| `UBUNTU_USN` | `v3.1` | `Primary` | 7.5 | `UNKNOWN` | `NOT_COMPARABLE` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
| `UBUNTU_USN` | `v3.1` | `Vendor` | 7.5 | `VERIFIED` | `CONSISTENT` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` |
- **Matched Findings (3):** `FND-19866` `samba-libs` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P2`** `30.75`), `FND-19867` `python3-samba` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P2`** `30.75`), `FND-19868` `samba` (`POTENTIAL_MATCH`, `MISSING_INSTALLED_VERSION`, stored **`P2`** `30.75`)
- **Dry Run V3 Priority Diffs:** `0` (stored priorities & scores preserved identically without regression).

