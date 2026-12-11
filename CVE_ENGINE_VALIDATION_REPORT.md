# CVE ENGINE VALIDATION REPORT — TechStack CVE Watch

## 1. Accuracy & Preservation Guarantees
- **Zero Inventory Leakage**: Verified all 9 collector modules fetch public bulk or date/page-windowed feeds only (`test_privacy_zero_inventory_leakage_across_all_collectors` PASS).
- **Strict Classifications Preserved**: `CONFIRMED_AFFECTED`, `POTENTIAL_MATCH`, `RELATED_MATCH`, `NOT_AFFECTED`, `UNKNOWN`.
- **Never Invent Missing Data**: Packages without verified installed versions stay `UNKNOWN` / `POTENTIAL_MATCH`; backported distro packages require authoritative distro advisories (`UBUNTU_USN`, `DEBIAN_TRACKER`, `REDHAT_RHSA`) rather than upstream CPE/PyPI/npm version bounds to confirm or rule out exposure.

## 2. Fixes Applied & Validated
- Fixed dpkg version segment precedence (`version_eval.py:_split_alnum_segments`) so letters sort before punctuation (`1.0a < 1.0.1`).
- Extended `MISSING_VERSION` guard in `evaluate_version_against_range()` to `STALE`, `INVALID`, and `IMPORTED_NAME_ONLY` so unverified/stale entries are never cleared as `NOT_AFFECTED`.
- Extended distro backport uncertainty guard to cover upstream ecosystems (`PyPI`, `npm`, `Alpine`, `Maven`, etc.) on distro-managed packages.
- Expanded `_is_distro_managed` and `_is_distro_ecosystem_compatible` (`engine.py`) to reject Linux-vs-Windows, Ubuntu-vs-Alpine, and Ubuntu-codename mismatches, and prioritize authoritative distro advisories over generic NVD CPE ties.
- Fixed hyphenated RedHat RPM package splitting and GHSA `MODERATE` -> `MEDIUM` severity mapping (`redhat_ghsa.py`), `Retry-After` HTTP-date handling & fast-fail on 4xx (`collectors/base.py`), transaction rollback on collector failure (`collectors/manager.py`), and `execute_monitoring_cycle` mutex `_cycle_lock` (`scheduler/monitor.py`).

**Automated Verification:** `test_matching_engine.py`, `test_inventory_and_classifier.py`, `test_collectors_scheduler_and_api.py`, `test_matching_version_eval_and_outbox_recovery_regressions`: **PASS**.
