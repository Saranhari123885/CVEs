# User Manual — TechStack CVE Watch

## Getting Started
1. Sign in with your assigned account (`Administrator`, `Security Analyst`, or `Read-only Auditor`).
2. Review **1. Overview** for inventory totals, version verification status, active alerts, and feed health.

## Reviewing Findings Without False Positives
- **4. Potential Exposures**: Lists packages matching a CVE where the installed version is `UNKNOWN` or distro backport status is unverified. Never treat these as confirmed breaches until verified.
- **5. Confirmed Vulns**: Lists findings where exact version + distribution evidence confirms the installed version falls in the vulnerable range.
- **6. Known Exploited (KEV)**: Highlights findings mapped to CISA KEV active-exploitation advisories.

## Investigating & Resolving Alerts
1. Open **7. Critical & High Alerts** or **11. Investigation Queue**.
2. Click **Investigate** on an alert.
3. Choose an action (`ACKNOWLEDGE`, `INVESTIGATE`, `VERIFY_VERSION`, `RESOLVE`, `REOPEN`).
4. If you enter a **Verified Installed Version**, TechStack CVE Watch immediately updates the package record, re-evaluates the CVE match and risk priority, and records the action in the audit trail.

