# Professional CVE Alert Format — TechStack CVE Watch

Genuine CVE security alerts delivered over **Telegram** and **Browser Push** are constructed strictly from verified database records (`CVE`, `AffectedProduct`, `Technology`, `RiskAssessment`, `Alert`) and never invent scores, versions, CVEs, or URLs.

---

## 1. Telegram Structured Alert Format

Implemented in [`format_telegram_cve_alert()`](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/telegram_service.py) and [`build_telegram_cve_alert_from_models()`](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/telegram_service.py):

- **Section 1: Vulnerability Information** — `CVE ID`, `Vulnerability Name`, `Severity`, `CVSS Score`, `CVSS Version` (`Not available` when missing).
- **Section 2: Affected Technology** — `Technology / Package`, `Ecosystem`, `Installed Version` (explicitly `UNKNOWN` when unverified/absent), `Affected Version Range`, `Fixed Version`.
- **Section 3: Vulnerability Details** — `Description` (safely bounded), `Vulnerability Type` (`CWE`), `Attack Vector` (parsed from actual CVSS vector), `Exploitability` (verified + EPSS when available), `CISA KEV Status` (`YES`/`NO`/`UNKNOWN`), `Known Exploitation`.
- **Section 4: Risk and Priority** — `Risk Level`, `Potential Impact` (`Confidentiality/Integrity/Availability` from CVSS vector), `Recommended Priority` (distinguishes `CONFIRMED_AFFECTED` vs `POTENTIAL_MATCH`).
- **Section 5: Recommended Actions** — SecOps remediation checklist + specific finding guidance.
- **Section 6: References** — NVD URL, first official non-NVD advisory URL (`Not available` if none), and CISA KEV catalog URL (when applicable).
- **Detection Information** — `Detection Time` formatted in configured `NOTIFICATION_TIMEZONE`, `Alert ID`, `Finding Status`, `Source: TechStack CVE Watch`, and clickable dashboard deep-link (`/?section=alerts&alert=<alert_uid>`) omitted cleanly if `DASHBOARD_PUBLIC_URL` is invalid.

Supports both `TELEGRAM_PARSE_MODE=HTML` and `MarkdownV2` (`escape_markdown_v2`), enforces Telegram's 4,096-character limit without corrupting markup tags, and excludes internal hostnames, private IP addresses, credentials, and complete inventories.

---

## 2. Browser Push Concise Format

Implemented in [`build_push_alert_payload()`](file:///c:/Users/samud/Downloads/CVE/techstack-cve-watch/backend/app/services/browser_push_service.py):

- **Title**: `🚨 CRITICAL CVE Detected — CVE-YYYY-NNNNN`
- **Body**: `Technology: OpenJDK | CVSS: 9.8 | Classification: POTENTIAL_MATCH. Review the finding in TechStack CVE Watch.`
- Clicking the notification opens the authenticated dashboard directly to the corresponding alert via Service Worker (`frontend/public/sw.js`).

