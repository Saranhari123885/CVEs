# TechStack CVE Watch — Data Privacy Architecture

## Core Privacy Guarantee
**Private organizational technology inventory NEVER leaves the application.**  
All external CVE intelligence sources are queried solely using **public pull-only feeds or public generic endpoints**. Vulnerability matching, version evaluation, risk scoring, and alert generation occur 100% locally inside the organization's controlled backend and database.

---

## Data Flow Diagram

```text
+-------------------------------------------------------------------+
|                         PUBLIC INTERNET                           |
|  NVD | CISA KEV | OSV Bulk ZIP | Ubuntu USN | Debian | RedHat |   |
|  GitHub Advisories | MSRC CVRF | FIRST EPSS Top-1000              |
+---------------------------------+---------------------------------+
                                  |  HTTPS (TLS Verified, Pull-Only)
                                  |  Outbound: NO package names, NO versions,
                                  |            NO hostnames, NO IPs, NO CVE lists
                                  v
+-------------------------------------------------------------------+
|                  TECHSTACK CVE WATCH (INTERNAL)                   |
|                                                                   |
|  [Local Intelligence Collector] --> [Local CVE Database]          |
|                                           |                       |
|  [Private Organizational Inventory] ------+--> [Local Matcher]    |
|   (7,042+ packages, host metadata)              |                 |
|                                                 v                 |
|                                      [Findings & Risk Engine]     |
|                                                 |                 |
|                 +-------------------------------+---------------+ |
|                 v                               v               v |
|          [Web Dashboard]                 [PDF/XLSX/CSV]   [Alert Engine]
|          (JWT + RBAC)                    (Audit Logged)         |
+-----------------------------------------------------------------+
                                                                  |
                        Only when WHATSAPP_MODE=live              |
                        AND WHATSAPP_LIVE_AUTHORIZED=true         v
                                                     [Meta Cloud API]
                                                     (Concise Alert Only:
                                                      CVE, Pkg, Severity,
                                                      Priority; NO IPs,
                                                      NO full inventory)
```

---

## Outbound vs. Internal Data Matrix

| Data Element | Leaves Server? | Details |
| --- | --- | --- |
| Package / Software Names | **NO** | Never included in NVD, CISA, OSV, Ubuntu, Debian, RedHat, GHSA, MSRC, or EPSS requests. |
| Installed Versions | **NO** | Evaluated locally only. |
| Hostnames / Asset IPs | **NO** | Never sent to CVE feeds or WhatsApp alerts. |
| Full Inventory Lists | **NO** | Never sent to external APIs, AI services, or WhatsApp. |
| API Keys (`NVD_API_KEY`, `GITHUB_ADVISORY_TOKEN`) | **Header Only** | Sent only over TLS to their respective official APIs; scrubbed from logs via `RedactingFilter`. |
| WhatsApp Alerts (`WHATSAPP_MODE=live` only) | **Authorized Only** | Sends concise alert (Alert ID, CVE ID, Package Name, Severity, Confidence, Priority, Action) only to allowlisted recipients. |

