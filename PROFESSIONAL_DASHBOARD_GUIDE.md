# Professional Enterprise Dashboard Guide — TechStack CVE Watch

TechStack CVE Watch has been upgraded into a 10-section enterprise SecOps & vulnerability monitoring interface supporting **Dark SOC** and **Light Enterprise** themes, responsive mobile/tablet drawers, and **Real-Time Server-Sent Events (SSE)** updates.

---

## Navigation Modules

| Section | Purpose | Key Capabilities |
|---|---|---|
| **1. Overview** | Executive SecOps summary | Real-DB KPI cards, Severity & CVSS distribution charts, Open vs Resolved alert ratio, Detection trend bars, Top affected technologies, Category breakdown, and Manual Scan trigger. |
| **2. Technology Inventory** | Package inventory & quality | Search, Category/Version filters, column sorting, pagination, CSV export, Upload/Import, `related_cve_count`, `matching_status`, and Package Detail drawer (`UNKNOWN` shown explicitly when versions are missing). |
| **3. CVE Intelligence** | Collected CVE feed repository | Search + Severity, Source (`NVD`, `CISA_KEV`, `GITHUB`, `OSV`), and KEV filters + CVE Detail drawer (CVSS vector, affected products/version ranges, references). |
| **4. Vulnerability Findings** | Reproducible match evidence | Classification tabs (`All`, `Confirmed`, `Potential`, `Related`, `Not Affected`, `Unknown`, `CISA KEV`), priority filter, CSV export, and Evidence Inspector. |
| **5. Alert Management** | Alert lifecycle & channels | Search/priority/status filters, Finding Ref (`FND-...`), Telegram & Browser Push status badges, Recipient/Retry counts, Investigation workflow, and manual channel resends. |
| **6. Notifications** | Multi-channel alert hub | 5 tabs: **1. Telegram Bot**, **2. Browser Push Notifications**, **3. Policies & Preferences**, **4. Real-Time Outbox & History**, **5. WhatsApp Cloud API**. |
| **7. User Management** | Role-Based Access Control | Create users, assign roles (`Administrator`, `Security Analyst`, `Read-only Auditor`), activate/deactivate accounts (self-deactivation & self-elevation blocked). |
| **8. Audit Logs** | Security audit trail | Tracks logins, user/role updates, inventory imports, CVE syncs, alert investigations, Telegram/Push test & alert sends, retries, and policy changes. |
| **9. System Health** | Live platform diagnostics | Real probes for Backend, Database (`SELECT 1`), 5-Min Scheduler, Outbox Queue, Telegram Bot (`@CVE_tech_bot`), Browser Push (VAPID), Sync Jobs, Data Sources, and PDF/XLSX/CSV Reports. |
| **10. Settings** | Runtime & OS configuration | Verified OS profiles, WhatsApp/Telegram/Push readiness diagnostics, risk thresholds, and application settings. |

---

## Theme & Real-Time Indicators

- **Light / Dark Toggle**: Topbar sun/moon icon switches themes immediately and saves preference in `localStorage`.
- **Real-Time SSE Badge**: Shows `Real-Time SSE Live` when connected to `/api/v1/realtime/events`. New alerts increment the unread badge on **5. Alert Management** and auto-refresh dashboard views without reloading the page.

