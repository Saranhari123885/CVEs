# TechStack CVE Watch — Known Limitations & Scope Boundaries

1. **Five-Minute Polling Discovery Latency**:
   - The `BackgroundScheduler` checks external CVE sources every **5 minutes** (`MONITOR_INTERVAL_MINUTES=5`). Real-time event-driven dispatch (Transactional Outbox + SSE) triggers **immediately after** a scan detects and commits a new or escalated finding, rather than discovering CVEs continuously sub-second.
2. **Inventory Without Installed Versions (`UNKNOWN`)**:
   - Approximately 7,000+ imported packages may contain `UNKNOWN` installed versions unless host collection (`scripts/collect_linux_inventory.sh` / `collect_windows_inventory.ps1`) supplies exact versions & OS metadata.
   - To avoid false positives, versionless matches remain `POTENTIAL_MATCH` until an analyst verifies the installed version (`VERIFY_VERSION`).
3. **Single-Process In-Memory Scheduler & Rate Limiters**:
   - `APScheduler` and in-memory IP rate-limit deques (`_rate_buckets`, `_login_rate_buckets`) live inside the backend process.
   - Multi-container deployments must run `--workers 1` per container and enable `SCHEDULER_ENABLED=true` on **only one** worker instance.
4. **Outbound Email Not Configured (`SMTP_ENABLED=false`)**:
   - Option B setup links and forgot-password flows generate secure single-use hashed tokens, explicitly returning `email_dispatched: false` so administrators hand off tokens securely out-of-band until SMTP is added.
5. **WhatsApp Live Mode Gated (`WHATSAPP_MODE=mock`)**:
   - Meta Cloud API templates, credentials, and public HTTPS webhook endpoints must be configured in `.env` before live phone alerts can send.
6. **Live Browser Push Display & Offline Dependency Audits**:
   - In the local audit environment, `chrome_devtools` MCP could not connect to host Chrome (`DevToolsActivePort` missing), and `npm audit` could not query `registry.npmjs.org` offline (`ENOTFOUND`). Both require quick live execution by the operator on a connected host.
7. **Telegram & Push Data Sharing**:
   - External alert services receive minimal public CVE + package summaries (`cve_id`, `package_name`, `cvss`, classification, dashboard URL). Keep private inventory, IPs, and hostnames disabled in external channels per organizational policy.

