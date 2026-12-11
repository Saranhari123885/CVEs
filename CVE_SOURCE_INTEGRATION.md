# CVE Source Integration Documentation

TechStack CVE Watch integrates **9 official public vulnerability intelligence sources**, all operating in **privacy-first pull-only mode**.

| Source ID | Source Name | Endpoint / Feed | Sync Cadence | Caching / Rate-Limit Controls |
| --- | --- | --- | --- | --- |
| `CISA_KEV` | CISA Known Exploited Vulnerabilities | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 60 min | `ETag` & `Last-Modified` conditional GET |
| `NVD` | NIST National Vulnerability Database v2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` | 15 min | Incremental `lastModStartDate`, pagination, optional `NVD_API_KEY`, `429 Retry-After` |
| `UBUNTU_USN` | Ubuntu Security Notices & CVE API | `https://ubuntu.com/security/cves.json` | 30 min | `ETag` & `Last-Modified` conditional GET |
| `OSV` | OSV.dev Public Bulk Ecosystem Feeds | `https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip` | 30 min | Conditional GET (`ETag`/`Last-Modified`), 60MB guard, ZIP integrity check, local-only parsing |
| `DEBIAN_TRACKER` | Debian Security Tracker | `https://security-tracker.debian.org/tracker/data/json` | 360 min | Conditional GET (`ETag`/`Last-Modified`), local-only indexing |
| `REDHAT_RHSA` | Red Hat Security Data API | `https://access.redhat.com/hydra/rest/securitydata/cve.json` | 60 min | Incremental `after` date + `ETag` |
| `GITHUB_GHSA` | GitHub Security Advisories (Reviewed) | `https://api.github.com/advisories` | 30 min | `ETag`, optional `GITHUB_ADVISORY_TOKEN` |
| `MSRC` | Microsoft Security Response Center CVRF | `https://api.msrc.microsoft.com/cvrf/v3.0/updates` | 360 min | Conditional GET + latest monthly CVRF JSON |
| `FIRST_EPSS` | FIRST EPSS Exploitation Probability | `https://api.first.org/data/v1/epss?order=!epss&limit=1000` | 360 min | Generic bulk public pull (no local CVE IDs sent) |

## Resilience & Error Handling
- All collectors inherit `BaseCollector.request_with_retry` (`HTTP_TIMEOUT_SECONDS`, `HTTP_MAX_RETRIES`, exponential backoff `1s -> 2s -> 4s`, `429 Retry-After` wait).
- Every sync run updates `vulnerability_sources` with `last_attempted_sync`, `last_successful_sync`, `consecutive_failures`, `last_error`, `etag`, `last_modified_header`, and `records_collected`.
- The 5-minute APScheduler job evaluates local matches on every cycle while skipping external sources that are not yet due (`SKIPPED_NOT_DUE`).

