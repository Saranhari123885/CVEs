# Architecture — TechStack CVE Watch

TechStack CVE Watch is a standalone organizational vulnerability intelligence and early-warning platform with zero dependency on external vulnerability scanners (Wazuh, Tenable, Qualys).

## System Components

1. **Inventory Ingestion & Classification (`app/services/inventory_importer.py`, `classifier.py`)**
   - Supports `.txt`, `.csv`, `.xlsx`, and `.json`.
   - Preserves `original_name`, skips blank/comment lines, deduplicates entries, and computes SHA-256 import hashes + diffs.
   - Extracts embedded version strings only when explicitly present in the entry name (`EMBEDDED_IN_NAME`), keeping unversioned entries strictly as `UNKNOWN`.
   - Separates shared libraries (`is_library=True`, `package_role=LIBRARY`) from standalone applications.
   - Detects Linux/Windows OS clues strictly as `UNVERIFIED_CLUE` unless confirmed via host collection (`VERIFIED_HOST`).

2. **CVE Intelligence Collectors (`app/collectors/`)**
   - **NVD API v2.0** (`lastModStartDate`/`lastModEndDate` incremental sync + pagination)
   - **CISA KEV** (ETag / Last-Modified conditional polling)
   - **OSV.dev** (Batch query across Ubuntu, Debian, PyPI, npm, etc.)
   - **Ubuntu Security Notices / CVE Tracker** (`ubuntu.com/security/cves.json`)
   - **Debian Security Tracker** (Conditional GET JSON indexed against active inventory)
   - **Red Hat Security Data API** & **GitHub Security Advisories**
   - **FIRST EPSS** (Exploitation probability enrichment)

3. **5-Minute Monitoring Scheduler (`app/scheduler/monitor.py`)**
   - Uses APScheduler (`interval=5m` configurable) to run incremental collection -> matching -> risk scoring -> alert dispatch.
   - Recovers stale `RUNNING` jobs left behind after a crash or restart.

4. **Matching & Evidence Engine (`app/matching/engine.py`, `version_eval.py`)**
   - Matches via PURL, CPE, Exact Package, Normalized Package, Distro Binary->Source Mapping, Vendor/Product, and Aliases.
   - Evaluates dpkg epoch/upstream/revision versions and prevents false positives caused by Linux distribution security backports.
   - Outputs `CONFIRMED_AFFECTED`, `POTENTIAL_MATCH`, `RELATED_MATCH`, `NOT_AFFECTED`, or `UNKNOWN` with reproducible JSON evidence.

5. **Explainable Risk Prioritization (`app/risk/engine.py`)**
   - Assigns `P1` (Critical), `P2` (High), `P3` (Medium), `P4` (Low), or `Informational` with human-readable rationale.
   - Never fabricates asset criticality or network exposure when `UNKNOWN`.

6. **WhatsApp Cloud API Notification Engine (`app/notifications/`)**
   - Uses official Meta WhatsApp Business Platform Cloud API (`WHATSAPP_MODE=live`) or safe local `mock` mode.
   - Deduplicates alerts using stable SHA-256 state fingerprints and re-alerts only on meaningful escalation (e.g. `POTENTIAL_MATCH` -> `CONFIRMED_AFFECTED`, new KEV status, priority increase) or retry of failed deliveries.

7. **Web Dashboard & RBAC API (`frontend/` + `app/api/`)**
   - React + TypeScript enterprise dashboard served behind Nginx reverse proxy.
   - JWT authentication, Argon2 password hashing, RBAC (`Administrator`, `Security Analyst`, `Read-only Auditor`), rate limiting, and immutable audit logs.

