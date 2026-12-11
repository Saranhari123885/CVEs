# BUGS AND FIXES REPORT — TechStack CVE Watch

## Summary of Code & Operational Bugs Fixed
1. **Stale `payload` NameError in `operations.py`**: Removed unintended duplicated check lines inside `dispatch_existing_alert_whatsapp` and `get_alert_detail` (kept solely in `investigate_alert`). Verified via AST undefined-name scan (`0` errors) and `test_rbac_hierarchy_and_granular_permission_regressions`.
2. **Broken Report Export Endpoints (`SystemHealthPage.tsx`)**: Fixed `/reports/${r.id}.pdf|.xlsx|.csv` (404) -> `/reports/download?report_type=${r.id}&fmt=...` and `r.name` -> `r.label`.
3. **Undefined Field `inv.actor_username` (`AlertsWorkflowPage.tsx`)**: Fixed to `inv.analyst_username` matching `GET /api/v1/alerts/{alert_uid}`.
4. **Missing `failed_login_attempts` in `_serialize_user()` (`users.py`)**: Exposed non-sensitive attempt counter expected by `UsersPage.tsx`.
5. **Missing CSS Utility Classes (`index.css`)**: Added `.metrics-grid`, `.metric-card`, `.metric-value`, `--ok`, `--high`, `--medium`, and `.badge-informational`.
6. **Stale Search Pagination Closure (`InventoryPage.tsx`, `FindingsPage.tsx`, `UsersPage.tsx`)**: Avoided `setPage(1); load();` double/stale requests by triggering `load()` only when `page === 1` else updating `page` to `1`.
7. **Inventory File Input Re-upload Reset (`InventoryPage.tsx`)**: Cleared `e.target.value = ''` in `finally` so the same filename can be re-uploaded.
8. **SSE Expired Cookie Loop & Event Burst (`App.tsx`)**: Added exponential backoff reconnect with `tryRefreshSession()` and 1.5s debounced `refreshTick` scheduling.
9. **`downloadCsv` Session Expiry Handling (`client.ts`)**: Added `401 -> tryRefreshSession()` retry & session expiry callback.
10. **dpkg Version Letter vs Punctuation Precedence (`version_eval.py`)**: Fixed `_split_alnum_segments` so letters sort before punctuation (`1.0a < 1.0.1`).
11. **`STALE` Version Clearing Guard (`version_eval.py`)**: Prevented `STALE`/`INVALID`/`IMPORTED_NAME_ONLY` records from resolving as `NOT_AFFECTED`.
12. **RedHat Package Name Split & GHSA `MODERATE` Severity (`redhat_ghsa.py`)**: Preserved hyphenated RPM package names (`openssl-libs`) and mapped GHSA `MODERATE` -> `MEDIUM`.
13. **Collector Rollback & `Retry-After` Parsing (`collectors/base.py`, `manager.py`)**: Handled HTTP-date `Retry-After` safely, stopped retrying non-retryable 4xx, and rolled back failed collector transactions before recording `ERROR`.
14. **OS Asset Overwrite (`os_identifier.py`)**: Prevented `"UNKNOWN"` defaults from overwriting previously classified `Asset.criticality` / `exposure`.
15. **Missing Database Indexes (`alembic/versions/66ffc6048721_add_performance_indexes.py`)**: Added 13 safe indexes for inventory, alerts, matches, sync jobs, push subscriptions, and audit logs.
