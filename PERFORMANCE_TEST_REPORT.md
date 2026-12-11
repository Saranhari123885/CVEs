# PERFORMANCE TEST REPORT — TechStack CVE Watch

## 1. Test Environment & Dataset
- **Host:** Windows 11, Python 3.12.10, SQLite (`backend/cvewatch.db`, WAL mode, `296,251,392` bytes).
- **Dataset Size:** `7,042` technologies, `4,156` CVEs, `25,535` matches, `2,296` alerts, `348` outbox events, `223` deliveries, `79` audit logs.
- **Database Index Additions:** Alembic migration `66ffc6048721` (13 table indexes) + `119677f5a94d` (3 composite matching/risk indexes: `ix_match_class_created`, `ix_match_tech_class`, `ix_risk_score_match`).

## 2. Query Plan & Before-vs-After Endpoint Latency Measurements (`independent_profile.py` & `perf_probe.py`)
| Endpoint / Query | Before Optimization | After Optimization | Notes / Query Plan |
|---|---|---|---|
| `GET /api/v1/matches?page=1&page_size=50` (5-run avg) | `266.28 ms` (`min 253.81 ms`, `max 280.61 ms`) | **`32.89 ms`** (`min 32.26 ms`, `max 34.28 ms`) | **8.1x faster (-87.6%)** via late row ID lookup + column projection |
| `GET /api/v1/dashboard/overview` (5-run avg) | `391.06 ms` (`min 338.35 ms`, `max 466.23 ms`, `35` SQL queries) | **`153.20 ms`** (`min 150.12 ms`, `max 156.59 ms`, `19` SQL queries) | **2.55x faster (-60.8%)**; `new_findings_today` `50.42 ms -> 0.64 ms` via `ix_match_class_created` |
| `GET /health` (10 iters) | `5.37 ms` (p95 `8.56 ms`) | unchanged | Security headers verified |
| `GET /api/v1/system/health` (5 iters) | `17.00 ms` (p95 `9.96 ms`) | unchanged | DB `HEALTHY` (`sqlite`) |
| `GET /api/v1/alerts?page=1&page_size=50` (5 iters) | `16.55 ms` (p95 `13.09 ms`) | unchanged | Uses `ix_alerts_created_at` (`2,296` total) |
| `GET /api/v1/inventory/technologies?page=1&page_size=50` (5 iters) | `20.31 ms` (p95 `16.80 ms`) | unchanged | Uses `ix_technologies_active_in_latest_import` (`7,042` total) |
| `GET /api/v1/cves?page=1&page_size=50` (5 iters) | `58.44 ms` (p95 `37.30 ms`) | unchanged | `4,156` CVEs |
| `GET /api/v1/realtime/events?once=true` | N/A | N/A | HTTP 200 SSE stream, `x-accel-buffering: no` |

## 3. Observations
- Late row lookup (`TechnologyCVEMatch.id` page fetch followed by column projection for 50 rows) and single-pass `CASE WHEN` SQL aggregations reduced API latency by 87.6% (`/matches`) and 60.8% (`/dashboard/overview`) without altering any returned fields or deleting any data.
- SSE refresh bursts in `App.tsx` are debounced (`1.5s`) to prevent overview re-aggregation storms during bulk alert creation.
