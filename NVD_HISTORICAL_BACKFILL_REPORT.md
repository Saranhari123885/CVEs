# NVD Historical Backfill Report

**Project:** TechStack CVE Watch  
**Collector Upgraded:** `backend/app/collectors/nvd.py` (`NVDCollector`) & `backend/app/collectors/base.py`

---

## 1. Pre-Backfill vs Post-Backfill NVD Cursor & Collector Hardening

- **Pre-Backfill Checkpoint (`vulnerability_sources` row 2):**
  `backfill_status = 'IN_PROGRESS'`, `backfill_cursor = '{"ws": "2024-01-01T00:00:00+00:00", "we": "2024-04-29T00:00:00+00:00", "idx": 2000}'`, `backfill_total = 12,414` (`NVD_API_KEY` not configured; unauthenticated NVD API 2.0 rate limit = 5 requests / 30s -> `6.2s` pacing).
- **Collector Upgrades Applied:**
  1. Increased `NVDCollector.collect_batches()` `page_size` from `200` to **`2000`** (NVD API 2.0 documented maximum `resultsPerPage=2000`, reducing required paginated requests by 10x).
  2. Added `NVDCollector.collect_cve_ids(db, cve_ids)` with `6.2s` unauthenticated / `0.7s` keyed rate-limit pacing, retry/backoff via `request_with_retry()`, full raw payload capture (`raw_payload`), and idempotent deduplication.
  3. Updated `upsert_normalized_cve_with_outcome()` (`base.py`) so `cve.raw_payload` records authentic upstream payloads when missing or upgrading from a non-CVSS feed while ensuring `cve.raw_payload != item.raw_payload` before marking `UPDATED` (preventing false update churn on repeated runs) and never replacing `VERIFIED` metrics with `UNKNOWN`/`INFERRED`.

---

## 2. Synchronized Upstream Inventory & Checkpoints Executed

- **NVD Window 1 Historical Completion (`2024-01-01T00:00:00Z -> 2024-04-29T00:00:00Z`):**
  - Pages fetched (`resultsPerPage=2000`): `6` | CVEs retrieved: `10,414` | Inserted: `10,318` | Updated: `96` | Errors: `None`.
  - Persisted checkpoint after completion: `{"ws": "2024-04-29T00:00:00+00:00", "we": "2024-08-26T00:00:00+00:00", "idx": 0}` (`status=HEALTHY`, `backfill_status=IN_PROGRESS`).
- **Targeted Priority + Unscored KEV + Vector-Only + NVD-Inferred Lookups (`collect_cve_ids`):**
  - Pass 1 (remaining `UNKNOWN` + Target 5 + `10` vector-only + `33` historical `NVD INFERRED` + `1` MSRC unscored): requested `50`, found `50`, updated `43`, deduped `7`, errors `0`.
  - Pass 2 (`73` unscored `CISA_KEV` finding CVEs + `CVE-2026-58577`, `CVE-2026-132045`, `CVE-2026-119179`): requested `76`, found `76`, updated `75`, deduped `1`, errors `0`.

### Live NVD Metric Coverage by Version & Provenance (`source_name = 'NVD'`)

| CVSS Version | `provenance_status` | Metric Count |
|---|---|---:|
| `v2.0` | `VERIFIED` | 1,182 |
| `v3.0` | `VERIFIED` | 284 |
| `v3.1` | `INFERRED` | 10 |
| `v3.1` | `VERIFIED` | 19,218 |
| `v4.0` | `VERIFIED` | 207 |

---

## 3. NVD Window Totals (`2024-01-01 -> 2026-12-13`) & Remaining Gap

- Live NVD API 2.0 probe measured **`211,143` total CVEs** across the 10 120-day windows from `2024-01-01` to `2026-12-13` (`12,414 + 14,108 + 13,432 + 16,400 + 14,890 + 16,398 + 21,795 + 30,367 + 65,033 + 6,306`).
- **Remaining NVD Backfill Scope:** Window 1 (`2024-01-01..2024-04-29`, `12,414` CVEs) is complete and checkpointed at `2024-04-29 -> 2024-08-26 (idx=0)`; Windows 2–10 (`~198,729` unmatched historical CVEs across ~100 calls at `2,000`/page) remain in `IN_PROGRESS` for scheduled background advancement (configuring an `NVD_API_KEY` cuts `6.2s` pacing to `0.7s`).
- **`10` Residual `NVD INFERRED` Rows:** Live NVD API 2.0 returned `vulnStatus = 'Awaiting Analysis'` (`CVE-2026-147025`, `147062`, `147063`) or `'Received'` (`CVE-2026-80733`, `80742`, `80744`, `80785`, `80793`, `80808`, `80844`) with empty `metrics` on NVD; these `10` rows remain honestly `INFERRED` rather than falsely verified.
