"""Collector Orchestration Manager with per-source sync cadences, checkpoints, and health tracking."""

from datetime import datetime, timedelta, timezone
import logging
from typing import Dict, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import BaseCollector, CollectorResult, upsert_normalized_cve_with_outcome
from app.collectors.cisa_kev import CISAKEVCollector
from app.collectors.debian_ubuntu import DebianSecurityCollector, UbuntuSecurityCollector
from app.collectors.epss import EPSSCollector
from app.collectors.msrc import MSRCCollector
from app.collectors.nvd import NVDCollector
from app.collectors.osv import OSVCollector
from app.collectors.redhat_ghsa import GitHubAdvisoryCollector, RedHatCollector
from app.models.cve import VulnerabilitySource


logger = logging.getLogger(__name__)

# Respect each source's update cadence and API rate limits
DEFAULT_SOURCE_INTERVALS: Dict[str, int] = {
    "NVD": 15,
    "CISA_KEV": 60,
    "UBUNTU_USN": 30,
    "OSV": 30,
    "DEBIAN_TRACKER": 360,
    "REDHAT_RHSA": 60,
    "GITHUB_GHSA": 30,
    "MSRC": 360,
    "FIRST_EPSS": 360,
}


def build_collectors() -> List[BaseCollector]:
    return [
        CISAKEVCollector(),
        NVDCollector(),
        UbuntuSecurityCollector(),
        OSVCollector(),
        DebianSecurityCollector(),
        RedHatCollector(),
        GitHubAdvisoryCollector(),
        MSRCCollector(),
        EPSSCollector(),
    ]


def ensure_sources_seeded(db: Session) -> List[VulnerabilitySource]:
    existing = {s.name: s for s in db.scalars(select(VulnerabilitySource)).all()}
    for col in build_collectors():
        interval = DEFAULT_SOURCE_INTERVALS.get(col.source_name, 30)
        if col.source_name not in existing:
            src = VulnerabilitySource(
                name=col.source_name,
                display_name=col.display_name,
                base_url=col.base_url,
                enabled=True,
                sync_interval_minutes=interval,
                status="IDLE",
            )
            db.add(src)
            existing[col.source_name] = src
        elif existing[col.source_name].sync_interval_minutes == 30 and interval != 30:
            existing[col.source_name].sync_interval_minutes = interval
    db.flush()
    return list(existing.values())


def run_all_collectors(
    db: Session,
    only_sources: Optional[List[str]] = None,
    collectors_override: Optional[List[BaseCollector]] = None,
    force: bool = False,
    out_changed_cves: Optional[Set[str]] = None,
) -> Dict[str, dict]:
    """Run enabled collectors that are due (or forced), persisting batches and checkpoints immediately."""
    ensure_sources_seeded(db)
    collectors = collectors_override if collectors_override is not None else build_collectors()
    results_summary: Dict[str, dict] = {}

    for col in collectors:
        if only_sources and col.source_name not in only_sources:
            continue
        source = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == col.source_name))
        if source is None or not source.enabled:
            continue

        now = datetime.now(timezone.utc)
        # Skip sources not yet due during routine 5-minute ticks (unless forced, overridden, or actively backfilling)
        in_backfill = source.backfill_status in ("IN_PROGRESS", "PARTIAL")
        if not force and collectors_override is None and not in_backfill and source.last_successful_sync is not None:
            last_sync = source.last_successful_sync
            if last_sync.tzinfo is None:
                last_sync = last_sync.replace(tzinfo=timezone.utc)
            next_due = last_sync + timedelta(minutes=max(1, source.sync_interval_minutes))
            source.next_sync_at = next_due
            if now < next_due:
                results_summary[col.source_name] = {
                    "status": "SKIPPED_NOT_DUE",
                    "next_due_utc": next_due.isoformat(),
                    "cves_processed": 0,
                }
                continue

        source.status = "SYNCING"
        source.last_attempted_sync = now
        db.commit()

        run_metrics = {
            "retrieved": 0,
            "inserted": 0,
            "updated": 0,
            "deduped": 0,
            "skipped": 0,
            "failed": 0,
        }
        already_persisted_batches = False

        def _persist_batch(
            batch: CollectorResult,
            _col: BaseCollector = col,
            _source: VulnerabilitySource = source,
            _metrics: Dict[str, int] = run_metrics,
        ) -> None:
            nonlocal already_persisted_batches
            already_persisted_batches = True
            src_row = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == _col.source_name)) or _source
            assert src_row is not None
            for norm_cve in batch.cves:
                _metrics["retrieved"] += 1
                try:
                    cve_row, outcome = upsert_normalized_cve_with_outcome(db, norm_cve)
                    if outcome == "INSERTED":
                        _metrics["inserted"] += 1
                        if out_changed_cves is not None:
                            out_changed_cves.add(cve_row.cve_id)
                    elif outcome == "UPDATED":
                        _metrics["updated"] += 1
                        if out_changed_cves is not None:
                            out_changed_cves.add(cve_row.cve_id)
                    else:
                        _metrics["deduped"] += 1
                except Exception as item_exc:
                    logger.warning("[%s] Failed saving CVE %s: %s", _col.source_name, norm_cve.cve_id, item_exc)
                    _metrics["failed"] += 1
            _metrics["skipped"] += batch.skipped_count
            _metrics["failed"] += batch.failed_count

            if batch.new_etag:
                src_row.etag = batch.new_etag
            if batch.new_last_modified:
                src_row.last_modified_header = batch.new_last_modified
            if batch.new_cursor is not None:
                src_row.last_cursor = batch.new_cursor
            if batch.total_reported is not None:
                src_row.total_reported = batch.total_reported
            if batch.backfill_status is not None:
                src_row.backfill_status = batch.backfill_status
            if batch.backfill_cursor is not None:
                src_row.backfill_cursor = batch.backfill_cursor
            if batch.backfill_processed is not None:
                src_row.backfill_processed = batch.backfill_processed
            if batch.backfill_total is not None:
                src_row.backfill_total = batch.backfill_total
            src_row.pagination_completed = batch.pagination_completed
            db.commit()

        try:
            res: CollectorResult = col.collect_batches(db, source, batch_cb=_persist_batch)
            source = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == col.source_name)) or source

            # Support custom test collectors whose collect() returned cves without calling batch_cb explicitly
            if res.cves and not already_persisted_batches:
                _persist_batch(res)

            finished_at = datetime.now(timezone.utc)
            next_due = finished_at + timedelta(minutes=max(1, source.sync_interval_minutes))
            source.next_sync_at = next_due
            source.retrieved_count += run_metrics["retrieved"]
            source.inserted_count += run_metrics["inserted"]
            source.updated_count += run_metrics["updated"]
            source.duplicate_count += run_metrics["deduped"]
            source.skipped_count += run_metrics["skipped"] + (0 if already_persisted_batches else res.skipped_count)
            source.failed_count += run_metrics["failed"] + (0 if already_persisted_batches else res.failed_count)
            source.records_collected += run_metrics["inserted"] + run_metrics["updated"] + run_metrics["deduped"]
            if res.total_reported is not None:
                source.total_reported = res.total_reported
            if res.backfill_status is not None:
                source.backfill_status = res.backfill_status
            if res.backfill_cursor is not None:
                source.backfill_cursor = res.backfill_cursor
            if res.backfill_processed is not None:
                source.backfill_processed = res.backfill_processed
            if res.backfill_total is not None:
                source.backfill_total = res.backfill_total
            source.pagination_completed = res.pagination_completed

            if res.new_etag:
                source.etag = res.new_etag
            if res.new_last_modified:
                source.last_modified_header = res.new_last_modified
            if res.new_cursor is not None:
                source.last_cursor = res.new_cursor

            if res.status in ("HEALTHY", "NOT_MODIFIED"):
                source.status = "HEALTHY"
                source.last_successful_sync = finished_at
                source.consecutive_failures = 0
                source.last_error = None
                results_summary[col.source_name] = {
                    "status": res.status,
                    "cves_processed": run_metrics["retrieved"],
                    "inserted": run_metrics["inserted"],
                    "updated": run_metrics["updated"],
                    "deduped": run_metrics["deduped"],
                    "skipped": run_metrics["skipped"],
                    "failed": run_metrics["failed"],
                    "pagination_completed": res.pagination_completed,
                    "backfill_status": source.backfill_status,
                }
            elif res.status == "DEGRADED":
                source.status = "DEGRADED"
                source.consecutive_failures += 1
                source.last_error = res.error_message
                results_summary[col.source_name] = {
                    "status": "DEGRADED",
                    "error": res.error_message,
                    "cves_processed": run_metrics["retrieved"],
                    "inserted": run_metrics["inserted"],
                    "updated": run_metrics["updated"],
                    "deduped": run_metrics["deduped"],
                    "pagination_completed": res.pagination_completed,
                    "backfill_status": source.backfill_status,
                }
            else:
                source.status = "ERROR"
                source.consecutive_failures += 1
                source.last_error = res.error_message
                results_summary[col.source_name] = {
                    "status": "ERROR",
                    "error": res.error_message,
                    "cves_processed": run_metrics["retrieved"],
                }
        except Exception as exc:
            logger.exception("Collector %s failed unexpectedly", col.source_name)
            db.rollback()
            source = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == col.source_name)) or source
            source.status = "DEGRADED" if run_metrics["retrieved"] > 0 else "ERROR"
            source.consecutive_failures += 1
            source.last_error = str(exc)[:500]
            source.pagination_completed = False
            results_summary[col.source_name] = {
                "status": source.status,
                "error": str(exc)[:500],
                "cves_processed": run_metrics["retrieved"],
            }
        db.commit()

    return results_summary

