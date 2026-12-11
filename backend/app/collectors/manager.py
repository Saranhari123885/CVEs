"""Collector Orchestration Manager with per-source sync cadences and health tracking."""

from datetime import datetime, timedelta, timezone
import logging
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import BaseCollector, CollectorResult, upsert_normalized_cve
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
) -> Dict[str, dict]:
    """Run enabled collectors that are due (or forced) and update source health metadata."""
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
        # Skip sources not yet due during routine 5-minute ticks (unless forced or overridden in test)
        if not force and collectors_override is None and source.last_successful_sync is not None:
            last_sync = source.last_successful_sync
            if last_sync.tzinfo is None:
                last_sync = last_sync.replace(tzinfo=timezone.utc)
            next_due = last_sync + timedelta(minutes=max(1, source.sync_interval_minutes))
            if now < next_due:
                results_summary[col.source_name] = {
                    "status": "SKIPPED_NOT_DUE",
                    "next_due_utc": next_due.isoformat(),
                    "cves_processed": 0,
                }
                continue

        source.status = "SYNCING"
        source.last_attempted_sync = now
        db.flush()

        try:
            res: CollectorResult = col.collect(db, source)
            if res.status in ("HEALTHY", "NOT_MODIFIED"):
                upserted = 0
                for norm_cve in res.cves:
                    upsert_normalized_cve(db, norm_cve)
                    upserted += 1
                source.status = "HEALTHY"
                source.last_successful_sync = datetime.now(timezone.utc)
                source.consecutive_failures = 0
                source.last_error = None
                if res.new_etag:
                    source.etag = res.new_etag
                if res.new_last_modified:
                    source.last_modified_header = res.new_last_modified
                if res.new_cursor:
                    source.last_cursor = res.new_cursor
                source.records_collected += upserted
                results_summary[col.source_name] = {
                    "status": res.status,
                    "cves_processed": upserted,
                }
            else:
                source.status = "ERROR"
                source.consecutive_failures += 1
                source.last_error = res.error_message
                results_summary[col.source_name] = {
                    "status": "ERROR",
                    "error": res.error_message,
                }
        except Exception as exc:
            logger.exception("Collector %s failed unexpectedly", col.source_name)
            db.rollback()
            source = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == col.source_name)) or source
            source.status = "ERROR"
            source.consecutive_failures += 1
            source.last_error = str(exc)[:500]
            results_summary[col.source_name] = {
                "status": "ERROR",
                "error": str(exc)[:500],
            }
        db.commit()

    return results_summary
