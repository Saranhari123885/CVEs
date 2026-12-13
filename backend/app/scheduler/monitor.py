"""Module D: Five-Minute Monitoring Scheduler with Recovery & Health Tracking."""

from datetime import datetime, timezone
import logging
import threading
from typing import Dict, Optional, Set
import uuid

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import select

from app.collectors.manager import run_all_collectors
from app.core.config import get_settings
from app.database.session import session_scope
from app.matching.engine import run_matching_engine
from app.models.system import SyncJob
from app.notifications.alert_service import process_alerts_and_notifications
from app.risk.engine import run_risk_prioritization
from app.services.realtime_notifications import (
    is_live_alert_delivery_allowed,
    realtime_broker,
    trigger_async_outbox_worker,
)


logger = logging.getLogger(__name__)

_scheduler: Optional[BackgroundScheduler] = None
_cycle_lock = threading.Lock()


def execute_monitoring_cycle(trigger_type: str = "SCHEDULED", force_collectors: bool = False) -> Dict[str, object]:
    """Execute one full incremental sync -> match -> risk -> alert cycle."""
    if not _cycle_lock.acquire(blocking=False):
        logger.info("Skipping overlapping %s monitoring cycle while another cycle is running.", trigger_type)
        return {"status": "SKIPPED", "reason": "Monitoring cycle already in progress."}
    job_uid = f"SYNC-{uuid.uuid4().hex[:10].upper()}"
    try:
        with session_scope() as db:
            # Recover stale RUNNING jobs left behind after an unexpected crash/restart
            stale_jobs = db.scalars(select(SyncJob).where(SyncJob.status == "RUNNING")).all()
            for sj in stale_jobs:
                sj.status = "FAILED"
                sj.error_summary = "Marked failed during startup/cycle recovery after interruption."
                sj.finished_at = datetime.now(timezone.utc)

            job = SyncJob(
                job_uid=job_uid,
                trigger_type=trigger_type,
                source_name="ALL",
                status="RUNNING",
            )
            db.add(job)
            db.flush()

            try:
                changed_cves: Set[str] = set()
                collector_res = run_all_collectors(
                    db,
                    force=force_collectors or trigger_type == "MANUAL",
                    out_changed_cves=changed_cves,
                )
                cves_fetched = sum(
                    v.get("cves_processed", 0) for v in collector_res.values() if isinstance(v, dict)
                )
                errors = {
                    k: v.get("error")
                    for k, v in collector_res.items()
                    if isinstance(v, dict) and v.get("status") in ("ERROR", "DEGRADED")
                }

                if changed_cves:
                    match_stats = run_matching_engine(db, cve_ids=sorted(changed_cves))
                    risk_count = run_risk_prioritization(db)
                    alert_stats = process_alerts_and_notifications(db, async_outbox=True)
                elif force_collectors:
                    match_stats = run_matching_engine(db)
                    risk_count = run_risk_prioritization(db)
                    alert_stats = process_alerts_and_notifications(db, async_outbox=True)
                else:
                    match_stats = {"evaluated_pairs": 0, "created": 0, "updated": 0}
                    risk_count = 0
                    alert_stats = {
                        "alerts_created": 0,
                        "alerts_deduped": 0,
                        "notifications_sent": 0,
                        "notifications_failed": 0,
                        "outbox_events_created": 0,
                    }

                job.cves_fetched = cves_fetched
                job.matches_evaluated = match_stats["evaluated_pairs"]
                job.alerts_generated = alert_stats["alerts_created"]
                job.notifications_sent = alert_stats["notifications_sent"]
                job.details_json = {
                    "collectors": collector_res,
                    "changed_cves_count": len(changed_cves),
                    "matching": match_stats,
                    "risk_assessments_updated": risk_count,
                    "alerts": alert_stats,
                }
                active_collector_count = sum(
                    1
                    for v in collector_res.values()
                    if isinstance(v, dict) and v.get("status") != "SKIPPED_NOT_DUE"
                )
                if errors and active_collector_count > 0 and len(errors) == active_collector_count and all(
                    collector_res[k].get("status") == "ERROR" for k in errors
                ):
                    job.status = "FAILED"
                    job.error_summary = "; ".join(f"{k}: {v}" for k, v in errors.items())
                elif errors:
                    job.status = "PARTIAL"
                    job.error_summary = "; ".join(f"{k}: {v}" for k, v in errors.items())
                else:
                    job.status = "COMPLETED"
                job.finished_at = datetime.now(timezone.utc)

                result = {
                    "job_uid": job_uid,
                    "status": job.status,
                    "cves_fetched": cves_fetched,
                    "matching": match_stats,
                    "risk_assessments": risk_count,
                    "alerts": alert_stats,
                }
            except Exception as exc:
                logger.exception("Monitoring cycle %s failed", job_uid)
                job.status = "FAILED"
                job.error_summary = str(exc)
                job.finished_at = datetime.now(timezone.utc)
                return {"job_uid": job_uid, "status": "FAILED", "error": str(exc)}

        # Transaction is now committed: dispatch background notifications ONLY when application is running live.
        if is_live_alert_delivery_allowed():
            trigger_async_outbox_worker()
        else:
            logger.info("Monitoring cycle %s stored data only; skipping external alerts while app is not live.", job_uid)
        realtime_broker.publish("sync.completed", result)
        return result
    finally:
        _cycle_lock.release()


def start_scheduler() -> None:
    global _scheduler
    settings = get_settings()
    if not settings.SCHEDULER_ENABLED:
        logger.info("Background scheduler is disabled by configuration.")
        return
    if _scheduler is not None and _scheduler.running:
        return

    _scheduler = BackgroundScheduler(timezone="UTC")
    _scheduler.add_job(
        execute_monitoring_cycle,
        trigger="interval",
        minutes=settings.MONITOR_INTERVAL_MINUTES,
        id="five_minute_cve_monitor",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        kwargs={"trigger_type": "SCHEDULED"},
    )
    _scheduler.start()
    logger.info(
        "Started 5-minute CVE monitoring scheduler (interval=%dm).",
        settings.MONITOR_INTERVAL_MINUTES,
    )


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None


def get_scheduler_status() -> dict:
    settings = get_settings()
    scheduler = _scheduler
    running = bool(scheduler and scheduler.running)
    next_run = None
    if running and scheduler is not None:
        job = scheduler.get_job("five_minute_cve_monitor")
        if job and job.next_run_time:
            next_run = job.next_run_time.isoformat()
    return {
        "enabled": settings.SCHEDULER_ENABLED,
        "running": running,
        "interval_minutes": settings.MONITOR_INTERVAL_MINUTES,
        "next_run_utc": next_run,
    }

