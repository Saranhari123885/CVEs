"""Alerts, WhatsApp Delivery History, Investigation Workflow, Monitoring, Settings, and Audit Logs."""

from datetime import datetime, timezone
import hmac
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_user_permissions, require_permission
from app.collectors.cvss_utils import (
    CVSS_DISPLAY_POLICY_NAME,
    metric_from_orm,
    select_display_cvss,
    serialize_cvss_metrics_list,
    summarize_cvss_provenance,
)
from app.collectors.manager import ensure_sources_seeded
from app.core.config import get_settings
from app.database.session import get_db
from app.matching.engine import run_matching_engine
from app.models.alerts import Alert, AlertDelivery, InvestigationRecord, SecurityRecipient
from app.models.cve import CVE, VulnerabilitySource
from app.models.inventory import Technology
from app.models.matching import TechnologyCVEMatch
from app.models.system import ApplicationSetting, AuditLog, SyncJob, User
from app.models.telegram import NotificationDelivery
from app.notifications.alert_service import process_alerts_and_notifications
from app.notifications.whatsapp import (
    WhatsAppCloudClient,
    hash_phone_number,
    mask_identifier,
    mask_phone_number,
    sanitize_error_message,
    validate_whatsapp_e164,
    verify_webhook_signature,
)
from app.risk.engine import run_risk_prioritization
from app.scheduler.monitor import execute_monitoring_cycle, get_scheduler_status
from app.services.audit import record_audit_log


router = APIRouter(tags=["Alerts, Monitoring, Settings & Audit"])


class InvestigationRequest(BaseModel):
    action: str = Field(..., pattern="^(ACKNOWLEDGE|INVESTIGATE|VERIFY_VERSION|RESOLVE|REOPEN|COMMENT)$")
    notes: str = Field(..., min_length=2, max_length=2000)
    verified_version: Optional[str] = Field(default=None, max_length=128)
    verified_os: Optional[str] = Field(default=None, max_length=64)
    disposition: Optional[str] = Field(default=None, max_length=64)


class RecipientCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=128)
    role_title: str = Field(default="Security Analyst", max_length=128)
    whatsapp_number_e164: str = Field(..., min_length=8, max_length=24)
    min_priority: str = Field(default="P2", pattern="^(P1|P2|P3|P4)$")
    is_escalation_contact: bool = False

    @field_validator("whatsapp_number_e164")
    @classmethod
    def check_phone(cls, v: str) -> str:
        return validate_whatsapp_e164(v)


class RecipientUpdateRequest(BaseModel):
    is_allowlisted: Optional[bool] = None
    min_priority: Optional[str] = Field(default=None, pattern="^(P1|P2|P3|P4)$")
    is_escalation_contact: Optional[bool] = None


class MockTestRequest(BaseModel):
    simulate_failure: bool = False
    confirm_live: bool = False


class SourceToggleRequest(BaseModel):
    enabled: bool


class SettingUpdateRequest(BaseModel):
    value_json: dict
    description: Optional[str] = None


@router.get("/alerts")
def list_alerts(
    priority: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_permission("findings.view")),
    db: Session = Depends(get_db),
):
    from sqlalchemy import or_

    stmt = select(Alert)
    if priority:
        stmt = stmt.where(Alert.priority_level == priority)
    if status:
        stmt = stmt.where(Alert.status == status)
    if classification:
        stmt = stmt.where(Alert.match_classification == classification)
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(Alert.alert_uid.ilike(like), Alert.cve_id.ilike(like), Alert.technology_name.ilike(like))
        )
    if kev_only:
        stmt = stmt.where(Alert.is_kev == True)  # noqa: E712

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(Alert.priority_level, Alert.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    alert_ids = [a.id for a in rows]
    notif_by_alert = {}
    if alert_ids:
        delivs = db.scalars(
            select(NotificationDelivery).where(NotificationDelivery.alert_id.in_(alert_ids))
        ).all()
        for d in delivs:
            notif_by_alert.setdefault(d.alert_id, []).append(d)

    cve_ids = list({a.cve_id for a in rows if a.cve_id})
    cves_by_id = {}
    if cve_ids:
        for c_row in db.scalars(select(CVE).options(selectinload(CVE.cvss_metrics)).where(CVE.cve_id.in_(cve_ids))).all():
            cves_by_id[c_row.cve_id] = c_row

    items = []
    for a in rows:
        dlist = notif_by_alert.get(a.id, [])
        tg_list = [d for d in dlist if d.channel == "TELEGRAM"]
        push_list = [d for d in dlist if d.channel == "BROWSER_PUSH"]
        c_row = cves_by_id.get(a.cve_id)
        c_metrics = [metric_from_orm(m) for m in (c_row.cvss_metrics or [])] if c_row else []
        c_sel = select_display_cvss(c_metrics)
        summary_out = dict(a.summary_payload or {})
        if c_row is not None:
            summary_out.setdefault("cvss_version", c_row.cvss_version)
            if "cvss_details" not in summary_out and c_row.cvss_details_json:
                summary_out["cvss_details"] = c_row.cvss_details_json

        def _agg(lst):
            if not lst:
                return "NONE"
            sts = {x.status for x in lst}
            if "ACCEPTED" in sts:
                return "ACCEPTED"
            if "RETRY_PENDING" in sts:
                return "RETRY_PENDING"
            if "FAILED" in sts:
                return "FAILED"
            return lst[-1].status

        retry_sts = "RETRY_PENDING" if any(d.status == "RETRY_PENDING" for d in dlist) else ("RETRIED" if any(d.attempt_count > 1 for d in dlist) else "NONE")
        last_at = max((d.sent_at or d.created_at for d in dlist), default=None)
        rec_keys = {
            f"TG:{d.recipient_id}" if d.recipient_id else f"WP:{d.push_subscription_id}"
            for d in dlist
            if d.recipient_id or d.push_subscription_id
        }
        items.append(
            {
                "id": a.id,
                "alert_uid": a.alert_uid,
                "finding_ref": f"FND-{a.match_id}",
                "cve_id": a.cve_id,
                "technology_name": a.technology_name,
                "priority_level": a.priority_level,
                "match_classification": a.match_classification,
                "is_kev": a.is_kev,
                "status": a.status,
                "trigger_reason": a.trigger_reason,
                "summary": summary_out,
                "cvss_score": c_row.cvss_score if c_row else summary_out.get("cvss_score"),
                "cvss_version": c_row.cvss_version if c_row else summary_out.get("cvss_version"),
                "cvss_vector": c_row.cvss_vector if c_row else None,
                "cvss_details": (c_row.cvss_details_json if c_row else summary_out.get("cvss_details")) or {},
                "cvss_metrics": serialize_cvss_metrics_list(c_metrics, selected=c_sel),
                "cvss_provenance": summarize_cvss_provenance(c_metrics, selected=c_sel),
                "telegram_status": _agg(tg_list),
                "browser_push_status": _agg(push_list),
                "recipient_count": len(rec_keys),
                "retry_status": retry_sts,
                "last_notification_attempt": last_at.isoformat() if last_at else None,
                "acknowledged_by": a.acknowledged_by,
                "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
                "created_at": a.created_at.isoformat(),
            }
        )

    return {"total": total, "items": items}


@router.get("/alerts/deliveries")
def list_alert_deliveries(
    status: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_permission("notifications.view")),
    db: Session = Depends(get_db),
):
    stmt = (
        select(AlertDelivery, Alert, SecurityRecipient)
        .outerjoin(Alert, AlertDelivery.alert_id == Alert.id)
        .outerjoin(SecurityRecipient, AlertDelivery.recipient_id == SecurityRecipient.id)
    )
    if status:
        stmt = stmt.where(AlertDelivery.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(
        stmt.order_by(AlertDelivery.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return {
        "total": total,
        "items": [
            {
                "id": d.id,
                "alert_uid": a.alert_uid if a else (d.test_alert_ref or f"TEST-{d.id}"),
                "cve_id": a.cve_id if a else "TEST-NOTIFICATION",
                "recipient_name": r.full_name if r else "Unassigned",
                "recipient_masked": r.whatsapp_number_masked if r else "****",
                "channel": d.channel,
                "delivery_mode": d.delivery_mode,
                "template_name": d.template_name,
                "severity_label": d.severity_label or (a.priority_level if a else "TEST"),
                "status": d.status,
                "attempt_count": d.attempt_count,
                "provider_message_id": d.provider_message_id,
                "rendered_message": d.rendered_message,
                "error_message": d.error_message,
                "status_history": d.status_history or [],
                "sent_at": d.sent_at.isoformat() if d.sent_at else None,
                "created_at": d.created_at.isoformat(),
            }
            for d, a, r in rows
        ],
    }


@router.post("/alerts/{alert_uid}/send-whatsapp")
def dispatch_existing_alert_whatsapp(
    alert_uid: str,
    request: Request,
    confirm_live: bool = Query(default=False),
    current_user: User = Depends(require_permission("notifications.manage")),
    db: Session = Depends(get_db),
):
    """Explicitly dispatch an existing CVE alert to enabled allowlisted WhatsApp recipients."""
    alert = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    recipients = db.scalars(
        select(SecurityRecipient).where(SecurityRecipient.is_allowlisted == True)  # noqa: E712
    ).all()
    if not recipients:
        raise HTTPException(status_code=400, detail="No enabled recipients in Recipient Allowlist.")

    settings = get_settings()
    mode = (settings.WHATSAPP_MODE or "mock").lower()
    if mode == "live":
        if not confirm_live:
            raise HTTPException(status_code=400, detail="Explicit confirmation (confirm_live=true) is required for live WhatsApp delivery.")
        if not settings.WHATSAPP_LIVE_AUTHORIZED:
            raise HTTPException(status_code=403, detail="Live WhatsApp delivery is not authorized (WHATSAPP_LIVE_AUTHORIZED=false).")
        if not settings.WHATSAPP_PHONE_NUMBER_ID or not settings.WHATSAPP_ACCESS_TOKEN or not settings.WHATSAPP_TEMPLATE_NAME:
            raise HTTPException(status_code=400, detail="Meta WhatsApp Cloud API credentials or template are missing.")
        if not settings.WHATSAPP_TEMPLATE_APPROVED:
            raise HTTPException(status_code=400, detail="WhatsApp message template is not marked approved (WHATSAPP_TEMPLATE_APPROVED=false).")

    from app.notifications.alert_service import PRIORITY_RANK, _recommended_action
    from app.notifications.whatsapp import format_whatsapp_alert_message

    summary = alert.summary_payload or {}
    action_text = summary.get("recommended_action") or _recommended_action(alert.match_classification, alert.is_kev)
    msg_body = format_whatsapp_alert_message(
        alert_uid=alert.alert_uid,
        cve_id=alert.cve_id,
        package_name=alert.technology_name,
        severity=summary.get("severity") or "UNKNOWN",
        cvss_score=summary.get("cvss_score"),
        is_kev=alert.is_kev,
        match_classification=alert.match_classification,
        version_verification_status=summary.get("version_verification_status") or "UNKNOWN",
        priority_level=alert.priority_level,
        short_explanation=summary.get("rationale") or alert.cve_id,
        recommended_action=action_text,
        dashboard_url=settings.DASHBOARD_PUBLIC_URL,
    )

    client = WhatsAppCloudClient()
    now_utc = datetime.now(timezone.utc)
    results = []
    for rec in recipients:
        if PRIORITY_RANK.get(alert.priority_level, 5) > PRIORITY_RANK.get(rec.min_priority, 2):
            continue
        res = client.send_text_alert(
            rec.whatsapp_number_e164,
            msg_body,
            is_allowlisted=rec.is_allowlisted,
            template_params=[
                alert.alert_uid,
                alert.priority_level,
                alert.cve_id,
                alert.technology_name,
                "Confirmed" if alert.match_classification == "CONFIRMED_AFFECTED" else "Potential",
                action_text,
            ],
        )
        delivery = AlertDelivery(
            alert_id=alert.id,
            recipient_id=rec.id,
            channel="WHATSAPP",
            delivery_mode=res.mode,
            template_name=res.template_name,
            severity_label=f"{alert.priority_level} ({summary.get('severity', 'UNKNOWN')})",
            status=res.delivery_status,
            attempt_count=res.attempts,
            provider_message_id=res.provider_message_id,
            rendered_message=msg_body,
            error_message=res.error_message,
            status_history=[{"status": res.delivery_status, "at": now_utc.isoformat()}],
            sent_at=now_utc if res.success else None,
        )
        db.add(delivery)
        results.append({
            "recipient": rec.full_name,
            "masked": rec.whatsapp_number_masked,
            "status": res.delivery_status,
            "provider_message_id": res.provider_message_id,
            "error": res.error_message,
        })

    if not results:
        raise HTTPException(
            status_code=400,
            detail=f"No enabled recipients match priority {alert.priority_level}. Lower recipient min_priority if needed.",
        )

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="MANUAL_ALERT_WHATSAPP_DISPATCH",
        resource_type="alert",
        resource_id=alert.alert_uid,
        ip_address=request.client.host if request.client else None,
        details={"mode": mode, "dispatched": len(results)},
    )
    db.commit()
    return {"alert_uid": alert.alert_uid, "mode": mode, "deliveries": results}


@router.get("/alerts/{alert_uid}")
def get_alert_detail(
    alert_uid: str,
    current_user: User = Depends(require_permission("findings.view")),
    db: Session = Depends(get_db),
):
    alert = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    invs = db.scalars(
        select(InvestigationRecord)
        .where(InvestigationRecord.alert_id == alert.id)
        .order_by(InvestigationRecord.created_at.desc())
    ).all()
    cve_obj = db.scalar(
        select(CVE).options(selectinload(CVE.cvss_metrics)).where(CVE.cve_id == alert.cve_id)
    )
    metrics_norm = [metric_from_orm(m) for m in (cve_obj.cvss_metrics or [])] if cve_obj else []
    sel_m = select_display_cvss(metrics_norm)
    summary_out = dict(alert.summary_payload or {})
    if cve_obj is not None:
        summary_out.setdefault("cvss_version", cve_obj.cvss_version)
        if "cvss_details" not in summary_out and cve_obj.cvss_details_json:
            summary_out["cvss_details"] = cve_obj.cvss_details_json

    return {
        "alert_uid": alert.alert_uid,
        "cve_id": alert.cve_id,
        "technology_name": alert.technology_name,
        "priority_level": alert.priority_level,
        "match_classification": alert.match_classification,
        "is_kev": alert.is_kev,
        "status": alert.status,
        "trigger_reason": alert.trigger_reason,
        "summary": summary_out,
        "cvss_score": cve_obj.cvss_score if cve_obj else summary_out.get("cvss_score"),
        "cvss_version": cve_obj.cvss_version if cve_obj else summary_out.get("cvss_version"),
        "cvss_vector": cve_obj.cvss_vector if cve_obj else None,
        "cvss_details": (cve_obj.cvss_details_json if cve_obj else summary_out.get("cvss_details")) or {},
        "cvss_metrics": serialize_cvss_metrics_list(metrics_norm, selected=sel_m),
        "cvss_provenance": summarize_cvss_provenance(metrics_norm, selected=sel_m),
        "cvss_display_policy": CVSS_DISPLAY_POLICY_NAME,
        "acknowledged_by": alert.acknowledged_by,
        "investigations": [
            {
                "id": i.id,
                "analyst_username": i.analyst_username,
                "action": i.action,
                "verified_version": i.verified_version,
                "verified_os": i.verified_os,
                "disposition": i.disposition,
                "notes": i.notes,
                "created_at": i.created_at.isoformat(),
            }
            for i in invs
        ],
    }


@router.post("/alerts/{alert_uid}/investigate")
def investigate_alert(
    alert_uid: str,
    payload: InvestigationRequest,
    request: Request,
    current_user: User = Depends(require_permission("findings.investigate")),
    db: Session = Depends(get_db),
):
    alert = db.scalar(select(Alert).where(Alert.alert_uid == alert_uid))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    perms = get_user_permissions(db, current_user)
    if payload.action in ("RESOLVE", "REOPEN") and "findings.update_status" not in perms:
        raise HTTPException(
            status_code=403,
            detail="Permission 'findings.update_status' is required to resolve or reopen alerts.",
        )
    if payload.verified_version and "inventory.manage" not in perms:
        raise HTTPException(
            status_code=403,
            detail="Permission 'inventory.manage' is required to verify and update package versions.",
        )

    now = datetime.now(timezone.utc)
    if payload.action == "ACKNOWLEDGE":
        alert.status = "ACKNOWLEDGED"
        alert.acknowledged_by = current_user.username
        alert.acknowledged_at = now
    elif payload.action == "INVESTIGATE":
        alert.status = "INVESTIGATING"
    elif payload.action == "RESOLVE":
        alert.status = "RESOLVED"
        alert.resolved_at = now
    elif payload.action == "REOPEN":
        alert.status = "REOPENED"
        alert.resolved_at = None

    rec = InvestigationRecord(
        alert_id=alert.id,
        analyst_username=current_user.username,
        action=payload.action,
        verified_version=payload.verified_version,
        verified_os=payload.verified_os,
        disposition=payload.disposition,
        notes=payload.notes,
    )
    db.add(rec)

    # If analyst verified an exact installed version, update Technology & re-evaluate match/risk!
    if payload.verified_version:
        match = db.scalar(select(TechnologyCVEMatch).where(TechnologyCVEMatch.id == alert.match_id))
        if match:
            tech = db.scalar(select(Technology).where(Technology.id == match.technology_id))
            cve = db.scalar(select(CVE).where(CVE.id == match.cve_pk))
            if tech and cve:
                tech.installed_version = payload.verified_version.strip()
                tech.version_status = "EXPLICIT_VERIFIED"
                if payload.verified_os:
                    tech.os_clue = payload.verified_os.strip()
                    tech.os_clue_confidence = "VERIFIED"
                db.flush()
                run_matching_engine(db, cve_ids=[cve.cve_id])
                run_risk_prioritization(db)
                process_alerts_and_notifications(db)

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action=f"ALERT_{payload.action}",
        resource_type="alert",
        resource_id=alert.alert_uid,
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(),
    )
    db.commit()
    return {"alert_uid": alert.alert_uid, "status": alert.status}


@router.get("/monitoring/jobs")
def list_sync_jobs(
    current_user: User = Depends(require_permission("cve.view")),
    db: Session = Depends(get_db),
):
    jobs = db.scalars(select(SyncJob).order_by(SyncJob.started_at.desc()).limit(50)).all()
    return {
        "scheduler": get_scheduler_status(),
        "jobs": [
            {
                "job_uid": j.job_uid,
                "trigger_type": j.trigger_type,
                "source_name": j.source_name,
                "status": j.status,
                "cves_fetched": j.cves_fetched,
                "matches_evaluated": j.matches_evaluated,
                "alerts_generated": j.alerts_generated,
                "notifications_sent": j.notifications_sent,
                "error_summary": j.error_summary,
                "started_at": j.started_at.isoformat(),
                "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            }
            for j in jobs
        ],
    }


@router.post("/monitoring/sync-now")
def trigger_manual_sync(
    request: Request,
    current_user: User = Depends(require_permission("cve.manage")),
    db: Session = Depends(get_db),
):
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="MANUAL_SYNC_TRIGGERED",
        resource_type="sync_job",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    res = execute_monitoring_cycle(trigger_type="MANUAL")
    return res


@router.get("/monitoring/sources")
def list_sources(
    current_user: User = Depends(require_permission("cve.view")),
    db: Session = Depends(get_db),
):
    ensure_sources_seeded(db)
    db.commit()
    sources = db.scalars(select(VulnerabilitySource).order_by(VulnerabilitySource.name)).all()
    return [
        {
            "name": s.name,
            "display_name": s.display_name,
            "base_url": s.base_url,
            "enabled": s.enabled,
            "sync_interval_minutes": s.sync_interval_minutes,
            "status": s.status,
            "last_successful_sync": s.last_successful_sync.isoformat() if s.last_successful_sync else None,
            "last_attempted_sync": s.last_attempted_sync.isoformat() if s.last_attempted_sync else None,
            "next_sync_at": s.next_sync_at.isoformat() if s.next_sync_at else None,
            "consecutive_failures": s.consecutive_failures,
            "last_error": s.last_error,
            "records_collected": s.records_collected,
            "total_reported": s.total_reported,
            "retrieved_count": s.retrieved_count,
            "inserted_count": s.inserted_count,
            "updated_count": s.updated_count,
            "skipped_count": s.skipped_count,
            "duplicate_count": s.duplicate_count,
            "failed_count": s.failed_count,
            "pagination_completed": s.pagination_completed,
            "backfill_status": s.backfill_status,
            "backfill_processed": s.backfill_processed,
            "backfill_total": s.backfill_total,
        }
        for s in sources
    ]


@router.post("/monitoring/sources/{source_name}/sync")
def sync_single_source(
    source_name: str,
    request: Request,
    current_user: User = Depends(require_permission("cve.manage")),
    db: Session = Depends(get_db),
):
    """Trigger immediate sync/backfill for a single intelligence source and correlate newly changed CVEs."""
    from app.collectors.manager import run_all_collectors
    from app.services.realtime_notifications import is_live_alert_delivery_allowed, trigger_async_outbox_worker

    ensure_sources_seeded(db)
    src = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == source_name))
    if not src:
        raise HTTPException(status_code=404, detail="Vulnerability source not found.")

    changed_cves: set[str] = set()
    res = run_all_collectors(db, only_sources=[source_name], force=True, out_changed_cves=changed_cves)
    match_stats = {"evaluated_pairs": 0, "created": 0, "updated": 0}
    alert_stats = {"alerts_created": 0, "notifications_sent": 0}
    if changed_cves:
        match_stats = run_matching_engine(db, cve_ids=sorted(changed_cves))
        run_risk_prioritization(db)
        alert_stats = process_alerts_and_notifications(db, async_outbox=True)

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="MANUAL_SOURCE_SYNC",
        resource_type="vulnerability_source",
        resource_id=source_name,
        ip_address=request.client.host if request.client else None,
        details={"result": res.get(source_name), "changed_cves": len(changed_cves)},
    )
    db.commit()
    if changed_cves and is_live_alert_delivery_allowed():
        trigger_async_outbox_worker()
    return {
        "source_name": source_name,
        "result": res.get(source_name, {}),
        "matching": match_stats,
        "alerts": alert_stats,
    }


@router.patch("/monitoring/sources/{source_name}")
def toggle_source(
    source_name: str,
    payload: SourceToggleRequest,
    request: Request,
    current_user: User = Depends(require_permission("cve.manage")),
    db: Session = Depends(get_db),
):
    src = db.scalar(select(VulnerabilitySource).where(VulnerabilitySource.name == source_name))
    if not src:
        raise HTTPException(status_code=404, detail="Vulnerability source not found.")
    src.enabled = payload.enabled
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="TOGGLE_SOURCE",
        resource_type="vulnerability_source",
        resource_id=source_name,
        ip_address=request.client.host if request.client else None,
        details={"enabled": payload.enabled},
    )
    db.commit()
    return {"name": src.name, "enabled": src.enabled}


@router.get("/settings/recipients")
def list_recipients(
    current_user: User = Depends(require_permission("notifications.view")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(SecurityRecipient).order_by(SecurityRecipient.id)).all()
    # Never expose raw unmasked phone numbers to non-admins or in general responses
    return [
        {
            "id": r.id,
            "full_name": r.full_name,
            "role_title": r.role_title,
            "whatsapp_number_masked": r.whatsapp_number_masked,
            "min_priority": r.min_priority,
            "is_allowlisted": r.is_allowlisted,
            "is_escalation_contact": r.is_escalation_contact,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/settings/recipients")
def add_recipient(
    payload: RecipientCreateRequest,
    request: Request,
    current_user: User = Depends(require_permission("notifications.manage")),
    db: Session = Depends(get_db),
):
    num_hash = hash_phone_number(payload.whatsapp_number_e164)
    if db.scalar(select(SecurityRecipient).where(SecurityRecipient.whatsapp_number_hash == num_hash)):
        raise HTTPException(status_code=409, detail="Recipient phone number already registered.")
    rec = SecurityRecipient(
        full_name=payload.full_name,
        role_title=payload.role_title,
        whatsapp_number_masked=mask_phone_number(payload.whatsapp_number_e164),
        whatsapp_number_hash=num_hash,
        whatsapp_number_e164=payload.whatsapp_number_e164,
        min_priority=payload.min_priority,
        is_allowlisted=True,
        is_escalation_contact=payload.is_escalation_contact,
    )
    db.add(rec)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Recipient phone number already registered.") from exc
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="ADD_WHATSAPP_RECIPIENT",
        resource_type="security_recipient",
        resource_id=str(rec.id),
        ip_address=request.client.host if request.client else None,
        details={"full_name": rec.full_name, "masked": rec.whatsapp_number_masked},
    )
    db.commit()
    return {"id": rec.id, "full_name": rec.full_name, "whatsapp_number_masked": rec.whatsapp_number_masked}


@router.patch("/settings/recipients/{recipient_id}")
def update_recipient(
    recipient_id: int,
    payload: RecipientUpdateRequest,
    request: Request,
    current_user: User = Depends(require_permission("notifications.manage")),
    db: Session = Depends(get_db),
):
    rec = db.scalar(select(SecurityRecipient).where(SecurityRecipient.id == recipient_id))
    if not rec:
        raise HTTPException(status_code=404, detail="Recipient not found.")
    if payload.is_allowlisted is not None:
        rec.is_allowlisted = payload.is_allowlisted
    if payload.min_priority is not None:
        rec.min_priority = payload.min_priority
    if payload.is_escalation_contact is not None:
        rec.is_escalation_contact = payload.is_escalation_contact
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="UPDATE_WHATSAPP_RECIPIENT",
        resource_type="security_recipient",
        resource_id=str(recipient_id),
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    return {
        "id": rec.id,
        "full_name": rec.full_name,
        "is_allowlisted": rec.is_allowlisted,
        "min_priority": rec.min_priority,
    }


def _execute_test_notification(
    rec: SecurityRecipient,
    payload: MockTestRequest,
    request: Request,
    current_user: User,
    db: Session,
):
    if not rec.is_allowlisted:
        raise HTTPException(
            status_code=400,
            detail="Recipient is disabled. Enable the recipient before sending a test WhatsApp message.",
        )

    settings = get_settings()
    mode = (settings.WHATSAPP_MODE or "mock").lower()
    if mode == "live":
        if not payload.confirm_live:
            raise HTTPException(
                status_code=400,
                detail="Explicit confirmation is required before sending a live WhatsApp message.",
            )
        if not settings.WHATSAPP_LIVE_AUTHORIZED:
            raise HTTPException(
                status_code=403,
                detail="Live WhatsApp delivery is not authorized (WHATSAPP_LIVE_AUTHORIZED=false).",
            )
        if not settings.WHATSAPP_PHONE_NUMBER_ID or not settings.WHATSAPP_ACCESS_TOKEN or not settings.WHATSAPP_TEMPLATE_NAME:
            raise HTTPException(
                status_code=400,
                detail="Live WhatsApp Cloud API credentials or approved template are missing.",
            )
        if not settings.WHATSAPP_TEMPLATE_APPROVED:
            raise HTTPException(
                status_code=400,
                detail="WhatsApp message template is not marked approved (WHATSAPP_TEMPLATE_APPROVED=false).",
            )

    test_uid = f"TEST-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc)
    msg_body = (
        f"TECHSTACK CVE WATCH - TEST NOTIFICATION\n"
        f"Test ID: {test_uid}\n"
        f"Recipient: {rec.full_name} ({rec.whatsapp_number_masked})\n"
        f"Mode: {mode.upper()}\n"
        f"Alert Preference: {rec.min_priority}\n"
        f"Timestamp: {now.strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
        f"Note: Connectivity and allowlist verification test."
    )

    client = WhatsAppCloudClient(simulate_failure=(payload.simulate_failure if mode != "live" else False))
    res = client.send_text_alert(
        rec.whatsapp_number_e164,
        msg_body,
        is_allowlisted=rec.is_allowlisted,
        template_params=[
            test_uid,
            rec.min_priority,
            "TEST-CHECK",
            "allowlist-verification",
            "TEST",
            "Verify WhatsApp alert pipeline readiness.",
        ],
    )

    final_status = res.delivery_status
    delivery = AlertDelivery(
        alert_id=None,
        test_alert_ref=test_uid,
        recipient_id=rec.id,
        channel="WHATSAPP",
        delivery_mode=res.mode,
        template_name=res.template_name,
        severity_label=f"{rec.min_priority} (TEST)",
        status=final_status,
        attempt_count=res.attempts,
        provider_message_id=res.provider_message_id,
        rendered_message=msg_body,
        error_message=res.error_message,
        status_history=[{"status": final_status, "at": now.isoformat()}],
        sent_at=now if res.success else None,
    )
    db.add(delivery)
    db.flush()

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="WHATSAPP_TEST_NOTIFICATION",
        resource_type="security_recipient",
        resource_id=str(rec.id),
        ip_address=request.client.host if request.client else None,
        outcome="SUCCESS" if res.success else "FAILURE",
        details={
            "test_id": test_uid,
            "mode": res.mode,
            "delivery_status": final_status,
            "error": res.error_message,
        },
    )
    db.commit()
    return {
        "success": res.success,
        "test_alert_ref": test_uid,
        "delivery_id": delivery.id,
        "mode": res.mode,
        "delivery_status": final_status,
        "provider_message_id": res.provider_message_id,
        "api_response": res.api_response,
        "error_message": res.error_message,
        "message": (
            f"Simulated test notification recorded ({final_status}). No real WhatsApp message was sent."
            if res.mode == "mock" and res.success
            else (
                f"Live WhatsApp request completed with status {final_status}."
                if res.success
                else f"Test notification failed ({final_status}): {res.error_message}"
            )
        ),
    }


@router.post("/settings/recipients/{recipient_id}/send-test")
def send_test_whatsapp_message(
    recipient_id: int,
    payload: MockTestRequest,
    request: Request,
    current_user: User = Depends(require_permission("notifications.test")),
    db: Session = Depends(get_db),
):
    rec = db.scalar(select(SecurityRecipient).where(SecurityRecipient.id == recipient_id))
    if not rec:
        raise HTTPException(status_code=404, detail="Recipient not found.")
    return _execute_test_notification(rec, payload, request, current_user, db)


@router.post("/settings/recipients/{recipient_id}/test-mock")
def test_mock_notification(
    recipient_id: int,
    payload: MockTestRequest,
    request: Request,
    current_user: User = Depends(require_permission("notifications.test")),
    db: Session = Depends(get_db),
):
    rec = db.scalar(select(SecurityRecipient).where(SecurityRecipient.id == recipient_id))
    if not rec:
        raise HTTPException(status_code=404, detail="Recipient not found.")
    settings = get_settings()
    if settings.WHATSAPP_MODE != "mock":
        raise HTTPException(status_code=400, detail="Mock simulation endpoint only operates when WHATSAPP_MODE=mock.")
    return _execute_test_notification(rec, payload, request, current_user, db)


@router.delete("/settings/recipients/{recipient_id}")
def delete_recipient(
    recipient_id: int,
    request: Request,
    current_user: User = Depends(require_permission("notifications.manage")),
    db: Session = Depends(get_db),
):
    rec = db.scalar(select(SecurityRecipient).where(SecurityRecipient.id == recipient_id))
    if not rec:
        raise HTTPException(status_code=404, detail="Recipient not found.")
    db.delete(rec)
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="REMOVE_WHATSAPP_RECIPIENT",
        resource_type="security_recipient",
        resource_id=str(recipient_id),
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"deleted": True}


@router.get("/webhooks/whatsapp")
def verify_whatsapp_webhook(
    hub_mode: Optional[str] = Query(default=None, alias="hub.mode"),
    hub_verify_token: Optional[str] = Query(default=None, alias="hub.verify_token"),
    hub_challenge: Optional[str] = Query(default=None, alias="hub.challenge"),
):
    settings = get_settings()
    if (
        hub_mode == "subscribe"
        and settings.WHATSAPP_WEBHOOK_VERIFY_TOKEN
        and hub_verify_token
        and hmac.compare_digest(hub_verify_token, settings.WHATSAPP_WEBHOOK_VERIFY_TOKEN)
        and hub_challenge
    ):
        return PlainTextResponse(content=hub_challenge, status_code=200)
    raise HTTPException(status_code=403, detail="Webhook verification failed.")


@router.post("/webhooks/whatsapp")
async def receive_whatsapp_webhook(
    request: Request,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    raw_body = await request.body()
    sig = request.headers.get("X-Hub-Signature-256")
    if not verify_webhook_signature(raw_body, sig, settings.WHATSAPP_APP_SECRET):
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")

    import json
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed webhook JSON payload.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")
    updated = 0
    duplicates_ignored = 0
    status_order = {"ACCEPTED": 1, "SENT": 2, "DELIVERED": 3, "READ": 4}

    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            val = change.get("value", {})
            for st in val.get("statuses", []):
                wamid = st.get("id")
                status_val = (st.get("status") or "").upper()
                event_ts = str(st.get("timestamp") or "")
                if not wamid or not status_val:
                    continue
                delivery = db.scalar(
                    select(AlertDelivery).where(AlertDelivery.provider_message_id == wamid)
                )
                if not delivery:
                    continue

                hist = list(delivery.status_history or [])
                # Duplicate webhook event protection
                if any(h.get("status") == status_val and (not event_ts or h.get("ts") == event_ts) for h in hist):
                    duplicates_ignored += 1
                    continue

                if status_val in ("SENT", "DELIVERED", "READ"):
                    # Do not downgrade e.g. READ -> DELIVERED on out-of-order webhook
                    if status_order.get(status_val, 0) >= status_order.get(delivery.status, 0):
                        delivery.status = status_val
                    hist.append({"status": status_val, "ts": event_ts, "at": datetime.now(timezone.utc).isoformat()})
                    delivery.status_history = hist
                    updated += 1
                elif status_val == "FAILED":
                    delivery.status = "FAILED"
                    errs = st.get("errors") or []
                    if errs:
                        raw_err = str(errs[0].get("title") or errs[0].get("message") or "Meta delivery failure")
                        delivery.error_message = sanitize_error_message(raw_err)
                    hist.append({"status": "FAILED", "ts": event_ts, "at": datetime.now(timezone.utc).isoformat()})
                    delivery.status_history = hist
                    updated += 1

    record_audit_log(
        db,
        actor_username="meta_webhook",
        actor_role="SYSTEM",
        action="WHATSAPP_WEBHOOK_STATUS",
        resource_type="alert_delivery",
        ip_address=request.client.host if request.client else None,
        details={"updated_deliveries": updated, "duplicates_ignored": duplicates_ignored},
    )
    db.commit()
    return {"status": "ok", "updated": updated, "duplicates_ignored": duplicates_ignored}


@router.post("/settings/whatsapp/verify-meta")
def verify_meta_whatsapp(
    request: Request,
    current_user: User = Depends(require_permission("notifications.manage")),
    db: Session = Depends(get_db),
):
    """Read-only Meta Cloud API check verifying Sender Phone Number ID, Token, WABA, and Template approval."""
    client = WhatsAppCloudClient()
    result = client.verify_meta_configuration()
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="WHATSAPP_META_VERIFY",
        resource_type="whatsapp_config",
        ip_address=request.client.host if request.client else None,
        outcome="SUCCESS" if result["ready"] else "FAILURE",
        details={
            "api_version": result.get("api_version"),
            "sender_verified": result.get("sender_verified"),
            "template_verified": result.get("template_verified"),
            "blockers": result.get("blockers"),
        },
    )
    db.commit()
    return result


@router.get("/settings/runtime-status")
def get_runtime_status(
    current_user: User = Depends(require_permission("notifications.view")),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    issues = settings.live_whatsapp_readiness_issues()
    enabled_recipients = db.scalar(
        select(func.count(SecurityRecipient.id)).where(SecurityRecipient.is_allowlisted == True)  # noqa: E712
    ) or 0
    if enabled_recipients == 0:
        issues.append("No enabled recipients in Recipient Allowlist")

    return {
        "app_env": settings.APP_ENV,
        "whatsapp_mode": settings.WHATSAPP_MODE,
        "whatsapp_live_authorized": settings.WHATSAPP_LIVE_AUTHORIZED,
        "whatsapp_api_version": settings.WHATSAPP_API_VERSION,
        "whatsapp_business_account_configured": bool(settings.WHATSAPP_BUSINESS_ACCOUNT_ID),
        "whatsapp_sender_configured": bool(settings.WHATSAPP_PHONE_NUMBER_ID),
        "whatsapp_sender_id_masked": mask_identifier(settings.WHATSAPP_PHONE_NUMBER_ID),
        "whatsapp_credentials_configured": bool(settings.WHATSAPP_PHONE_NUMBER_ID and settings.WHATSAPP_ACCESS_TOKEN),
        "whatsapp_template_name": settings.WHATSAPP_TEMPLATE_NAME,
        "whatsapp_template_lang": settings.WHATSAPP_TEMPLATE_LANG,
        "whatsapp_template_approved": settings.WHATSAPP_TEMPLATE_APPROVED,
        "whatsapp_webhook_configured": bool(settings.WHATSAPP_APP_SECRET and settings.WHATSAPP_WEBHOOK_VERIFY_TOKEN),
        "whatsapp_cooldown_minutes": settings.WHATSAPP_COOLDOWN_MINUTES,
        "allowlisted_enabled_recipients": enabled_recipients,
        "live_readiness_status": "READY" if (settings.WHATSAPP_MODE == "live" and not issues) else "BLOCKED",
        "live_readiness_issues": issues,
        "scheduler_enabled": settings.SCHEDULER_ENABLED,
        "monitor_interval_minutes": settings.MONITOR_INTERVAL_MINUTES,
        "nvd_api_key_configured": bool(settings.NVD_API_KEY),
        "github_token_configured": bool(settings.GITHUB_ADVISORY_TOKEN),
    }


@router.get("/settings/app")
def get_app_settings(
    current_user: User = Depends(require_permission("system_config.manage")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(ApplicationSetting).order_by(ApplicationSetting.key)).all()
    return [
        {
            "key": s.key,
            "value_json": s.value_json,
            "description": s.description,
            "updated_by": s.updated_by,
            "updated_at": s.updated_at.isoformat() if s.updated_at else None,
        }
        for s in rows
    ]


@router.put("/settings/app/{key}")
def update_app_setting(
    key: str,
    payload: SettingUpdateRequest,
    request: Request,
    current_user: User = Depends(require_permission("system_config.manage")),
    db: Session = Depends(get_db),
):
    setting = db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == key))
    if setting is None:
        setting = ApplicationSetting(
            key=key,
            value_json=payload.value_json,
            description=payload.description,
            updated_by=current_user.username,
        )
        db.add(setting)
    else:
        setting.value_json = payload.value_json
        if payload.description is not None:
            setting.description = payload.description
        setting.updated_by = current_user.username
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="UPDATE_SETTING",
        resource_type="application_setting",
        resource_id=key,
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return {"key": setting.key, "value_json": setting.value_json}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(require_permission("audit.view")),
    db: Session = Depends(get_db),
):
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": log_entry.id,
            "actor_username": log_entry.actor_username,
            "actor_role": log_entry.actor_role,
            "action": log_entry.action,
            "resource_type": log_entry.resource_type,
            "resource_id": log_entry.resource_id,
            "ip_address": log_entry.ip_address,
            "outcome": log_entry.outcome,
            "details": log_entry.details_json,
            "created_at": log_entry.created_at.isoformat(),
        }
        for log_entry in logs
    ]

