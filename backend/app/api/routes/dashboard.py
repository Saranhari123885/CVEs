"""Dashboard Overview & Analytics route."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.database.session import get_db
from app.models.alerts import Alert, AlertDelivery
from app.models.cve import CVE, VulnerabilitySource
from app.models.inventory import InventoryImport, OperatingSystem, Technology, TechnologyCategory
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.system import SyncJob, User
from app.models.telegram import NotificationDelivery


router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
def get_dashboard_overview(
    current_user: User = Depends(require_permission("dashboard.view")),
    db: Session = Depends(get_db),
):
    latest_import = db.scalar(select(InventoryImport).order_by(InventoryImport.id.desc()).limit(1))
    total_raw_entries = latest_import.total_raw_rows if latest_import else 0

    tech_agg = db.execute(
        select(
            func.count(Technology.id),
            func.sum(case((Technology.version_status == "UNKNOWN", 1), else_=0)),
            func.sum(case((Technology.version_status == "EMBEDDED_IN_NAME", 1), else_=0)),
            func.sum(case((Technology.version_status == "EXPLICIT_VERIFIED", 1), else_=0)),
        ).where(Technology.active_in_latest_import == True)  # noqa: E712
    ).one()
    unique_packages = int(tech_agg[0] or 0)
    unknown_version_count = int(tech_agg[1] or 0)
    embedded_version_count = int(tech_agg[2] or 0)
    verified_version_count = int(tech_agg[3] or 0)

    cve_agg = db.execute(
        select(
            func.count(CVE.id),
            func.sum(case((CVE.is_kev == True, 1), else_=0)),  # noqa: E712
            func.sum(case((CVE.cve_id.like("CVE-%"), 1), else_=0)),
            func.sum(case((~CVE.cve_id.like("CVE-%"), 1), else_=0)),
        )
    ).one()
    cves_collected = int(cve_agg[0] or 0)
    kev_total = int(cve_agg[1] or 0)
    cve_records_count = int(cve_agg[2] or 0)
    advisory_records_count = int(cve_agg[3] or 0)

    class_rows = db.execute(
        select(TechnologyCVEMatch.match_classification, func.count(TechnologyCVEMatch.id))
        .group_by(TechnologyCVEMatch.match_classification)
    ).all()
    class_counts = {str(k): int(v or 0) for k, v in class_rows}
    potential_matches = class_counts.get("POTENTIAL_MATCH", 0)
    confirmed_matches = class_counts.get("CONFIRMED_AFFECTED", 0)
    related_matches = class_counts.get("RELATED_MATCH", 0)
    unknown_matches = class_counts.get("UNKNOWN", 0)
    total_matched_findings = confirmed_matches + potential_matches + related_matches + unknown_matches

    # Single-pass aggregation across actionable matches (CONFIRMED_AFFECTED + POTENTIAL_MATCH) for severity, CVSS buckets & KEV
    sev_cvss_rows = db.execute(
        select(
            CVE.severity,
            func.count(TechnologyCVEMatch.id),
            func.sum(case((CVE.is_kev == True, 1), else_=0)),  # noqa: E712
            func.sum(case((CVE.cvss_score >= 9.0, 1), else_=0)),
            func.sum(case(((CVE.cvss_score >= 7.0) & (CVE.cvss_score < 9.0), 1), else_=0)),
            func.sum(case(((CVE.cvss_score >= 4.0) & (CVE.cvss_score < 7.0), 1), else_=0)),
            func.sum(case(((CVE.cvss_score.is_not(None)) & (CVE.cvss_score < 4.0), 1), else_=0)),
            func.sum(case((CVE.cvss_score.is_(None), 1), else_=0)),
        )
        .join(TechnologyCVEMatch, TechnologyCVEMatch.cve_pk == CVE.id)
        .where(TechnologyCVEMatch.match_classification.in_(("CONFIRMED_AFFECTED", "POTENTIAL_MATCH")))
        .group_by(CVE.severity)
    ).all()
    severity_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    cvss_distribution = {"9.0-10.0": 0, "7.0-8.9": 0, "4.0-6.9": 0, "0.1-3.9": 0, "UNSCORED": 0}
    kev_matches = 0
    for sev_name, cnt, kev_cnt, b9, b7, b4, b0, bun in sev_cvss_rows:
        key = (sev_name or "UNKNOWN").upper()
        severity_breakdown[key if key in severity_breakdown else "UNKNOWN"] += int(cnt or 0)
        kev_matches += int(kev_cnt or 0)
        cvss_distribution["9.0-10.0"] += int(b9 or 0)
        cvss_distribution["7.0-8.9"] += int(b7 or 0)
        cvss_distribution["4.0-6.9"] += int(b4 or 0)
        cvss_distribution["0.1-3.9"] += int(b0 or 0)
        cvss_distribution["UNSCORED"] += int(bun or 0)

    alert_agg = db.execute(
        select(
            func.sum(case(((Alert.priority_level == "P1") & (Alert.status != "RESOLVED"), 1), else_=0)),
            func.sum(case(((Alert.priority_level == "P2") & (Alert.status != "RESOLVED"), 1), else_=0)),
            func.sum(case((Alert.status.in_(("OPEN", "ACKNOWLEDGED", "INVESTIGATING", "REOPENED")), 1), else_=0)),
            func.sum(case((Alert.status == "RESOLVED", 1), else_=0)),
            func.sum(case((Alert.status != "RESOLVED", 1), else_=0)),
        )
    ).one()
    critical_alerts = int(alert_agg[0] or 0)
    high_alerts = int(alert_agg[1] or 0)
    pending_investigations = int(alert_agg[2] or 0)
    resolved_findings = int(alert_agg[3] or 0)
    open_findings = int(alert_agg[4] or 0)

    wa_agg = db.execute(
        select(
            func.sum(case((AlertDelivery.status == "FAILED", 1), else_=0)),
            func.sum(case((AlertDelivery.status.in_(("ACCEPTED", "SENT", "DELIVERED", "READ")), 1), else_=0)),
        )
    ).one()
    ntf_agg = db.execute(
        select(
            func.sum(case((NotificationDelivery.status == "FAILED", 1), else_=0)),
            func.sum(case((NotificationDelivery.status == "ACCEPTED", 1), else_=0)),
        )
    ).one()
    failed_notifications = int(wa_agg[0] or 0) + int(ntf_agg[0] or 0)
    notifications_sent = int(wa_agg[1] or 0) + int(ntf_agg[1] or 0)

    last_sync_job = db.scalar(
        select(SyncJob)
        .where(SyncJob.status.in_(("COMPLETED", "PARTIAL")))
        .order_by(SyncJob.finished_at.desc())
        .limit(1)
    )

    cat_rows = db.execute(
        select(TechnologyCategory.name, func.count(Technology.id))
        .join(Technology, Technology.category_id == TechnologyCategory.id)
        .where(Technology.active_in_latest_import == True)  # noqa: E712
        .group_by(TechnologyCategory.name)
        .order_by(func.count(Technology.id).desc())
    ).all()

    prio_rows = db.execute(
        select(RiskAssessment.priority_level, func.count(RiskAssessment.id))
        .group_by(RiskAssessment.priority_level)
    ).all()

    os_agg = db.execute(
        select(
            func.sum(case((OperatingSystem.verification_status == "VERIFIED_HOST", 1), else_=0)),
            func.sum(case((OperatingSystem.verification_status == "UNVERIFIED_CLUE", 1), else_=0)),
        )
    ).one()
    verified_os_count = int(os_agg[0] or 0)
    unverified_os_clues = int(os_agg[1] or 0)

    sources = db.scalars(select(VulnerabilitySource).order_by(VulnerabilitySource.name)).all()
    source_sync_failures = sum(1 for s in sources if s.enabled and s.status in ("ERROR", "DEGRADED"))

    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    new_findings_today = db.scalar(
        select(func.count(TechnologyCVEMatch.id)).where(
            TechnologyCVEMatch.match_classification.in_(("CONFIRMED_AFFECTED", "POTENTIAL_MATCH")),
            TechnologyCVEMatch.created_at >= today_start,
        )
    ) or 0

    # Vulnerability trend over time (alerts created by UTC day, up to last 14 distinct days)
    trend_rows = db.execute(
        select(func.date(Alert.created_at), func.count(Alert.id))
        .group_by(func.date(Alert.created_at))
        .order_by(func.date(Alert.created_at).desc())
        .limit(14)
    ).all()
    vulnerability_trend = [
        {"date": str(dt), "count": cnt} for dt, cnt in reversed(trend_rows) if dt
    ]

    # Top affected technologies by confirmed + potential CVE count
    top_tech_rows = db.execute(
        select(Technology.original_name, Technology.version_status, func.count(TechnologyCVEMatch.id))
        .join(TechnologyCVEMatch, TechnologyCVEMatch.technology_id == Technology.id)
        .where(TechnologyCVEMatch.match_classification.in_(("CONFIRMED_AFFECTED", "POTENTIAL_MATCH")))
        .group_by(Technology.id, Technology.original_name, Technology.version_status)
        .order_by(func.count(TechnologyCVEMatch.id).desc())
        .limit(10)
    ).all()
    top_affected_technologies = [
        {"technology": name, "version_status": vs, "finding_count": cnt}
        for name, vs, cnt in top_tech_rows
    ]

    return {
        "metrics": {
            "total_inventory_entries": total_raw_entries,
            "unique_normalized_packages": unique_packages,
            "cves_collected": cves_collected,
            "cve_records_count": cve_records_count,
            "advisory_records_count": advisory_records_count,
            "kev_catalog_count": kev_total,
            "total_matched_findings": total_matched_findings,
            "potential_matches": potential_matches,
            "confirmed_affected_packages": confirmed_matches,
            "related_matches": related_matches,
            "unknown_matches": unknown_matches,
            "kev_matches": kev_matches,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "open_findings": open_findings,
            "resolved_findings": resolved_findings,
            "new_findings_today": new_findings_today,
            "pending_investigations": pending_investigations,
            "notifications_sent": notifications_sent,
            "failed_notifications": failed_notifications,
            "source_sync_failures": source_sync_failures,
            "last_successful_sync": last_sync_job.finished_at.isoformat() if last_sync_job and last_sync_job.finished_at else None,
            "last_inventory_update": latest_import.imported_at.isoformat() if latest_import and latest_import.imported_at else None,
        },
        "data_quality": {
            "versions_unknown": unknown_version_count,
            "versions_embedded_in_name": embedded_version_count,
            "versions_explicit_verified": verified_version_count,
            "os_verified_profiles": verified_os_count,
            "os_unverified_clues": unverified_os_clues,
            "asset_criticality_status": "UNKNOWN" if unique_packages > 0 else "NO_DATA",
            "exposure_status": "UNKNOWN" if unique_packages > 0 else "NO_DATA",
        },
        "category_breakdown": [{"category": name, "count": cnt} for name, cnt in cat_rows],
        "priority_breakdown": {p: c for p, c in prio_rows},
        "severity_breakdown": severity_breakdown,
        "cvss_distribution": cvss_distribution,
        "vulnerability_trend": vulnerability_trend,
        "top_affected_technologies": top_affected_technologies,
        "sources_summary": [
            {
                "name": s.name,
                "display_name": s.display_name,
                "status": s.status,
                "last_successful_sync": s.last_successful_sync.isoformat() if s.last_successful_sync else None,
                "last_attempted_sync": s.last_attempted_sync.isoformat() if s.last_attempted_sync else None,
                "next_sync_at": s.next_sync_at.isoformat() if s.next_sync_at else None,
                "records_collected": s.records_collected,
                "retrieved_count": s.retrieved_count,
                "inserted_count": s.inserted_count,
                "updated_count": s.updated_count,
                "failed_count": s.failed_count,
                "backfill_status": s.backfill_status,
                "backfill_processed": s.backfill_processed,
                "backfill_total": s.backfill_total,
                "last_error": s.last_error,
            }
            for s in sources
        ],
    }

