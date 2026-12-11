"""CVE Intelligence & Exposure Matches routes."""

import csv
import io
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import require_permission
from app.database.session import get_db
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.system import User
from app.services.reports import sanitize_spreadsheet_cell


router = APIRouter(tags=["CVE Intelligence & Matches"])


@router.get("/cves")
def list_cves(
    search: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    source: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_permission("cve.view")),
    db: Session = Depends(get_db),
):
    stmt = select(CVE)
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(or_(CVE.cve_id.ilike(like), CVE.title.ilike(like), CVE.description.ilike(like)))
    if severity:
        stmt = stmt.where(CVE.severity == severity.upper())
    if kev_only:
        stmt = stmt.where(CVE.is_kev == True)  # noqa: E712
    if source:
        stmt = stmt.where(CVE.primary_source_name == source)

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(CVE.is_kev.desc(), CVE.cvss_score.desc().nulls_last(), CVE.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": c.id,
                "cve_id": c.cve_id,
                "title": c.title,
                "description": c.description,
                "cvss_score": c.cvss_score,
                "cvss_version": c.cvss_version,
                "severity": c.severity,
                "cwe_id": c.cwe_id,
                "epss_score": c.epss_score,
                "is_kev": c.is_kev,
                "kev_due_date": c.kev_due_date,
                "exploitation_status": c.exploitation_status,
                "primary_source_name": c.primary_source_name,
                "published_at": c.published_at.isoformat() if c.published_at else None,
                "last_modified_at": c.last_modified_at.isoformat() if c.last_modified_at else None,
            }
            for c in rows
        ],
    }


@router.get("/cves/{cve_id}")
def get_cve_detail(
    cve_id: str,
    current_user: User = Depends(require_permission("cve.view")),
    db: Session = Depends(get_db),
):
    cve = db.scalar(select(CVE).options(selectinload(CVE.affected_products)).where(CVE.cve_id == cve_id))
    if not cve:
        raise HTTPException(status_code=404, detail="CVE not found.")
    return {
        "cve_id": cve.cve_id,
        "title": cve.title,
        "description": cve.description,
        "cvss_score": cve.cvss_score,
        "cvss_version": cve.cvss_version,
        "cvss_vector": cve.cvss_vector,
        "severity": cve.severity,
        "cwe_id": cve.cwe_id,
        "epss_score": cve.epss_score,
        "is_kev": cve.is_kev,
        "kev_date_added": cve.kev_date_added,
        "kev_due_date": cve.kev_due_date,
        "kev_ransomware_use": cve.kev_ransomware_use,
        "references": cve.references_json or [],
        "primary_source_name": cve.primary_source_name,
        "affected_products": [
            {
                "source_name": ap.source_name,
                "vendor": ap.vendor,
                "product": ap.product,
                "package_name": ap.package_name,
                "ecosystem": ap.ecosystem,
                "distro_release": ap.distro_release,
                "version_start_including": ap.version_start_including,
                "version_end_excluding": ap.version_end_excluding,
                "fixed_version": ap.fixed_version,
                "affected_status": ap.affected_status,
            }
            for ap in cve.affected_products
        ],
    }


@router.get("/matches")
def list_matches(
    classification: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    kev_only: bool = Query(default=False),
    search: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_permission("findings.view")),
    db: Session = Depends(get_db),
):
    # Late row lookup + lightweight column projection to avoid sorting 25k wide text/JSON blobs
    id_stmt = (
        select(TechnologyCVEMatch.id)
        .outerjoin(RiskAssessment, RiskAssessment.match_id == TechnologyCVEMatch.id)
    )
    if classification:
        id_stmt = id_stmt.where(TechnologyCVEMatch.match_classification == classification)
    if priority:
        id_stmt = id_stmt.where(RiskAssessment.priority_level == priority)
    if kev_only:
        id_stmt = id_stmt.join(CVE, TechnologyCVEMatch.cve_pk == CVE.id).where(CVE.is_kev == True)  # noqa: E712
    if search:
        like = f"%{search.strip()}%"
        id_stmt = id_stmt.join(Technology, TechnologyCVEMatch.technology_id == Technology.id)
        if not kev_only:
            id_stmt = id_stmt.join(CVE, TechnologyCVEMatch.cve_pk == CVE.id)
        id_stmt = id_stmt.where(
            or_(CVE.cve_id.ilike(like), Technology.original_name.ilike(like), Technology.normalized_name.ilike(like))
        )

    if not classification and not priority and not kev_only and not search:
        total = db.scalar(select(func.count(TechnologyCVEMatch.id))) or 0
    else:
        total = db.scalar(select(func.count()).select_from(id_stmt.subquery())) or 0

    page_ids = db.scalars(
        id_stmt.order_by(RiskAssessment.risk_score.desc().nulls_last(), TechnologyCVEMatch.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    if not page_ids:
        rows = []
    else:
        raw_rows = db.execute(
            select(
                TechnologyCVEMatch.id,
                TechnologyCVEMatch.match_classification,
                TechnologyCVEMatch.match_method,
                TechnologyCVEMatch.match_confidence_score,
                TechnologyCVEMatch.version_verification_status,
                TechnologyCVEMatch.rationale,
                TechnologyCVEMatch.evidence_json,
                TechnologyCVEMatch.created_at,
                TechnologyCVEMatch.updated_at,
                Technology.id,
                Technology.original_name,
                Technology.installed_version,
                Technology.version_status,
                Technology.os_clue,
                CVE.cve_id,
                CVE.title,
                CVE.cvss_score,
                CVE.severity,
                CVE.is_kev,
                CVE.epss_score,
                RiskAssessment.priority_level,
                RiskAssessment.priority_label,
                RiskAssessment.risk_score,
                RiskAssessment.rationale,
            )
            .join(Technology, TechnologyCVEMatch.technology_id == Technology.id)
            .join(CVE, TechnologyCVEMatch.cve_pk == CVE.id)
            .outerjoin(RiskAssessment, RiskAssessment.match_id == TechnologyCVEMatch.id)
            .where(TechnologyCVEMatch.id.in_(page_ids))
        ).all()
        row_map = {r[0]: r for r in raw_rows}
        rows = [row_map[mid] for mid in page_ids if mid in row_map]

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "match_id": r[0],
                "technology_id": r[9],
                "technology_name": r[10],
                "installed_version": r[11],
                "version_status": r[12],
                "os_clue": r[13],
                "cve_id": r[14],
                "cve_title": r[15],
                "cvss_score": r[16],
                "severity": r[17],
                "is_kev": r[18],
                "epss_score": r[19],
                "match_classification": r[1],
                "match_method": r[2],
                "match_confidence_score": r[3],
                "version_verification_status": r[4],
                "rationale": r[5],
                "evidence": r[6],
                "detected_at": r[7].isoformat() if r[7] else None,
                "last_observed_at": r[8].isoformat() if r[8] else None,
                "priority_level": r[20] or "Informational",
                "priority_label": r[21] or "Informational",
                "risk_score": r[22] if r[22] is not None else 0.0,
                "risk_rationale": r[23] or "",
            }
            for r in rows
        ],
    }


@router.get("/matches/export.csv")
def export_matches_csv(
    classification: Optional[str] = Query(default=None),
    current_user: User = Depends(require_permission("findings.view")),
    db: Session = Depends(get_db),
):
    stmt = (
        select(TechnologyCVEMatch, Technology, CVE, RiskAssessment)
        .join(Technology, TechnologyCVEMatch.technology_id == Technology.id)
        .join(CVE, TechnologyCVEMatch.cve_pk == CVE.id)
        .outerjoin(RiskAssessment, RiskAssessment.match_id == TechnologyCVEMatch.id)
    )
    if classification:
        stmt = stmt.where(TechnologyCVEMatch.match_classification == classification)
    rows = db.execute(stmt.order_by(RiskAssessment.risk_score.desc().nulls_last())).all()

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "cve_id", "technology_name", "installed_version", "version_status",
        "match_classification", "match_method", "priority_level", "risk_score",
        "cvss_score", "severity", "is_kev", "rationale",
    ])
    for m, t, c, ra in rows:
        w.writerow([
            sanitize_spreadsheet_cell(v)
            for v in (
                c.cve_id, t.original_name, t.installed_version, t.version_status,
                m.match_classification, m.match_method,
                ra.priority_level if ra else "Informational",
                ra.risk_score if ra else 0.0,
                c.cvss_score, c.severity, c.is_kev, m.rationale,
            )
        ])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=techstack_cve_matches.csv"},
    )

