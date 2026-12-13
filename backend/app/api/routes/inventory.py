"""Inventory Management & OS Identification routes."""

import csv
import io
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import require_permission
from app.database.session import get_db
from app.models.inventory import InventoryImport, OperatingSystem, Technology, TechnologyCategory
from app.models.matching import TechnologyCVEMatch
from app.models.system import User
from app.services.audit import record_audit_log
from app.services.inventory_importer import import_inventory_bytes
from app.services.os_identifier import register_operating_system
from app.services.reports import sanitize_spreadsheet_cell


router = APIRouter(prefix="/inventory", tags=["Inventory"])


class OSCreateRequest(BaseModel):
    distribution_name: str = Field(default="UNKNOWN", min_length=1, max_length=64)
    distribution_version: str = Field(default="UNKNOWN", min_length=1, max_length=64)
    release_codename: str = Field(default="UNKNOWN", min_length=1, max_length=64)
    architecture: str = Field(default="UNKNOWN", min_length=1, max_length=32)
    kernel_version: str = Field(default="UNKNOWN", min_length=1, max_length=128)
    package_manager: str = Field(default="UNKNOWN", min_length=1, max_length=32)
    verification_status: str = Field(default="DECLARED", pattern="^(DECLARED|VERIFIED_HOST|UNKNOWN)$")
    evidence_notes: Optional[str] = Field(default=None, max_length=500)
    hostname: Optional[str] = Field(default=None, max_length=128)
    criticality: str = Field(default="UNKNOWN", pattern="^(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)$")
    exposure: str = Field(default="UNKNOWN", pattern="^(INTERNET_FACING|INTERNAL|RESTRICTED|UNKNOWN)$")


@router.get("/technologies")
def list_technologies(
    search: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    version_status: Optional[str] = Query(default=None),
    package_role: Optional[str] = Query(default=None),
    os_clue: Optional[str] = Query(default=None),
    sort_by: str = Query(default="original_name"),
    sort_dir: str = Query(default="asc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=250),
    current_user: User = Depends(require_permission("inventory.view")),
    db: Session = Depends(get_db),
):
    stmt = (
        select(Technology)
        .options(selectinload(Technology.category))
        .where(Technology.active_in_latest_import == True)  # noqa: E712
    )
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Technology.original_name.ilike(like),
                Technology.normalized_name.ilike(like),
                Technology.vendor.ilike(like),
                Technology.product.ilike(like),
            )
        )
    if category:
        stmt = stmt.join(TechnologyCategory, Technology.category_id == TechnologyCategory.id).where(
            TechnologyCategory.name == category
        )
    if version_status:
        stmt = stmt.where(Technology.version_status == version_status)
    if package_role:
        stmt = stmt.where(Technology.package_role == package_role)
    if os_clue:
        stmt = stmt.where(Technology.os_clue.ilike(f"%{os_clue}%"))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0

    sort_col = {
        "original_name": Technology.original_name,
        "normalized_name": Technology.normalized_name,
        "vendor": Technology.vendor,
        "confidence": Technology.classification_confidence,
        "installed_version": Technology.installed_version,
    }.get(sort_by, Technology.original_name)
    stmt = stmt.order_by(sort_col.desc() if sort_dir == "desc" else sort_col.asc())
    stmt = stmt.offset((page - 1) * page_size).limit(page_size)
    rows = db.scalars(stmt).all()

    tech_ids = [t.id for t in rows]
    cve_counts = {}
    if tech_ids:
        cnt_rows = db.execute(
            select(TechnologyCVEMatch.technology_id, func.count(TechnologyCVEMatch.id))
            .where(TechnologyCVEMatch.technology_id.in_(tech_ids))
            .group_by(TechnologyCVEMatch.technology_id)
        ).all()
        cve_counts = {tid: cnt for tid, cnt in cnt_rows}

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [
            {
                "id": t.id,
                "original_name": t.original_name,
                "normalized_name": t.normalized_name,
                "package_family": t.package_family,
                "source_package_name": t.source_package_name,
                "vendor": t.vendor,
                "product": t.product,
                "installed_version": t.installed_version,
                "version_status": t.version_status,
                "architecture": t.architecture,
                "package_ecosystem": t.package_ecosystem,
                "host_identifier": t.host_identifier,
                "os_release": t.os_release,
                "inventory_source": t.inventory_source,
                "collection_timestamp": t.collection_timestamp.isoformat() if t.collection_timestamp else None,
                "package_role": t.package_role,
                "is_library": t.is_library,
                "category": t.category.name if t.category else "Unknown",
                "classification_confidence": t.classification_confidence,
                "classification_rationale": t.classification_rationale,
                "os_clue": t.os_clue,
                "os_clue_confidence": t.os_clue_confidence,
                "package_manager_clue": t.package_manager_clue,
                "asset_criticality": t.asset_criticality,
                "exposure_status": t.exposure_status,
                "related_cve_count": cve_counts.get(t.id, 0),
                "matching_status": "MATCHED" if cve_counts.get(t.id, 0) > 0 else "NO_MATCHES",
            }
            for t in rows
        ],
    }


@router.get("/categories")
def list_categories(
    current_user: User = Depends(require_permission("inventory.view")),
    db: Session = Depends(get_db),
):
    cats = db.scalars(select(TechnologyCategory).order_by(TechnologyCategory.name)).all()
    return [{"id": c.id, "name": c.name, "description": c.description} for c in cats]


@router.post("/import")
async def upload_inventory(
    request: Request,
    file: UploadFile = File(...),
    notes: Optional[str] = Query(default=None),
    import_mode: str = Query(default="partial_update", pattern="^(partial_update|complete_snapshot)$"),
    current_user: User = Depends(require_permission("inventory.manage")),
    db: Session = Depends(get_db),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required.")
    max_bytes = 25 * 1024 * 1024
    chunks = []
    total_len = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_len += len(chunk)
        if total_len > max_bytes:
            raise HTTPException(status_code=413, detail="Inventory file exceeds 25 MB limit.")
        chunks.append(chunk)
    content = b"".join(chunks)
    safe_filename = file.filename.strip()[:255]
    try:
        imp = import_inventory_bytes(
            db,
            content,
            source_name=safe_filename,
            imported_by=current_user.username,
            notes=notes[:500] if notes else None,
            import_mode=import_mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="IMPORT_INVENTORY",
        resource_type="inventory_import",
        resource_id=str(imp.id),
        ip_address=request.client.host if request.client else None,
        details={
            "source_name": imp.source_name,
            "import_mode": imp.import_mode,
            "added": imp.unique_technologies_added,
            "updated": imp.unique_technologies_updated,
            "invalid_skipped": imp.invalid_rows_skipped,
        },
    )
    db.commit()
    return {
        "import_id": imp.id,
        "source_name": imp.source_name,
        "source_format": imp.source_format,
        "import_mode": imp.import_mode,
        "total_raw_rows": imp.total_raw_rows,
        "blank_rows_skipped": imp.blank_rows_skipped,
        "invalid_rows_skipped": imp.invalid_rows_skipped,
        "duplicate_rows_skipped": imp.duplicate_rows_skipped,
        "unique_technologies_added": imp.unique_technologies_added,
        "unique_technologies_updated": imp.unique_technologies_updated,
        "diff_summary": imp.diff_summary,
    }


@router.get("/imports")
def list_imports(
    current_user: User = Depends(require_permission("inventory.view")),
    db: Session = Depends(get_db),
):
    imps = db.scalars(select(InventoryImport).order_by(InventoryImport.id.desc()).limit(50)).all()
    return [
        {
            "id": i.id,
            "source_name": i.source_name,
            "source_format": i.source_format,
            "file_sha256": i.file_sha256,
            "imported_by": i.imported_by,
            "total_raw_rows": i.total_raw_rows,
            "blank_rows_skipped": i.blank_rows_skipped,
            "invalid_rows_skipped": i.invalid_rows_skipped,
            "duplicate_rows_skipped": i.duplicate_rows_skipped,
            "import_mode": i.import_mode,
            "unique_technologies_added": i.unique_technologies_added,
            "unique_technologies_updated": i.unique_technologies_updated,
            "diff_summary": i.diff_summary,
            "notes": i.notes,
            "imported_at": i.imported_at.isoformat(),
        }
        for i in imps
    ]


@router.get("/export.csv")
def export_inventory_csv(
    current_user: User = Depends(require_permission("inventory.view")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Technology)
        .options(selectinload(Technology.category))
        .where(Technology.active_in_latest_import == True)  # noqa: E712
        .order_by(Technology.original_name)
    ).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "original_name", "normalized_name", "vendor", "product", "installed_version",
        "version_status", "package_role", "category", "os_clue", "os_clue_confidence",
        "asset_criticality", "exposure_status",
    ])
    for t in rows:
        writer.writerow([
            sanitize_spreadsheet_cell(v)
            for v in (
                t.original_name, t.normalized_name, t.vendor, t.product, t.installed_version,
                t.version_status, t.package_role, t.category.name if t.category else "Unknown",
                t.os_clue, t.os_clue_confidence, t.asset_criticality, t.exposure_status,
            )
        ])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=techstack_inventory.csv"},
    )


@router.get("/os")
def list_operating_systems(
    current_user: User = Depends(require_permission("inventory.view")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(select(OperatingSystem).order_by(OperatingSystem.verification_status, OperatingSystem.distribution_name)).all()
    return [
        {
            "id": o.id,
            "distribution_name": o.distribution_name,
            "distribution_version": o.distribution_version,
            "release_codename": o.release_codename,
            "architecture": o.architecture,
            "kernel_version": o.kernel_version,
            "package_manager": o.package_manager,
            "verification_status": o.verification_status,
            "evidence_notes": o.evidence_notes,
            "inventory_collection_date": o.inventory_collection_date.isoformat() if o.inventory_collection_date else None,
        }
        for o in rows
    ]


@router.post("/os")
def create_operating_system(
    payload: OSCreateRequest,
    request: Request,
    current_user: User = Depends(require_permission("inventory.manage")),
    db: Session = Depends(get_db),
):
    os_obj = register_operating_system(db, **payload.model_dump())
    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="REGISTER_OPERATING_SYSTEM",
        resource_type="operating_system",
        resource_id=str(os_obj.id),
        ip_address=request.client.host if request.client else None,
        details=payload.model_dump(),
    )
    db.commit()
    return {"id": os_obj.id, "distribution_name": os_obj.distribution_name, "verification_status": os_obj.verification_status}

