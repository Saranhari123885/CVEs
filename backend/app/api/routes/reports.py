"""Report Export API supporting PDF, Excel (.xlsx), and CSV with RBAC & audit logs."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.database.session import get_db
from app.models.system import User
from app.services.audit import record_audit_log
from app.services.reports import REPORT_TYPES, generate_report_bytes


router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("/types")
def list_report_types(current_user: User = Depends(require_permission("reports.view"))):
    return [{"id": k, "label": v} for k, v in REPORT_TYPES.items()]


@router.get("/download")
def download_report(
    request: Request,
    report_type: str = Query(...),
    fmt: str = Query(default="csv", pattern="^(csv|xlsx|pdf)$"),
    current_user: User = Depends(require_permission("reports.view")),
    db: Session = Depends(get_db),
):
    try:
        content, media_type, filename = generate_report_bytes(db, report_type, fmt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit_log(
        db,
        actor_username=current_user.username,
        actor_role=current_user.role,
        action="EXPORT_REPORT",
        resource_type="report",
        resource_id=f"{report_type}.{fmt}",
        ip_address=request.client.host if request.client else None,
    )
    db.commit()
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )

