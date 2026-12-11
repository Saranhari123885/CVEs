"""Startup bootstrap: creates tables, seeds admin user, sources, categories, and initial inventory."""

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.manager import ensure_sources_seeded
from app.core.config import PROJECT_ROOT, get_settings
from app.core.rbac import ALL_PERMISSIONS, DEFAULT_ROLE_DEFINITIONS
from app.core.security import UserRole, hash_password
from app.database.session import Base, engine
from app.models.inventory import InventoryImport
from app.models.rbac import Permission, Role, RolePermission
from app.models.system import ApplicationSetting, User
from app.services.inventory_importer import ensure_categories_seeded, import_inventory_file


logger = logging.getLogger(__name__)


def ensure_rbac_seeded(db: Session) -> None:
    """Idempotently seed granular permissions and default enterprise roles."""
    perm_by_code = {p.code: p for p in db.scalars(select(Permission)).all()}
    for p_def in ALL_PERMISSIONS:
        if p_def["code"] not in perm_by_code:
            p = Permission(code=p_def["code"], category=p_def["category"], description=p_def["description"])
            db.add(p)
            db.flush()
            perm_by_code[p.code] = p

    role_by_name = {r.name: r for r in db.scalars(select(Role)).all()}
    for r_def in DEFAULT_ROLE_DEFINITIONS:
        r_name = str(r_def["name"])
        if r_name not in role_by_name:
            role_obj = Role(
                name=r_name,
                display_name=str(r_def["display_name"]),
                description=str(r_def["description"]),
                hierarchy_rank=int(r_def["hierarchy_rank"]),  # type: ignore[arg-type]
                is_system=bool(r_def["is_system"]),
            )
            db.add(role_obj)
            db.flush()
            role_by_name[r_name] = role_obj
            for perm_code in r_def["permissions"]:  # type: ignore[attr-defined]
                perm = perm_by_code.get(str(perm_code))
                if perm:
                    db.add(RolePermission(role_id=role_obj.id, permission_id=perm.id))


def bootstrap_application(db: Session, auto_import_raw_inventory: bool = True) -> None:
    """Idempotently initialize schema defaults, initial admin, sources, and raw inventory."""
    Base.metadata.create_all(bind=engine)
    settings = get_settings()

    ensure_categories_seeded(db)
    ensure_sources_seeded(db)
    ensure_rbac_seeded(db)

    # Seed bootstrap SUPER_ADMIN only if no users exist (never overwrite existing users)
    user_count = db.scalar(select(func.count(User.id))) or 0
    if user_count == 0:
        admin = User(
            username=settings.BOOTSTRAP_ADMIN_USERNAME,
            employee_id="EMP-0001",
            full_name="System Administrator",
            email=settings.BOOTSTRAP_ADMIN_EMAIL,
            department="Security Operations",
            designation="Super Administrator",
            password_hash=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
            role=UserRole.SUPER_ADMIN,
            account_status="ACTIVE",
            is_active=True,
            must_change_password=False,
            created_by="bootstrap",
        )
        db.add(admin)
        logger.info("Created bootstrap SUPER_ADMIN user '%s'", settings.BOOTSTRAP_ADMIN_USERNAME)

    # Default application settings
    default_settings = {
        "monitoring": {
            "interval_minutes": settings.MONITOR_INTERVAL_MINUTES,
            "scheduler_enabled": settings.SCHEDULER_ENABLED,
        },
        "whatsapp": {
            "mode": settings.WHATSAPP_MODE,
            "template_name": settings.WHATSAPP_TEMPLATE_NAME,
            "dashboard_public_url": settings.DASHBOARD_PUBLIC_URL,
        },
        "telegram_policy": {
            "severities": {
                "CRITICAL": True,
                "HIGH": True,
                "MEDIUM": False,
                "LOW": False,
            },
            "notify_on_escalation": True,
            "notify_on_status_change": True,
            "notify_resolved": False,
        },
        "risk_thresholds": {
            "p1_cvss_confirmed": 9.0,
            "p2_cvss_min": 7.0,
            "p3_cvss_min": 4.0,
            "alert_min_priority": "P3",
        },
    }
    for k, v in default_settings.items():
        if db.scalar(select(ApplicationSetting).where(ApplicationSetting.key == k)) is None:
            db.add(ApplicationSetting(key=k, value_json=v, updated_by="bootstrap"))

    # Auto-ingest data/raw_inventory.txt on first boot if no inventory imports exist
    if auto_import_raw_inventory:
        imp_count = db.scalar(select(func.count(InventoryImport.id))) or 0
        raw_inv = PROJECT_ROOT / "data" / "raw_inventory.txt"
        if imp_count == 0 and raw_inv.exists():
            imp = import_inventory_file(
                db,
                raw_inv,
                imported_by="bootstrap",
                notes="Initial automatic ingestion from data/raw_inventory.txt (extracted from Inventary.xlsx)",
            )
            logger.info(
                "Imported initial inventory: %d added, %d duplicates skipped",
                imp.unique_technologies_added,
                imp.duplicate_rows_skipped,
            )

    db.commit()

