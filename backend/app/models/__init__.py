"""Export all SQLAlchemy ORM models so Alembic and metadata.create_all see them."""

from app.database.session import Base
from app.models.alerts import Alert, AlertDelivery, InvestigationRecord, SecurityRecipient
from app.models.cve import AffectedProduct, CVE, CVECVSSMetric, VulnerabilitySource
from app.models.inventory import (
    Asset,
    InventoryImport,
    OperatingSystem,
    Technology,
    TechnologyAlias,
    TechnologyCategory,
)
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.models.notifications import (
    BrowserPushSubscription,
    NotificationOutboxEvent,
    NotificationPreference,
)
from app.models.rbac import PasswordResetToken, Permission, Role, RolePermission, UserSession
from app.models.system import ApplicationSetting, AuditLog, SyncJob, User
from app.models.telegram import NotificationDelivery, TelegramLinkToken, TelegramRecipient

__all__ = [
    "Base",
    "InventoryImport",
    "TechnologyCategory",
    "OperatingSystem",
    "Asset",
    "Technology",
    "TechnologyAlias",
    "VulnerabilitySource",
    "CVE",
    "CVECVSSMetric",
    "AffectedProduct",
    "TechnologyCVEMatch",
    "RiskAssessment",
    "SecurityRecipient",
    "Alert",
    "AlertDelivery",
    "InvestigationRecord",
    "User",
    "SyncJob",
    "AuditLog",
    "ApplicationSetting",
    "Role",
    "Permission",
    "RolePermission",
    "UserSession",
    "PasswordResetToken",
    "TelegramRecipient",
    "TelegramLinkToken",
    "NotificationDelivery",
    "BrowserPushSubscription",
    "NotificationPreference",
    "NotificationOutboxEvent",
]

