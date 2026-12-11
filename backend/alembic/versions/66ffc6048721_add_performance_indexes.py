"""add_performance_indexes

Revision ID: 66ffc6048721
Revises: 55a73d5782a9
Create Date: 2026-12-10 22:39:37.720302
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '66ffc6048721'
down_revision: Union[str, None] = '55a73d5782a9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_INDEXES = [
    ("ix_inventory_imports_imported_at", "inventory_imports", ["imported_at"]),
    ("ix_assets_operating_system_id", "assets", ["operating_system_id"]),
    ("ix_technologies_active_in_latest_import", "technologies", ["active_in_latest_import"]),
    ("ix_technologies_last_import_id", "technologies", ["last_import_id"]),
    ("ix_alerts_created_at", "alerts", ["created_at"]),
    ("ix_alert_deliveries_created_at", "alert_deliveries", ["created_at"]),
    ("ix_investigation_records_created_at", "investigation_records", ["created_at"]),
    ("ix_technology_cve_matches_affected_product_id", "technology_cve_matches", ["affected_product_id"]),
    ("ix_browser_push_subscriptions_updated_at", "browser_push_subscriptions", ["updated_at"]),
    ("ix_sync_jobs_started_at", "sync_jobs", ["started_at"]),
    ("ix_sync_jobs_finished_at", "sync_jobs", ["finished_at"]),
    ("ix_audit_logs_resource_type", "audit_logs", ["resource_type"]),
    ("ix_audit_logs_resource_id", "audit_logs", ["resource_id"]),
]


def upgrade() -> None:
    for ix_name, table_name, cols in _INDEXES:
        op.create_index(ix_name, table_name, cols, unique=False, if_not_exists=True)


def downgrade() -> None:
    for ix_name, table_name, _ in reversed(_INDEXES):
        op.drop_index(ix_name, table_name=table_name, if_exists=True)

