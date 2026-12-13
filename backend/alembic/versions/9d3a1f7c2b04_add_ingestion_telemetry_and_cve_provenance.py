"""add_ingestion_telemetry_and_cve_provenance

Revision ID: 9d3a1f7c2b04
Revises: 119677f5a94d
Create Date: 2026-12-13 10:25:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "9d3a1f7c2b04"
down_revision: Union[str, None] = "119677f5a94d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("vulnerability_sources") as batch_op:
        batch_op.add_column(sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("total_reported", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("retrieved_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("inserted_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("skipped_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("pagination_completed", sa.Boolean(), nullable=False, server_default=sa.true()))
        batch_op.add_column(sa.Column("backfill_status", sa.String(length=32), nullable=False, server_default="NOT_STARTED"))
        batch_op.add_column(sa.Column("backfill_cursor", sa.String(length=512), nullable=True))
        batch_op.add_column(sa.Column("backfill_processed", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("backfill_total", sa.Integer(), nullable=True))

    with op.batch_alter_table("cves") as batch_op:
        batch_op.add_column(sa.Column("record_status", sa.String(length=32), nullable=False, server_default="ACTIVE"))
        batch_op.add_column(sa.Column("advisory_ids_json", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("source_names_json", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("cvss_details_json", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("last_ingested_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_cves_record_status", ["record_status"], unique=False)

    # Backfill first_seen_at / last_seen_at / last_ingested_at cleanly on existing records
    op.execute(
        "UPDATE cves SET first_seen_at = COALESCE(first_seen_at, created_at), "
        "last_seen_at = COALESCE(last_seen_at, updated_at, created_at), "
        "last_ingested_at = COALESCE(last_ingested_at, updated_at, created_at)"
    )


def downgrade() -> None:
    with op.batch_alter_table("cves") as batch_op:
        batch_op.drop_index("ix_cves_record_status")
        batch_op.drop_column("last_ingested_at")
        batch_op.drop_column("last_seen_at")
        batch_op.drop_column("first_seen_at")
        batch_op.drop_column("cvss_details_json")
        batch_op.drop_column("source_names_json")
        batch_op.drop_column("advisory_ids_json")
        batch_op.drop_column("record_status")

    with op.batch_alter_table("vulnerability_sources") as batch_op:
        batch_op.drop_column("backfill_total")
        batch_op.drop_column("backfill_processed")
        batch_op.drop_column("backfill_cursor")
        batch_op.drop_column("backfill_status")
        batch_op.drop_column("pagination_completed")
        batch_op.drop_column("failed_count")
        batch_op.drop_column("duplicate_count")
        batch_op.drop_column("skipped_count")
        batch_op.drop_column("updated_count")
        batch_op.drop_column("inserted_count")
        batch_op.drop_column("retrieved_count")
        batch_op.drop_column("total_reported")
        batch_op.drop_column("next_sync_at")
