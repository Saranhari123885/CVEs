"""add_cve_cvss_metrics_table

Revision ID: b4c8e2d19a05
Revises: 9d3a1f7c2b04
Create Date: 2026-12-13 17:32:00.000000
"""

from datetime import datetime, timezone
import json
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.collectors.cvss_utils import (
    NormalizedCVSSMetric,
    build_cvss_details_map,
    extract_redhat_cvss_metrics,
    normalize_cvss_version,
    parse_cvss_score,
    select_display_cvss,
    severity_from_cvss,
    validate_cvss_vector,
)


revision: str = "b4c8e2d19a05"
down_revision: Union[str, None] = "9d3a1f7c2b04"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _parse_iso(raw):
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except ValueError:
        return None


def upgrade() -> None:
    op.create_table(
        "cve_cvss_metrics",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cve_pk", sa.Integer(), nullable=False),
        sa.Column("cvss_version", sa.String(length=16), nullable=False),
        sa.Column("source_name", sa.String(length=64), nullable=False),
        sa.Column("metric_type", sa.String(length=32), nullable=False, server_default="Primary"),
        sa.Column("base_score", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=False, server_default="UNKNOWN"),
        sa.Column("vector_string", sa.String(length=255), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["cve_pk"], ["cves.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cve_pk", "cvss_version", "source_name", "metric_type", name="uq_cve_cvss_ver_src_type"),
    )
    op.create_index("ix_cve_cvss_metrics_cve_pk", "cve_cvss_metrics", ["cve_pk"], unique=False)
    op.create_index("ix_cve_cvss_metrics_cvss_version", "cve_cvss_metrics", ["cvss_version"], unique=False)
    op.create_index("ix_cve_cvss_metrics_source_name", "cve_cvss_metrics", ["source_name"], unique=False)
    op.create_index("ix_cve_cvss_cve_ver", "cve_cvss_metrics", ["cve_pk", "cvss_version"], unique=False)

    # Backfill existing CVE CVSS records cleanly without altering alerts or outbox events
    bind = op.get_bind()
    cves_tbl = sa.table(
        "cves",
        sa.column("id", sa.Integer),
        sa.column("cvss_score", sa.Float),
        sa.column("cvss_version", sa.String),
        sa.column("cvss_vector", sa.String),
        sa.column("severity", sa.String),
        sa.column("primary_source_name", sa.String),
        sa.column("cvss_details_json", sa.JSON),
        sa.column("raw_payload", sa.JSON),
        sa.column("published_at", sa.DateTime),
        sa.column("last_modified_at", sa.DateTime),
    )
    metrics_tbl = sa.table(
        "cve_cvss_metrics",
        sa.column("cve_pk", sa.Integer),
        sa.column("cvss_version", sa.String),
        sa.column("source_name", sa.String),
        sa.column("metric_type", sa.String),
        sa.column("base_score", sa.Float),
        sa.column("severity", sa.String),
        sa.column("vector_string", sa.String),
        sa.column("published_at", sa.DateTime),
        sa.column("source_updated_at", sa.DateTime),
        sa.column("created_at", sa.DateTime),
        sa.column("updated_at", sa.DateTime),
    )

    now_dt = datetime.now(timezone.utc)
    rows = bind.execute(sa.select(cves_tbl)).fetchall()
    insert_batch = []

    for row in rows:
        pub_dt = _parse_iso(row.published_at)
        mod_dt = _parse_iso(row.last_modified_at)
        collected: dict[tuple[str, str, str], NormalizedCVSSMetric] = {}

        raw_payload = row.raw_payload
        if isinstance(raw_payload, str):
            try:
                raw_payload = json.loads(raw_payload)
            except Exception:
                raw_payload = None

        # Recover valid vectors omitted in prior REDHAT_RHSA ingestions directly from stored raw_payload
        if row.primary_source_name == "REDHAT_RHSA" and isinstance(raw_payload, dict):
            for rm in extract_redhat_cvss_metrics(raw_payload, published_at=pub_dt, updated_at=mod_dt):
                collected[(rm.cvss_version, rm.source_name, rm.metric_type)] = rm

        details_raw = row.cvss_details_json
        if isinstance(details_raw, str):
            try:
                details_raw = json.loads(details_raw)
            except Exception:
                details_raw = None

        if isinstance(details_raw, dict):
            for v_key, entry in details_raw.items():
                norm_ver = normalize_cvss_version(v_key)
                if not norm_ver or not isinstance(entry, dict):
                    continue
                src_name = str(entry.get("source") or row.primary_source_name or "NVD")
                m_type = str(entry.get("metric_type") or "Primary")
                sc = parse_cvss_score(entry.get("score"))
                vec, det_v = validate_cvss_vector(entry.get("vector"))
                final_v = det_v or norm_ver
                sev = str(entry.get("severity") or severity_from_cvss(sc)).upper()
                key = (final_v, src_name, m_type)
                if key not in collected:
                    collected[key] = NormalizedCVSSMetric(
                        cvss_version=final_v,
                        source_name=src_name,
                        metric_type=m_type,
                        base_score=sc,
                        severity=sev,
                        vector_string=vec,
                        published_at=_parse_iso(entry.get("published_at")) or pub_dt,
                        source_updated_at=_parse_iso(entry.get("updated_at")) or mod_dt,
                    )

        sc_top = parse_cvss_score(row.cvss_score)
        vec_top, det_top = validate_cvss_vector(row.cvss_vector)
        ver_top = det_top or normalize_cvss_version(row.cvss_version) or ("3.1" if sc_top is not None else None)
        if ver_top and (sc_top is not None or vec_top is not None):
            src_top = str(row.primary_source_name or "UNKNOWN")
            # Avoid duplicating exact same version+score under another type if already captured cleanly
            existing_same_ver = [m for k, m in collected.items() if k[0] == ver_top]
            if not existing_same_ver:
                m_type_top = "Vendor" if src_top == "REDHAT_RHSA" else "Primary"
                collected[(ver_top, src_top, m_type_top)] = NormalizedCVSSMetric(
                    cvss_version=ver_top,
                    source_name=src_top,
                    metric_type=m_type_top,
                    base_score=sc_top,
                    severity=(row.severity or severity_from_cvss(sc_top)).upper(),
                    vector_string=vec_top,
                    published_at=pub_dt,
                    source_updated_at=mod_dt,
                )

        if not collected:
            continue

        metrics_list = list(collected.values())
        for m in metrics_list:
            insert_batch.append(
                {
                    "cve_pk": row.id,
                    "cvss_version": m.cvss_version,
                    "source_name": m.source_name,
                    "metric_type": m.metric_type,
                    "base_score": m.base_score,
                    "severity": m.severity,
                    "vector_string": m.vector_string,
                    "published_at": m.published_at,
                    "source_updated_at": m.source_updated_at,
                    "created_at": now_dt,
                    "updated_at": now_dt,
                }
            )

        best = select_display_cvss(metrics_list)
        details_map = build_cvss_details_map(metrics_list)
        upd_values = {}
        if details_map is not None and details_map != details_raw:
            upd_values["cvss_details_json"] = details_map
        if best and best.vector_string and not row.cvss_vector:
            upd_values["cvss_vector"] = best.vector_string
        if best and best.cvss_version and not row.cvss_version:
            upd_values["cvss_version"] = best.cvss_version
        if upd_values:
            bind.execute(sa.update(cves_tbl).where(cves_tbl.c.id == row.id).values(**upd_values))

    if insert_batch:
        # Insert in chunks to stay well under SQLite parameter limits
        chunk_size = 500
        for idx in range(0, len(insert_batch), chunk_size):
            bind.execute(metrics_tbl.insert(), insert_batch[idx : idx + chunk_size])


def downgrade() -> None:
    op.drop_index("ix_cve_cvss_cve_ver", table_name="cve_cvss_metrics")
    op.drop_index("ix_cve_cvss_metrics_source_name", table_name="cve_cvss_metrics")
    op.drop_index("ix_cve_cvss_metrics_cvss_version", table_name="cve_cvss_metrics")
    op.drop_index("ix_cve_cvss_metrics_cve_pk", table_name="cve_cvss_metrics")
    op.drop_table("cve_cvss_metrics")
