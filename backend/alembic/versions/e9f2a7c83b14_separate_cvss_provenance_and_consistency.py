"""separate_cvss_provenance_and_consistency

Revision ID: e9f2a7c83b14
Revises: c7d9e4f12b08
Create Date: 2026-12-13 20:55:00.000000
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from alembic import op
import sqlalchemy as sa

from app.collectors.cvss_utils import (
    CONSISTENCY_CONFLICTED,
    CONSISTENCY_NOT_COMPARABLE,
    PROVENANCE_CONFLICTED,
    PROVENANCE_VERIFIED,
    NormalizedCVSSMetric,
    build_cvss_details_map,
    reconcile_cvss_provenance,
    severity_from_cvss,
)


revision: str = "e9f2a7c83b14"
down_revision: Union[str, None] = "c7d9e4f12b08"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_SOURCE_VERIFIED_REASONS: Dict[str, str] = {
    "NVD": "Verified NVD API 2.0 CVSS metric payload",
    "REDHAT_RHSA": "Verified Red Hat Security Data API CVSS payload",
    "GITHUB_GHSA": "Verified GitHub Security Advisory CVSS payload",
    "MSRC": "Verified MSRC CVRF CVSSScoreSets payload",
    "UBUNTU_USN": "Verified Ubuntu Security API CVSS payload",
    "OSV": "Verified OSV vector-only severity payload",
}


def _parse_iso(raw: Any) -> Optional[datetime]:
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


def _restored_reason(src: str, ver: str, current_reason: Optional[str]) -> str:
    src_u = (src or "").upper()
    if current_reason and not current_reason.startswith("Verified source score conflict"):
        return current_reason[:255]
    return _SOURCE_VERIFIED_REASONS.get(src_u, f"Verified upstream {src_u} CVSS v{ver} payload")[:255]


def upgrade() -> None:
    op.add_column(
        "cve_cvss_metrics",
        sa.Column("consistency_status", sa.String(length=24), nullable=False, server_default=CONSISTENCY_NOT_COMPARABLE),
    )
    op.create_index(
        "ix_cve_cvss_metrics_consistency_status",
        "cve_cvss_metrics",
        ["consistency_status"],
        unique=False,
    )

    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            """
            SELECT id, cve_pk, cvss_version, source_name, metric_type,
                   base_score, severity, vector_string, provenance_status,
                   provenance_reason, published_at, source_updated_at
            FROM cve_cvss_metrics
            """
        )
    ).fetchall()

    by_cve: Dict[int, List[Tuple[int, NormalizedCVSSMetric, str, Optional[str]]]] = {}
    for row in rows:
        mid, cve_pk, ver, src, mtype, sc, sev, vec, prov, reason, pub_raw, upd_raw = row
        norm_prov = PROVENANCE_VERIFIED if prov == PROVENANCE_CONFLICTED else (prov or "INFERRED")
        norm_reason = _restored_reason(src, ver, reason) if prov == PROVENANCE_CONFLICTED else reason
        nm = NormalizedCVSSMetric(
            cvss_version=ver,
            source_name=src,
            metric_type=mtype or "Primary",
            base_score=sc,
            severity=(sev or severity_from_cvss(sc)).upper(),
            vector_string=vec,
            published_at=_parse_iso(pub_raw),
            source_updated_at=_parse_iso(upd_raw),
            provenance_status=norm_prov,
            provenance_reason=norm_reason,
            consistency_status=CONSISTENCY_NOT_COMPARABLE,
        )
        by_cve.setdefault(cve_pk, []).append((mid, nm, prov or "INFERRED", reason))

    upd_metric = sa.text(
        """
        UPDATE cve_cvss_metrics
        SET provenance_status = :prov,
            consistency_status = :cons,
            provenance_reason = :reason
        WHERE id = :mid
        """
    )
    upd_cve = sa.text("UPDATE cves SET cvss_details_json = :details WHERE id = :cid")

    for cve_pk, entries in by_cve.items():
        reconciled = reconcile_cvss_provenance([e[1] for e in entries])
        for (mid, _, orig_prov, orig_reason), nm in zip(entries, reconciled):
            if orig_prov != nm.provenance_status or nm.consistency_status != CONSISTENCY_NOT_COMPARABLE or orig_reason != nm.provenance_reason:
                conn.execute(
                    upd_metric,
                    {
                        "prov": nm.provenance_status,
                        "cons": nm.consistency_status,
                        "reason": nm.provenance_reason,
                        "mid": mid,
                    },
                )
        details = build_cvss_details_map(reconciled)
        if details is not None:
            conn.execute(upd_cve, {"details": json.dumps(details), "cid": cve_pk})


def downgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            """
            SELECT id, cve_pk, cvss_version, source_name, metric_type,
                   base_score, severity, vector_string, provenance_status,
                   consistency_status, provenance_reason, published_at, source_updated_at
            FROM cve_cvss_metrics
            WHERE cve_pk IN (
                SELECT DISTINCT cve_pk FROM cve_cvss_metrics WHERE consistency_status = 'CONFLICTED'
            )
            """
        )
    ).fetchall()

    by_cve: Dict[int, List[Tuple[int, NormalizedCVSSMetric, str]]] = {}
    for row in rows:
        mid, cve_pk, ver, src, mtype, sc, sev, vec, prov, cons, reason, pub_raw, upd_raw = row
        nm = NormalizedCVSSMetric(
            cvss_version=ver,
            source_name=src,
            metric_type=mtype or "Primary",
            base_score=sc,
            severity=(sev or severity_from_cvss(sc)).upper(),
            vector_string=vec,
            published_at=_parse_iso(pub_raw),
            source_updated_at=_parse_iso(upd_raw),
            provenance_status=PROVENANCE_CONFLICTED if cons == CONSISTENCY_CONFLICTED else (prov or "INFERRED"),
            provenance_reason=reason,
            consistency_status=cons or CONSISTENCY_NOT_COMPARABLE,
        )
        by_cve.setdefault(cve_pk, []).append((mid, nm, cons or CONSISTENCY_NOT_COMPARABLE))

    for cve_pk, entries in by_cve.items():
        # Restore legacy conflict annotation inside provenance_status and cvss_details_json
        by_ver: Dict[str, List[NormalizedCVSSMetric]] = {}
        for _mid, nm, _cons in entries:
            by_ver.setdefault(nm.cvss_version, []).append(nm)
        for ver, grp in by_ver.items():
            conf_scored = [g for g in grp if g.provenance_status == PROVENANCE_CONFLICTED and g.base_score is not None]
            if conf_scored:
                srcs = ", ".join(sorted({g.source_name for g in conf_scored}))
                scores_s = " vs ".join(f"{s:.1f}" for s in sorted({round(float(g.base_score), 1) for g in conf_scored if g.base_score is not None}))
                legacy_reason = f"Verified source score conflict on CVSS v{ver} ({scores_s} across {srcs})"[:255]
                for g in conf_scored:
                    g.provenance_reason = legacy_reason

        for mid, nm, cons in entries:
            if cons == CONSISTENCY_CONFLICTED:
                conn.execute(
                    sa.text(
                        "UPDATE cve_cvss_metrics SET provenance_status = :prov, provenance_reason = :reason WHERE id = :mid"
                    ),
                    {"prov": PROVENANCE_CONFLICTED, "reason": nm.provenance_reason, "mid": mid},
                )
        details = build_cvss_details_map([e[1] for e in entries])
        if details is not None:
            # Legacy compatibility inside JSON details
            for _ver, d_obj in details.items():
                if d_obj.get("has_conflict"):
                    d_obj["provenance"] = PROVENANCE_CONFLICTED
            conn.execute(
                sa.text("UPDATE cves SET cvss_details_json = :details WHERE id = :cid"),
                {"details": json.dumps(details), "cid": cve_pk},
            )

    op.drop_index("ix_cve_cvss_metrics_consistency_status", table_name="cve_cvss_metrics")
    with op.batch_alter_table("cve_cvss_metrics") as batch_op:
        batch_op.drop_column("consistency_status")
