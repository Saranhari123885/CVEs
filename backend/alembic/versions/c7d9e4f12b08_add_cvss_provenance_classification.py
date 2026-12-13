"""add_cvss_provenance_classification

Revision ID: c7d9e4f12b08
Revises: b4c8e2d19a05
Create Date: 2026-12-13 19:15:00.000000
"""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from alembic import op
import sqlalchemy as sa

from app.collectors.cvss_utils import (
    NON_CVSS_SOURCES,
    PROVENANCE_INFERRED,
    PROVENANCE_UNKNOWN,
    PROVENANCE_VERIFIED,
    NormalizedCVSSMetric,
    build_cvss_details_map,
    parse_cvss_score,
    reconcile_cvss_provenance,
    severity_from_cvss,
)


revision: str = "c7d9e4f12b08"
down_revision: Union[str, None] = "b4c8e2d19a05"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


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


def _classify_row(
    src: str,
    ver: str,
    sc: Optional[float],
    vec: Optional[str],
    rp: Optional[Dict[str, Any]],
) -> Tuple[str, str]:
    src_u = (src or "").upper()
    if src_u in NON_CVSS_SOURCES:
        return (
            PROVENANCE_UNKNOWN,
            f"Source {src_u} does not publish CVSS scores; historical metric origin unverified",
        )
    if src_u == "OSV":
        if sc is not None:
            return (
                PROVENANCE_UNKNOWN,
                "OSV bulk feeds do not publish numeric base scores; score originated from another merged feed",
            )
        if isinstance(rp, dict) and isinstance(rp.get("severity"), list):
            for s_entry in rp["severity"]:
                if isinstance(s_entry, dict) and vec and str(s_entry.get("score") or "").strip() == vec:
                    return PROVENANCE_VERIFIED, "Verified OSV vector-only severity payload"
        return PROVENANCE_INFERRED, "Historical OSV vector entry without retained OSV raw payload"

    if src_u == "NVD":
        metrics = rp.get("metrics") if isinstance(rp, dict) else None
        if isinstance(metrics, dict):
            kmap = {"4.0": "cvssMetricV40", "3.1": "cvssMetricV31", "3.0": "cvssMetricV30", "2.0": "cvssMetricV2"}
            arr = metrics.get(kmap.get(ver, ""))
            if isinstance(arr, list):
                for entry in arr:
                    cd = (entry or {}).get("cvssData") or {}
                    e_sc = parse_cvss_score(cd.get("baseScore"))
                    e_vec = str(cd.get("vectorString") or "").strip()
                    if (sc is not None and e_sc == sc) or (vec and e_vec == vec):
                        return PROVENANCE_VERIFIED, "Verified NVD API 2.0 CVSS metric payload"
        return PROVENANCE_INFERRED, "Historical NVD metric without matching NVD metrics raw payload"

    if src_u == "REDHAT_RHSA":
        if isinstance(rp, dict) and any(k in rp for k in ("cvss3_score", "cvss3", "cvss_score", "cvss4")):
            raw_c3 = rp.get("cvss3")
            raw_c4 = rp.get("cvss4")
            raw_c2 = rp.get("cvss")
            c3: Dict[str, Any] = raw_c3 if isinstance(raw_c3, dict) else {}
            c4: Dict[str, Any] = raw_c4 if isinstance(raw_c4, dict) else {}
            c2: Dict[str, Any] = raw_c2 if isinstance(raw_c2, dict) else {}
            rp_vecs = {
                rp.get("cvss3_scoring_vector"),
                rp.get("cvss4_scoring_vector"),
                rp.get("cvss_scoring_vector"),
                c3.get("cvss3_scoring_vector"),
                c4.get("cvss4_scoring_vector"),
                c2.get("cvss_scoring_vector"),
            }
            rp_scores = {
                parse_cvss_score(rp.get("cvss3_score")),
                parse_cvss_score(rp.get("cvss4_score")),
                parse_cvss_score(rp.get("cvss_score")),
                parse_cvss_score(c3.get("cvss3_base_score")),
                parse_cvss_score(c4.get("cvss4_base_score")),
                parse_cvss_score(c2.get("cvss_base_score")),
            }
            if (vec and vec in rp_vecs) or (sc is not None and sc in rp_scores):
                return PROVENANCE_VERIFIED, "Verified Red Hat Security Data API CVSS payload"
        return PROVENANCE_INFERRED, "Historical Red Hat metric without matching Red Hat raw payload"

    if src_u == "GITHUB_GHSA":
        if isinstance(rp, dict) and ("cvss" in rp or "cvss_severities" in rp):
            raw_cs = rp.get("cvss")
            raw_css = rp.get("cvss_severities")
            c_sub: Dict[str, Any] = raw_cs if isinstance(raw_cs, dict) else {}
            cs_sub: Dict[str, Any] = raw_css if isinstance(raw_css, dict) else {}
            candidates = [c_sub] + [v for v in cs_sub.values() if isinstance(v, dict)]
            for sub in candidates:
                sub_sc = parse_cvss_score(sub.get("score"))
                sub_vec = str(sub.get("vector_string") or "").strip()
                if (vec and sub_vec == vec) or (sc is not None and sub_sc is not None and sub_sc == sc and sub_sc > 0.0):
                    return PROVENANCE_VERIFIED, "Verified GitHub Security Advisory CVSS payload"
        return PROVENANCE_INFERRED, "Historical GHSA metric without matching GHSA raw payload"

    if src_u == "UBUNTU_USN":
        if isinstance(rp, dict) and any(k in rp for k in ("priority", "codename", "cvss3", "impact")):
            u_c3 = parse_cvss_score(rp.get("cvss3"))
            u_c4 = parse_cvss_score(rp.get("cvss4"))
            raw_imp = rp.get("impact")
            imp: Dict[str, Any] = raw_imp if isinstance(raw_imp, dict) else {}
            imp_matches = False
            for mkey, skey in (("baseMetricV3", "cvssV3"), ("baseMetricV4", "cvssV4"), ("baseMetricV2", "cvssV2")):
                bm = imp.get(mkey)
                sub = bm.get(skey) if isinstance(bm, dict) else None
                if isinstance(sub, dict):
                    s_sc = parse_cvss_score(sub.get("baseScore"))
                    s_vec = str(sub.get("vectorString") or "").strip()
                    if (vec and s_vec == vec) or (sc is not None and s_sc == sc):
                        imp_matches = True
                        break
            if imp_matches or (sc is not None and ((ver.startswith("3") and u_c3 == sc) or (ver == "4.0" and u_c4 == sc))):
                return PROVENANCE_VERIFIED, "Verified Ubuntu Security API CVSS payload"
            return PROVENANCE_UNKNOWN, "Stored Ubuntu raw payload omits CVSS; score cannot be attributed to Ubuntu"
        return PROVENANCE_INFERRED, "Historical Ubuntu metric without retained Ubuntu raw payload"

    if src_u == "MSRC":
        if isinstance(rp, dict) and isinstance(rp.get("CVSSScoreSets"), list):
            for cs in rp["CVSSScoreSets"]:
                if isinstance(cs, dict):
                    c_sc = parse_cvss_score(cs.get("BaseScore"))
                    c_vec = str(cs.get("Vector") or "").strip()
                    if (vec and c_vec == vec) or (sc is not None and c_sc == sc):
                        return PROVENANCE_VERIFIED, "Verified MSRC CVRF CVSSScoreSets payload"
        return PROVENANCE_INFERRED, "Historical MSRC metric without retained CVRF raw payload"

    return PROVENANCE_INFERRED, f"Historical {src_u} metric without independent raw payload verification"


def upgrade() -> None:
    op.add_column(
        "cve_cvss_metrics",
        sa.Column("provenance_status", sa.String(length=24), nullable=False, server_default="INFERRED"),
    )
    op.add_column(
        "cve_cvss_metrics",
        sa.Column("provenance_reason", sa.String(length=255), nullable=True),
    )
    op.create_index(
        "ix_cve_cvss_metrics_provenance_status",
        "cve_cvss_metrics",
        ["provenance_status"],
        unique=False,
    )

    conn = op.get_bind()
    rows = conn.execute(
        sa.text(
            """
            SELECT m.id, m.cve_pk, m.cvss_version, m.source_name, m.metric_type,
                   m.base_score, m.severity, m.vector_string, m.published_at,
                   m.source_updated_at, c.raw_payload
            FROM cve_cvss_metrics m
            JOIN cves c ON c.id = m.cve_pk
            """
        )
    ).fetchall()

    by_cve: Dict[int, List[Tuple[int, NormalizedCVSSMetric]]] = {}
    for row in rows:
        mid, cve_pk, ver, src, mtype, sc, sev, vec, pub_raw, upd_raw, rp_raw = row
        rp = None
        if isinstance(rp_raw, dict):
            rp = rp_raw
        elif isinstance(rp_raw, str) and rp_raw.strip():
            try:
                parsed = json.loads(rp_raw)
                if isinstance(parsed, dict):
                    rp = parsed
            except (ValueError, TypeError):
                rp = None

        prov, reason = _classify_row(src, ver, sc, vec, rp)
        norm = NormalizedCVSSMetric(
            cvss_version=ver,
            source_name=src,
            metric_type=mtype or "Primary",
            base_score=sc,
            severity=(sev or severity_from_cvss(sc)).upper(),
            vector_string=vec,
            published_at=_parse_iso(pub_raw),
            source_updated_at=_parse_iso(upd_raw),
            provenance_status=prov,
            provenance_reason=reason[:255],
        )
        by_cve.setdefault(cve_pk, []).append((mid, norm))

    upd_metric = sa.text(
        "UPDATE cve_cvss_metrics SET provenance_status = :prov, provenance_reason = :reason WHERE id = :mid"
    )
    upd_cve = sa.text("UPDATE cves SET cvss_details_json = :details WHERE id = :cid")

    for cve_pk, pairs in by_cve.items():
        reconciled = reconcile_cvss_provenance([p[1] for p in pairs])
        for (mid, _), nm in zip(pairs, reconciled):
            conn.execute(
                upd_metric,
                {"prov": nm.provenance_status, "reason": nm.provenance_reason, "mid": mid},
            )
        details = build_cvss_details_map(reconciled)
        if details is not None:
            conn.execute(upd_cve, {"details": json.dumps(details), "cid": cve_pk})


def downgrade() -> None:
    op.drop_index("ix_cve_cvss_metrics_provenance_status", table_name="cve_cvss_metrics")
    with op.batch_alter_table("cve_cvss_metrics") as batch_op:
        batch_op.drop_column("provenance_reason")
        batch_op.drop_column("provenance_status")
