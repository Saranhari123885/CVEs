"""Module F: Explainable Risk Prioritization Engine.

Computes P1 (Critical), P2 (High), P3 (Medium), P4 (Low), and Informational
using CVSS, severity, CISA KEV, EPSS, match confidence, and optional asset
criticality/exposure (without ever fabricating missing values or silently treating
unverified provenance as verified evidence).
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.collectors.cvss_utils import (
    CONSISTENCY_CONFLICTED,
    CONSISTENCY_NOT_COMPARABLE,
    CVSS_DISPLAY_VERSION_ORDER,
    NON_CVSS_SOURCES,
    PROVENANCE_INFERRED,
    PROVENANCE_UNKNOWN,
    PROVENANCE_VERIFIED,
    NormalizedCVSSMetric,
    metric_from_orm,
    normalize_cvss_version,
    parse_cvss_score,
    reconcile_cvss_provenance,
    select_display_cvss,
    severity_from_cvss,
    validate_cvss_vector,
)
from app.models.alerts import Alert
from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch
from app.notifications.transition import priority_rank


RISK_CVSS_POLICY_NAME = "CVSS_V31_PRIMARY_WITH_V40_FALLBACK_AND_MULTI_VERSION_CONTEXT"
RISK_CVSS_POLICY_DESCRIPTION = (
    "Evaluate numerical risk using CVSS v3.1 first (or v4.0 -> v3.0 -> v2.0 when v3.1 is unavailable), "
    "ordering sources as NVD > REDHAT_RHSA > GITHUB_GHSA > MSRC > UBUNTU_USN > OSV, gating against "
    "UNKNOWN-provenance metrics, flagging INFERRED uncertainty and cross-source conflicts for review, and "
    "recording all stored CVSS versions in factors_json and rationale."
)


PRIORITY_LABELS = {
    "P1": "Critical",
    "P2": "High",
    "P3": "Medium",
    "P4": "Low",
    "Informational": "Informational",
}


@dataclass(frozen=True)
class RiskCVSSEvidence:
    """Structured provenance-gated CVSS evidence decision for risk scoring."""

    cvss_score: Optional[float]
    cvss_version: Optional[str]
    effective_severity: str
    cvss_vector: Optional[str]
    cvss_source: Optional[str]
    cvss_versions: Dict[str, Any] = field(default_factory=dict)
    selected_provenance: str = PROVENANCE_UNKNOWN
    selected_consistency: str = CONSISTENCY_NOT_COMPARABLE
    evidence_status: str = "MISSING_CVSS"
    review_required: bool = False
    uncertainty_reason: Optional[str] = None
    has_conflict: bool = False
    conflict_details: List[Dict[str, Any]] = field(default_factory=list)
    excluded_unknown_metrics: List[Dict[str, Any]] = field(default_factory=list)


def _extract_candidate_metrics_for_risk(cve: CVE) -> List[NormalizedCVSSMetric]:
    metrics: List[NormalizedCVSSMetric] = [metric_from_orm(m) for m in (getattr(cve, "cvss_metrics", None) or [])]
    if metrics:
        return metrics

    # Fallback cleanly when synthetic/legacy CVE records only carry cvss_details_json or scalar fields
    if isinstance(getattr(cve, "cvss_details_json", None), dict):
        for v_key, entry in (cve.cvss_details_json or {}).items():
            if not isinstance(entry, dict):
                continue
            ver = normalize_cvss_version(v_key)
            sc = parse_cvss_score(entry.get("score"))
            vec, det_v = validate_cvss_vector(entry.get("vector"))
            final_ver = det_v or ver
            src_name = str(entry.get("source") or cve.primary_source_name or "UNKNOWN")
            raw_prov = str(entry.get("provenance") or "").upper()
            if raw_prov not in (PROVENANCE_VERIFIED, PROVENANCE_INFERRED, PROVENANCE_UNKNOWN):
                raw_prov = PROVENANCE_UNKNOWN if src_name.upper() in NON_CVSS_SOURCES else PROVENANCE_INFERRED
            raw_cons = str(entry.get("consistency") or CONSISTENCY_NOT_COMPARABLE).upper()
            if final_ver and (sc is not None or vec is not None):
                metrics.append(
                    NormalizedCVSSMetric(
                        cvss_version=final_ver,
                        source_name=src_name,
                        metric_type=str(entry.get("metric_type") or "Primary"),
                        base_score=sc,
                        severity=str(entry.get("severity") or severity_from_cvss(sc)).upper(),
                        vector_string=vec,
                        provenance_status=raw_prov,
                        consistency_status=raw_cons,
                    )
                )

    if not metrics:
        sc = parse_cvss_score(cve.cvss_score)
        vec, det_v = validate_cvss_vector(cve.cvss_vector)
        ver = det_v or normalize_cvss_version(cve.cvss_version) or ("3.1" if sc is not None else None)
        if ver and (sc is not None or vec is not None):
            src_name = str(cve.primary_source_name or "UNKNOWN")
            metrics.append(
                NormalizedCVSSMetric(
                    cvss_version=ver,
                    source_name=src_name,
                    metric_type="Primary",
                    base_score=sc,
                    severity=(cve.severity or severity_from_cvss(sc)).upper(),
                    vector_string=vec,
                    provenance_status=PROVENANCE_UNKNOWN if src_name.upper() in NON_CVSS_SOURCES else PROVENANCE_INFERRED,
                    consistency_status=CONSISTENCY_NOT_COMPARABLE,
                )
            )
    if metrics:
        reconcile_cvss_provenance(metrics)
    return metrics


def resolve_risk_cvss_evidence(cve: CVE) -> RiskCVSSEvidence:
    """Select effective CVSS evidence per documented version/source precedence and provenance gating."""
    metrics = _extract_candidate_metrics_for_risk(cve)

    verified_scored = [m for m in metrics if m.provenance_status == PROVENANCE_VERIFIED and m.base_score is not None]
    inferred_scored = [m for m in metrics if m.provenance_status == PROVENANCE_INFERRED and m.base_score is not None]
    unknown_scored = [m for m in metrics if m.provenance_status == PROVENANCE_UNKNOWN and m.base_score is not None]

    excluded_unknown = [
        {
            "cvss_version": m.cvss_version,
            "source": m.source_name,
            "score": m.base_score,
            "severity": m.severity,
            "provenance_status": m.provenance_status,
        }
        for m in unknown_scored
    ]

    conflict_details = [
        {
            "cvss_version": m.cvss_version,
            "source": m.source_name,
            "metric_type": m.metric_type,
            "score": m.base_score,
            "severity": m.severity,
        }
        for m in metrics
        if m.consistency_status == CONSISTENCY_CONFLICTED and m.base_score is not None
    ]
    has_conflict = bool(conflict_details)

    eligible_pool = verified_scored if verified_scored else inferred_scored
    versions_summary: Dict[str, Any] = {}
    for ver in ("4.0", "3.1", "3.0", "2.0"):
        ver_best = select_display_cvss([m for m in eligible_pool if m.cvss_version == ver])
        if ver_best and ver_best.base_score is not None:
            versions_summary[ver] = {
                "score": ver_best.base_score,
                "severity": ver_best.severity,
                "source": ver_best.source_name,
                "provenance_status": ver_best.provenance_status,
                "consistency_status": ver_best.consistency_status,
            }

    if verified_scored:
        selected = select_display_cvss(verified_scored, version_order=CVSS_DISPLAY_VERSION_ORDER)
        assert selected is not None and selected.base_score is not None
        eff_sev = selected.severity if selected.severity != "UNKNOWN" else severity_from_cvss(selected.base_score)
        sel_conflict = selected.consistency_status == CONSISTENCY_CONFLICTED
        review_req = bool(has_conflict or sel_conflict)
        uncert = None
        if review_req:
            ver_conflicts = sorted({f"{c['source']}={c['score']}" for c in conflict_details})
            uncert = (
                f"Cross-source CVSS conflict detected ({', '.join(ver_conflicts)}); "
                f"selected {selected.source_name} v{selected.cvss_version} ({selected.base_score}) per policy precedence."
            )
        return RiskCVSSEvidence(
            cvss_score=selected.base_score,
            cvss_version=selected.cvss_version,
            effective_severity=eff_sev,
            cvss_vector=selected.vector_string,
            cvss_source=selected.source_name,
            cvss_versions=versions_summary,
            selected_provenance=selected.provenance_status,
            selected_consistency=selected.consistency_status,
            evidence_status="VERIFIED_WITH_CONFLICT" if review_req else "VERIFIED",
            review_required=review_req,
            uncertainty_reason=uncert,
            has_conflict=has_conflict,
            conflict_details=conflict_details,
            excluded_unknown_metrics=excluded_unknown,
        )

    if inferred_scored:
        selected = select_display_cvss(inferred_scored, version_order=CVSS_DISPLAY_VERSION_ORDER)
        assert selected is not None and selected.base_score is not None
        eff_sev = selected.severity if selected.severity != "UNKNOWN" else severity_from_cvss(selected.base_score)
        return RiskCVSSEvidence(
            cvss_score=selected.base_score,
            cvss_version=selected.cvss_version,
            effective_severity=eff_sev,
            cvss_vector=selected.vector_string,
            cvss_source=selected.source_name,
            cvss_versions=versions_summary,
            selected_provenance=PROVENANCE_INFERRED,
            selected_consistency=selected.consistency_status,
            evidence_status="INFERRED_UNCERTAIN",
            review_required=True,
            uncertainty_reason=(
                f"Selected CVSS v{selected.cvss_version} ({selected.base_score} from {selected.source_name}) has INFERRED "
                "historical provenance without retained upstream payload; manual verification recommended."
            ),
            has_conflict=has_conflict,
            conflict_details=conflict_details,
            excluded_unknown_metrics=excluded_unknown,
        )

    if unknown_scored:
        return RiskCVSSEvidence(
            cvss_score=None,
            cvss_version=None,
            effective_severity="UNKNOWN",
            cvss_vector=None,
            cvss_source=unknown_scored[0].source_name,
            cvss_versions={},
            selected_provenance=PROVENANCE_UNKNOWN,
            selected_consistency=CONSISTENCY_NOT_COMPARABLE,
            evidence_status="INSUFFICIENT_UNKNOWN_PROVENANCE",
            review_required=True,
            uncertainty_reason=(
                "Only UNKNOWN-provenance CVSS score(s) exist and were excluded from automated numeric escalation; "
                "awaiting verified NVD/vendor CVSS or analyst review."
            ),
            has_conflict=False,
            conflict_details=[],
            excluded_unknown_metrics=excluded_unknown,
        )

    vec_only = select_display_cvss([m for m in metrics if m.vector_string], version_order=CVSS_DISPLAY_VERSION_ORDER)
    eff_sev = (cve.severity or "UNKNOWN").upper()
    return RiskCVSSEvidence(
        cvss_score=None,
        cvss_version=vec_only.cvss_version if vec_only else normalize_cvss_version(cve.cvss_version),
        effective_severity=eff_sev,
        cvss_vector=vec_only.vector_string if vec_only else cve.cvss_vector,
        cvss_source=vec_only.source_name if vec_only else cve.primary_source_name,
        cvss_versions=versions_summary,
        selected_provenance=vec_only.provenance_status if vec_only else PROVENANCE_UNKNOWN,
        selected_consistency=CONSISTENCY_NOT_COMPARABLE,
        evidence_status="MISSING_SCORE_VECTOR_ONLY" if vec_only else "MISSING_CVSS",
        review_required=True,
        uncertainty_reason=(
            "Numeric CVSS base score unavailable (vector-only metric); manual triage recommended."
            if vec_only
            else "Numeric CVSS base score not yet published; conservative baseline applied."
        ),
        has_conflict=False,
        conflict_details=[],
        excluded_unknown_metrics=excluded_unknown,
    )


def resolve_risk_cvss(cve: CVE) -> Tuple[Optional[float], Optional[str], str, Optional[str], Optional[str], Dict[str, Any]]:
    """Backward-compatible wrapper returning the resolved CVSS tuple from resolve_risk_cvss_evidence."""
    ev = resolve_risk_cvss_evidence(cve)
    return ev.cvss_score, ev.cvss_version, ev.effective_severity, ev.cvss_vector, ev.cvss_source, ev.cvss_versions


def compute_risk_for_match(
    match: TechnologyCVEMatch,
    cve: CVE,
    tech: Technology,
) -> Dict[str, Any]:
    """Compute an explainable priority level and risk score using provenance-gated multi-version CVSS policy."""
    if match.match_classification == "NOT_AFFECTED":
        return {
            "priority_level": "Informational",
            "priority_label": "Informational",
            "risk_score": 0.0,
            "factors": {"classification": "NOT_AFFECTED", "cvss_scoring_policy": RISK_CVSS_POLICY_NAME},
            "rationale": "Authoritative version/release evidence confirms package is NOT_AFFECTED.",
        }

    ev = resolve_risk_cvss_evidence(cve)
    cvss = ev.cvss_score
    cvss_ver = ev.cvss_version
    eff_severity = ev.effective_severity
    cvss_src = ev.cvss_source
    cvss_versions = ev.cvss_versions

    # Preserve non-CVSS editorial severity ONLY when CVSS wasn't explicitly excluded for UNKNOWN provenance
    if (
        ev.evidence_status != "INSUFFICIENT_UNKNOWN_PROVENANCE"
        and eff_severity == "UNKNOWN"
        and cve.severity
        and cve.severity != "UNKNOWN"
    ):
        eff_severity = cve.severity
    base_points = (cvss / 10.0) * 50.0 if cvss is not None else 20.0

    # KEV status (+30 points) preserved independently from CVSS provenance
    kev_points = 30.0 if cve.is_kev else 0.0

    # EPSS (+0..15 points)
    epss_points = (cve.epss_score * 15.0) if cve.epss_score is not None else 0.0

    # Match confidence adjustment (confirmed gets full weight; potential/related scaled transparently)
    conf_multiplier = 1.0
    if match.match_classification == "POTENTIAL_MATCH":
        conf_multiplier = 0.82
    elif match.match_classification == "RELATED_MATCH":
        conf_multiplier = 0.55

    # Optional asset criticality & exposure ONLY when explicitly provided (never fabricated)
    crit_points = 0.0
    if tech.asset_criticality == "CRITICAL":
        crit_points = 10.0
    elif tech.asset_criticality == "HIGH":
        crit_points = 6.0
    elif tech.asset_criticality == "MEDIUM":
        crit_points = 3.0

    exp_points = 0.0
    if tech.exposure_status == "INTERNET_FACING":
        exp_points = 10.0
    elif tech.exposure_status == "INTERNAL":
        exp_points = 3.0

    raw_score = (base_points + kev_points + epss_points + crit_points + exp_points) * conf_multiplier
    risk_score = round(min(100.0, raw_score), 2)

    # Determine Priority Level with clear, explainable rules
    reasons = []
    if cve.is_kev:
        reasons.append("Listed in CISA Known Exploited Vulnerabilities (KEV)")
    if cvss is not None:
        ver_tag = f" v{cvss_ver}" if cvss_ver else ""
        other_notes = [
            f"v{ov} {info['score']} ({info['severity']})"
            for ov, info in cvss_versions.items()
            if ov != cvss_ver
        ]
        suffix = f" [also {', '.join(other_notes)}]" if other_notes else ""
        reasons.append(f"CVSS {cvss}{ver_tag} ({eff_severity}, {cvss_src}, {ev.selected_provenance}){suffix}")
    elif ev.evidence_status == "INSUFFICIENT_UNKNOWN_PROVENANCE":
        reasons.append("CVSS evidence excluded (UNKNOWN provenance — manual review or upstream backfill required)")
    elif ev.evidence_status == "MISSING_SCORE_VECTOR_ONLY":
        reasons.append(f"Severity {eff_severity} (CVSS vector present without numeric score — review required)")
    else:
        reasons.append(f"Severity {eff_severity} (CVSS not yet published)")
    if ev.uncertainty_reason:
        reasons.append(ev.uncertainty_reason)
    if cve.epss_score is not None:
        reasons.append(f"EPSS {cve.epss_score:.3f}")
    reasons.append(f"Match classification: {match.match_classification} ({match.version_verification_status})")
    if tech.asset_criticality != "UNKNOWN":
        reasons.append(f"Asset criticality: {tech.asset_criticality}")
    else:
        reasons.append("Asset criticality: UNKNOWN (not fabricated)")
    if tech.exposure_status != "UNKNOWN":
        reasons.append(f"Exposure: {tech.exposure_status}")
    else:
        reasons.append("Exposure: UNKNOWN (no exposure score added)")

    if match.match_classification == "RELATED_MATCH":
        priority = "P4" if (cve.is_kev or (cvss or 0) >= 7.0) else "Informational"
    elif (cve.is_kev and match.match_classification == "CONFIRMED_AFFECTED") or (
        cve.is_kev and (cvss or 0) >= 8.0
    ) or (match.match_classification == "CONFIRMED_AFFECTED" and (cvss or 0) >= 9.0):
        priority = "P1"
    elif cve.is_kev or (cvss or 0) >= 7.0 or eff_severity in ("CRITICAL", "HIGH"):
        priority = "P2"
    elif (cvss or 0) >= 4.0 or eff_severity == "MEDIUM":
        priority = "P3"
    else:
        priority = "P4"

    # Explicit disclaimer: CVSS alone is not proof of exploitability
    if match.match_classification == "POTENTIAL_MATCH":
        reasons.append("Note: Installed version unverified; CVSS/KEV score requires version check before confirming exposure.")

    return {
        "priority_level": priority,
        "priority_label": PRIORITY_LABELS[priority],
        "risk_score": risk_score,
        "factors": {
            "cvss_score": cvss,
            "cvss_version": cvss_ver,
            "cvss_source": cvss_src,
            "cvss_provenance": ev.selected_provenance,
            "cvss_consistency": ev.selected_consistency,
            "evidence_status": ev.evidence_status,
            "review_required": ev.review_required,
            "has_conflict": ev.has_conflict,
            "conflict_details": ev.conflict_details,
            "excluded_unknown_metrics": ev.excluded_unknown_metrics,
            "uncertainty_reason": ev.uncertainty_reason,
            "cvss_scoring_policy": RISK_CVSS_POLICY_NAME,
            "cvss_versions": cvss_versions,
            "severity": eff_severity,
            "is_kev": cve.is_kev,
            "epss_score": cve.epss_score,
            "match_classification": match.match_classification,
            "match_confidence": match.match_confidence_score,
            "asset_criticality": tech.asset_criticality,
            "exposure_status": tech.exposure_status,
        },
        "rationale": "; ".join(reasons),
        "_evidence": ev,
    }


def evaluate_risk_reassessment_dry_run(db: Session) -> Dict[str, Any]:
    """Read-only risk reassessment evaluator comparing current RiskAssessment rows against provenance-gated decisions."""
    matches = db.scalars(select(TechnologyCVEMatch).order_by(TechnologyCVEMatch.id.asc())).all()
    cves = {c.id: c for c in db.scalars(select(CVE).options(selectinload(CVE.cvss_metrics))).all()}
    techs = {t.id: t for t in db.scalars(select(Technology)).all()}
    existing_risks = {r.match_id: r for r in db.scalars(select(RiskAssessment)).all()}

    alerts_by_match: Dict[int, List[str]] = {}
    for al in db.scalars(select(Alert).where(Alert.status == "OPEN")).all():
        alerts_by_match.setdefault(al.match_id, []).append(al.alert_uid)

    diffs: List[Dict[str, Any]] = []
    review_findings: List[Dict[str, Any]] = []
    status_counts: Dict[str, int] = {}
    transition_counts: Dict[str, int] = {}

    for m in matches:
        cve = cves.get(m.cve_pk)
        tech = techs.get(m.technology_id)
        ra = existing_risks.get(m.id)
        if not cve or not tech or not ra:
            continue

        hyp = compute_risk_for_match(m, cve, tech)
        ev: RiskCVSSEvidence = hyp.get("_evidence") or resolve_risk_cvss_evidence(cve)
        status_counts[ev.evidence_status] = status_counts.get(ev.evidence_status, 0) + 1

        stored_p = ra.priority_level
        hyp_p = hyp["priority_level"]
        stored_s = round(float(ra.risk_score), 2)
        hyp_s = round(float(hyp["risk_score"]), 2)
        score_delta = round(hyp_s - stored_s, 2)

        old_r = priority_rank(stored_p)
        new_r = priority_rank(hyp_p)
        if new_r < old_r:
            transition_type = "ALERT_ESCALATED"
        elif new_r > old_r:
            transition_type = "ALERT_DEESCALATED"
        elif abs(score_delta) >= 0.05:
            transition_type = "RISK_SCORE_UPDATED"
        else:
            transition_type = "UNCHANGED"

        has_diff = (stored_p != hyp_p) or abs(score_delta) >= 0.05
        if has_diff:
            transition_counts[transition_type] = transition_counts.get(transition_type, 0) + 1

        explanation_parts = []
        if stored_p != hyp_p or abs(score_delta) >= 0.05:
            explanation_parts.append(f"Priority {stored_p} ({stored_s}) -> {hyp_p} ({hyp_s}) [{transition_type}]")
        else:
            explanation_parts.append(f"Priority/Score unchanged at {hyp_p} ({hyp_s})")
        if ev.uncertainty_reason:
            explanation_parts.append(ev.uncertainty_reason)

        rec = {
            "match_id": m.id,
            "cve_id": cve.cve_id,
            "technology": tech.original_name,
            "match_classification": m.match_classification,
            "is_kev": bool(cve.is_kev),
            "open_alerts": alerts_by_match.get(m.id, []),
            "stored_priority": stored_p,
            "stored_score": stored_s,
            "hypothetical_priority": hyp_p,
            "hypothetical_score": hyp_s,
            "score_delta": score_delta,
            "transition_type": transition_type,
            "selected_source": ev.cvss_source,
            "selected_cvss_score": ev.cvss_score,
            "selected_cvss_version": ev.cvss_version,
            "selected_provenance": ev.selected_provenance,
            "selected_consistency": ev.selected_consistency,
            "evidence_status": ev.evidence_status,
            "review_required": ev.review_required,
            "has_conflict": ev.has_conflict,
            "conflict_details": ev.conflict_details,
            "excluded_unknown_metrics": ev.excluded_unknown_metrics,
            "explanation": "; ".join(explanation_parts),
        }

        if has_diff:
            diffs.append(rec)
        if ev.review_required:
            review_findings.append(rec)

    return {
        "policy": RISK_CVSS_POLICY_NAME,
        "total_evaluated": len(existing_risks),
        "evidence_status_counts": status_counts,
        "transition_counts": transition_counts,
        "diff_count": len(diffs),
        "review_required_count": len(review_findings),
        "diffs": diffs,
        "review_findings": review_findings,
    }


def run_risk_prioritization(db: Session) -> int:
    """Assess or refresh risk priority for all TechnologyCVEMatch records."""
    matches = db.scalars(select(TechnologyCVEMatch)).all()
    cves = {c.id: c for c in db.scalars(select(CVE).options(selectinload(CVE.cvss_metrics))).all()}
    techs = {t.id: t for t in db.scalars(select(Technology)).all()}
    existing_risks = {r.match_id: r for r in db.scalars(select(RiskAssessment)).all()}

    count = 0
    for m in matches:
        cve = cves.get(m.cve_pk)
        tech = techs.get(m.technology_id)
        if not cve or not tech:
            continue
        res = compute_risk_for_match(m, cve, tech)
        ra = existing_risks.get(m.id)
        if ra is None:
            ra = RiskAssessment(
                match_id=m.id,
                priority_level=res["priority_level"],
                priority_label=res["priority_label"],
                risk_score=res["risk_score"],
                factors_json=res["factors"],
                rationale=res["rationale"],
            )
            db.add(ra)
        else:
            ra.priority_level = res["priority_level"]
            ra.priority_label = res["priority_label"]
            ra.risk_score = res["risk_score"]
            ra.factors_json = res["factors"]
            ra.rationale = res["rationale"]
        count += 1
    db.flush()
    return count

