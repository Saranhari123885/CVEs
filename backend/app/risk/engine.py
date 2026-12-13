"""Module F: Explainable Risk Prioritization Engine.

Computes P1 (Critical), P2 (High), P3 (Medium), P4 (Low), and Informational
using CVSS, severity, CISA KEV, EPSS, match confidence, and optional asset
criticality/exposure (without ever fabricating missing values).
"""

from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.cve import CVE
from app.models.inventory import Technology
from app.models.matching import RiskAssessment, TechnologyCVEMatch


PRIORITY_LABELS = {
    "P1": "Critical",
    "P2": "High",
    "P3": "Medium",
    "P4": "Low",
    "Informational": "Informational",
}


def compute_risk_for_match(
    match: TechnologyCVEMatch,
    cve: CVE,
    tech: Technology,
) -> Dict[str, Any]:
    """Compute an explainable priority level and risk score."""
    if match.match_classification == "NOT_AFFECTED":
        return {
            "priority_level": "Informational",
            "priority_label": "Informational",
            "risk_score": 0.0,
            "factors": {"classification": "NOT_AFFECTED"},
            "rationale": "Authoritative version/release evidence confirms package is NOT_AFFECTED.",
        }

    # Base score from CVSS (0..10 -> 0..50 points)
    cvss = cve.cvss_score
    base_points = (cvss / 10.0) * 50.0 if cvss is not None else 20.0

    # KEV status (+30 points)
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
        reasons.append(f"CVSS {cvss} ({cve.severity})")
    else:
        reasons.append(f"Severity {cve.severity} (CVSS not yet published)")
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
    elif cve.is_kev or (cvss or 0) >= 7.0 or cve.severity in ("CRITICAL", "HIGH"):
        priority = "P2"
    elif (cvss or 0) >= 4.0 or cve.severity == "MEDIUM":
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
            "severity": cve.severity,
            "is_kev": cve.is_kev,
            "epss_score": cve.epss_score,
            "match_classification": match.match_classification,
            "match_confidence": match.match_confidence_score,
            "asset_criticality": tech.asset_criticality,
            "exposure_status": tech.exposure_status,
        },
        "rationale": "; ".join(reasons),
    }


def run_risk_prioritization(db: Session) -> int:
    """Assess or refresh risk priority for all TechnologyCVEMatch records."""
    matches = db.scalars(select(TechnologyCVEMatch)).all()
    cves = {c.id: c for c in db.scalars(select(CVE)).all()}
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

