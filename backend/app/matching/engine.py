"""Module E: Intelligent CVE Matching & Evidence Engine.

Matches inventory technologies against CVE affected products using:
- Exact package name
- Normalized package name
- Source package mapping (binary -> source)
- Alias matching
- Vendor + Product matching
- PURL & CPE matching
- Distribution-specific metadata & backport-safe version evaluation

Strictly enforces false-positive prevention and never promotes an unverified
potential match to CONFIRMED_AFFECTED.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.matching.version_eval import evaluate_version_against_range
from app.models.cve import AffectedProduct, CVE
from app.models.inventory import Technology
from app.models.matching import TechnologyCVEMatch


GENERIC_STOPWORDS = {
    "common",
    "core",
    "data",
    "utils",
    "tools",
    "client",
    "server",
    "runtime",
    "agent",
    "driver",
    "drivers",
    "base",
    "minimal",
    "standard",
    "default",
    "unknown",
    "linux",
    "windows",
    "microsoft",
    "ubuntu",
    "debian",
    "python",
    "java",
    "lib",
    "libs",
    "fonts",
    "theme",
    "icons",
    "docs",
    "service",
    "platform",
    "framework",
}


@dataclass
class CandidateScore:
    method: str
    confidence: float
    reason: str
    is_related_only: bool = False


def _match_candidate(tech: Technology, ap: AffectedProduct) -> Optional[CandidateScore]:
    """Compare a single Technology against a single AffectedProduct with strict FP guards."""
    t_orig = tech.original_name.lower()
    t_norm = tech.normalized_name.lower()
    t_src = (tech.source_package_name or "").lower()
    t_prod = tech.product.lower()
    t_vend = tech.vendor.lower()
    t_fam = tech.package_family.lower()

    ap_pkg = (ap.package_name or "").lower()
    ap_prod = (ap.product or "").lower()
    ap_vend = (ap.vendor or "").lower()

    # Guard against matching empty/unknown/generic tokens
    if ap_pkg in GENERIC_STOPWORDS and ap_vend in ("unknown", ""):
        return None
    if len(ap_pkg) < 3 and len(ap_prod) < 3:
        return None

    # 1. PURL exact match
    if tech.purl and ap.purl and tech.purl.lower() == ap.purl.lower():
        return CandidateScore("PURL", 0.98, f"Exact PURL match: {tech.purl}")

    # 2. CPE vendor:product match
    if tech.cpe_hint and ap.cpe_uri:
        t_parts = tech.cpe_hint.split(":")
        a_parts = ap.cpe_uri.split(":")
        if len(t_parts) >= 5 and len(a_parts) >= 5:
            if t_parts[3] == a_parts[3] and t_parts[4] == a_parts[4] and t_parts[4] not in GENERIC_STOPWORDS:
                return CandidateScore("CPE", 0.95, f"CPE vendor/product match ({a_parts[3]}:{a_parts[4]})")

    # 3. Exact package name match
    if ap_pkg not in ("unknown", "") and ap_pkg not in GENERIC_STOPWORDS:
        if t_orig == ap_pkg:
            return CandidateScore("EXACT_PACKAGE", 0.96, f"Exact package name match '{ap.package_name}'")
        if t_norm == ap_pkg:
            return CandidateScore("NORMALIZED_PACKAGE", 0.92, f"Normalized package name match '{ap.package_name}'")

    # 4. Distro binary -> source package mapping
    if t_src and t_src not in GENERIC_STOPWORDS and ap_pkg == t_src:
        return CandidateScore(
            "DISTRO_SOURCE",
            0.90,
            f"Binary package '{tech.original_name}' maps to source package '{ap.package_name}'",
        )

    # 5. Vendor + Product exact match
    if (
        t_vend not in ("unknown", "")
        and t_prod not in ("unknown", "")
        and t_prod not in GENERIC_STOPWORDS
        and ap_vend == t_vend
        and ap_prod == t_prod
    ):
        return CandidateScore("VENDOR_PRODUCT", 0.93, f"Vendor & product match ({t_vend}:{t_prod})")

    # 6. Curated Aliases
    for alias in tech.aliases:
        al = alias.alias_name.lower()
        if al in GENERIC_STOPWORDS or len(al) < 3:
            continue
        if alias.alias_type == "VENDOR_PRODUCT" and f"{ap_vend}:{ap_prod}" == al:
            return CandidateScore("ALIAS", 0.90, f"Vendor:product alias '{al}' matched")
        if alias.alias_type in ("SOURCE_PKG", "NORMALIZED", "CPE_PRODUCT") and (ap_pkg == al or ap_prod == al):
            return CandidateScore("ALIAS", min(alias.confidence, 0.88), f"Alias '{al}' ({alias.alias_type}) matched")

    # 7. Package family related match (only for non-generic families, capped at RELATED_MATCH)
    if t_fam not in ("unknown", "") and t_fam not in GENERIC_STOPWORDS and len(t_fam) >= 4:
        if ap_prod == t_fam and ap_vend == t_vend and t_vend != "unknown":
            return CandidateScore(
                "VENDOR_PRODUCT",
                0.70,
                f"Package family '{t_fam}' matches vendor '{t_vend}' product '{ap_prod}'",
                is_related_only=True,
            )

    return None


def _is_distro_managed(tech: Technology) -> bool:
    clue = (tech.os_clue or "").lower()
    mgr = (tech.package_manager_clue or "").lower()
    low_name = tech.original_name.lower()
    return (
        any(k in clue for k in ("ubuntu", "debian", "suse", "rhel", "rpm", "dpkg", "alpine", "rocky", "almalinux", "centos", "fedora"))
        or any(k in mgr for k in ("dpkg", "apt", "rpm", "apk", "dnf", "yum"))
        or low_name.startswith(("linux-", "lib", "python3-", "openssh-", "apache2", "samba-"))
    )


def _is_distro_ecosystem_compatible(tech_os: str, ap_eco: str, ap_distro_release: Optional[str]) -> bool:
    """Reject cross-OS / cross-distro advisory mismatches."""
    if not tech_os or tech_os == "unknown":
        return True
    if "windows" in tech_os and ap_eco in ("ubuntu", "debian", "redhat", "rhel", "alpine", "centos", "fedora"):
        return False
    is_linux_os = any(d in tech_os for d in ("ubuntu", "debian", "redhat", "rhel", "centos", "fedora", "alpine", "linux"))
    if is_linux_os and ap_eco == "windows":
        return False
    if any(d in tech_os for d in ("ubuntu", "debian")) and ap_eco in ("redhat", "rhel", "alpine", "centos", "fedora"):
        return False
    if any(d in tech_os for d in ("redhat", "rhel", "centos", "fedora")) and ap_eco in ("ubuntu", "debian", "alpine"):
        return False
    if "alpine" in tech_os and ap_eco in ("ubuntu", "debian", "redhat", "rhel"):
        return False
    if ap_distro_release:
        rel_low = ap_distro_release.strip().lower()
        for codename in ("focal", "jammy", "noble", "bionic", "bullseye", "bookworm", "trixie"):
            if codename in tech_os and rel_low != codename:
                return False
    return True


def evaluate_match(tech: Technology, cve: CVE) -> Optional[Tuple[str, str, float, str, dict, str, Optional[int]]]:
    """Evaluate a single (Technology, CVE) pair across all affected_products.

    Returns None if unrelated, else:
    (classification, method, confidence, version_verification_status, evidence_json, rationale, affected_product_id)
    """
    tech_os = (tech.os_clue or "").lower()
    is_distro = _is_distro_managed(tech)
    best_candidate: Optional[Tuple[float, CandidateScore, AffectedProduct]] = None
    for ap in cve.affected_products:
        ap_eco = (ap.ecosystem or "").lower()
        if not _is_distro_ecosystem_compatible(tech_os, ap_eco, ap.distro_release):
            continue
        cand = _match_candidate(tech, ap)
        if cand is not None:
            # Prefer authoritative distro advisories matching a distro package over generic NVD CPE ties
            distro_bonus = 0.03 if (is_distro and ap_eco in ("ubuntu", "debian", "redhat", "rhel", "alpine")) else 0.0
            rank_score = cand.confidence + distro_bonus
            if best_candidate is None or rank_score > best_candidate[0]:
                best_candidate = (rank_score, cand, ap)

    if best_candidate is None:
        return None

    _, cand, ap = best_candidate

    if cand.is_related_only:
        classification = "RELATED_MATCH"
        ver_status = "ECOSYSTEM_RELATION_ONLY"
        ver_reason = "Related package family/ecosystem; direct installation of affected artifact not established."
    else:
        outcome, ver_reason = evaluate_version_against_range(
            tech.installed_version,
            tech.version_status,
            ap.ecosystem,
            start_inc=ap.version_start_including,
            start_exc=ap.version_start_excluding,
            end_inc=ap.version_end_including,
            end_exc=ap.version_end_excluding,
            fixed_version=ap.fixed_version,
            affected_status=ap.affected_status,
            is_distro_package=is_distro,
        )

        if outcome == "AFFECTED_CONFIRMED" and tech.version_status == "EXPLICIT_VERIFIED":
            classification = "CONFIRMED_AFFECTED"
            ver_status = "VERIFIED_AFFECTED"
        elif outcome == "AFFECTED_CONFIRMED" and tech.version_status == "EMBEDDED_IN_NAME" and not is_distro:
            classification = "CONFIRMED_AFFECTED"
            ver_status = "EMBEDDED_VERSION_AFFECTED"
        elif outcome == "NOT_AFFECTED_CONFIRMED":
            classification = "NOT_AFFECTED"
            ver_status = "VERIFIED_NOT_AFFECTED"
        elif tech.version_status in ("STALE", "INVALID", "IMPORTED_NAME_ONLY", "UNKNOWN") or outcome == "MISSING_VERSION":
            classification = "POTENTIAL_MATCH"
            ver_status = "MISSING_INSTALLED_VERSION" if tech.version_status in ("UNKNOWN", "IMPORTED_NAME_ONLY") else f"UNVERIFIED_{tech.version_status}"
        elif outcome == "BACKPORT_UNCERTAIN":
            classification = "POTENTIAL_MATCH"
            ver_status = "BACKPORT_FIX_POSSIBLE"
        else:
            classification = "POTENTIAL_MATCH"
            ver_status = "RANGE_INCOMPARABLE"

    evidence_available = [f"package:{tech.original_name}", f"advisory:{ap.source_name}:{cve.cve_id}"]
    if tech.version_status == "EXPLICIT_VERIFIED":
        evidence_available.append(f"verified_version:{tech.installed_version}")
    elif tech.version_status == "EMBEDDED_IN_NAME":
        evidence_available.append(f"embedded_name_version:{tech.installed_version}")
    if tech.os_clue_confidence == "VERIFIED":
        evidence_available.append(f"verified_os:{tech.os_clue}")

    evidence_missing = []
    if tech.version_status in ("UNKNOWN", "IMPORTED_NAME_ONLY", "STALE", "INVALID"):
        evidence_missing.append("installed_version")
    if tech.os_clue_confidence != "VERIFIED":
        evidence_missing.append("verified_operating_system")
    if tech.host_identifier == "UNKNOWN":
        evidence_missing.append("host_identifier")
    if tech.asset_criticality == "UNKNOWN":
        evidence_missing.append("asset_criticality")
    if tech.exposure_status == "UNKNOWN":
        evidence_missing.append("exposure_status")

    evidence = {
        "technology_original_name": tech.original_name,
        "technology_normalized_name": tech.normalized_name,
        "technology_vendor": tech.vendor,
        "technology_product": tech.product,
        "installed_version": tech.installed_version,
        "version_status": tech.version_status,
        "os_clue": tech.os_clue,
        "cve_id": cve.cve_id,
        "matched_source": ap.source_name,
        "matched_ecosystem": ap.ecosystem,
        "matched_distro_release": ap.distro_release,
        "matched_package": ap.package_name,
        "matched_vendor": ap.vendor,
        "matched_product": ap.product,
        "version_bounds": {
            "start_including": ap.version_start_including,
            "start_excluding": ap.version_start_excluding,
            "end_including": ap.version_end_including,
            "end_excluding": ap.version_end_excluding,
            "fixed_version": ap.fixed_version,
            "affected_status": ap.affected_status,
        },
        "evidence_available": evidence_available,
        "evidence_missing": evidence_missing,
        "match_reason": cand.reason,
        "version_evaluation_reason": ver_reason,
    }

    rationale = f"{cand.reason}. {ver_reason}"
    return (
        classification,
        cand.method,
        cand.confidence,
        ver_status,
        evidence,
        rationale,
        ap.id,
    )


def run_matching_engine(db: Session, cve_ids: Optional[List[str]] = None) -> Dict[str, int]:
    """Run matching across active technologies and CVEs, storing full evidence."""
    techs = db.scalars(
        select(Technology)
        .options(selectinload(Technology.aliases))
        .where(Technology.active_in_latest_import == True)  # noqa: E712
    ).all()

    cve_stmt = select(CVE).options(selectinload(CVE.affected_products))
    if cve_ids:
        cve_stmt = cve_stmt.where(CVE.cve_id.in_(cve_ids))
    cves = db.scalars(cve_stmt).all()

    # Build quick lookup index by normalized token -> list[Technology] to avoid O(7042 * N) full scan
    token_index: Dict[str, List[Technology]] = {}
    for t in techs:
        keys = {
            t.original_name.lower(),
            t.normalized_name.lower(),
            t.product.lower(),
            t.package_family.lower(),
        }
        if t.source_package_name:
            keys.add(t.source_package_name.lower())
        for al in t.aliases:
            keys.add(al.alias_name.lower())
            if ":" in al.alias_name:
                keys.add(al.alias_name.split(":", 1)[1].lower())
        for k in keys:
            if k and k not in GENERIC_STOPWORDS and k != "unknown":
                token_index.setdefault(k, []).append(t)

    existing_stmt = select(TechnologyCVEMatch)
    if cve_ids:
        target_pks = [c.id for c in cves]
        existing_stmt = existing_stmt.where(TechnologyCVEMatch.cve_pk.in_(target_pks or [-1]))
    existing_matches = {
        (m.technology_id, m.cve_pk): m
        for m in db.scalars(existing_stmt).all()
    }

    stats = {"evaluated_pairs": 0, "created": 0, "updated": 0}
    for cve in cves:
        if (getattr(cve, "record_status", "ACTIVE") or "ACTIVE").upper() in ("REJECTED", "WITHDRAWN"):
            for (_tid, cid), m in existing_matches.items():
                if cid == cve.id and m.match_classification != "NOT_AFFECTED":
                    m.match_classification = "NOT_AFFECTED"
                    m.version_verification_status = f"CVE_{cve.record_status.upper()}"
                    m.rationale = f"CVE record is marked {cve.record_status}; package cleared."
                    stats["updated"] += 1
            continue

        candidate_techs: Dict[int, Technology] = {}
        for ap in cve.affected_products:
            for tok in ((ap.package_name or "").lower(), (ap.product or "").lower()):
                for t in token_index.get(tok, []):
                    candidate_techs[t.id] = t

        for tech in candidate_techs.values():
            stats["evaluated_pairs"] += 1
            res = evaluate_match(tech, cve)
            if res is None:
                continue
            classification, method, conf, ver_status, evidence, rationale, ap_id = res
            existing = existing_matches.get((tech.id, cve.id))
            if existing is None:
                m = TechnologyCVEMatch(
                    technology_id=tech.id,
                    cve_pk=cve.id,
                    affected_product_id=ap_id,
                    match_classification=classification,
                    match_method=method,
                    match_confidence_score=conf,
                    version_verification_status=ver_status,
                    evidence_json=evidence,
                    rationale=rationale,
                )
                db.add(m)
                existing_matches[(tech.id, cve.id)] = m
                stats["created"] += 1
            else:
                existing.affected_product_id = ap_id
                existing.match_classification = classification
                existing.match_method = method
                existing.match_confidence_score = conf
                existing.version_verification_status = ver_status
                existing.evidence_json = evidence
                existing.rationale = rationale
                stats["updated"] += 1

    db.flush()
    return stats

