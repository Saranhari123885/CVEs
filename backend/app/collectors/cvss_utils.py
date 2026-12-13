"""Shared multi-version CVSS validation, normalization, source precedence, and display-selection policy."""

from dataclasses import dataclass
from datetime import datetime, timezone
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple


CVSS_DISPLAY_VERSION_ORDER: Tuple[str, ...] = ("3.1", "4.0", "3.0", "2.0")
CVSS_DISPLAY_POLICY_NAME = "CVSS_V31_PRIMARY_THEN_V40_BY_SOURCE_PRECEDENCE"
CVSS_DISPLAY_POLICY_DESCRIPTION = (
    "Select primary display score by version priority (3.1 > 4.0 > 3.0 > 2.0), preferring scored "
    "metrics over unscored vectors and ordering sources as NVD > REDHAT_RHSA > GITHUB_GHSA > "
    "MSRC > UBUNTU_USN > OSV while retaining all CVSS versions and sources independently."
)

CVSS_SOURCE_PRECEDENCE: Dict[str, int] = {
    "NVD": 0,
    "REDHAT_RHSA": 1,
    "GITHUB_GHSA": 2,
    "MSRC": 3,
    "UBUNTU_USN": 4,
    "OSV": 5,
    "CISA_KEV": 6,
    "DEBIAN_TRACKER": 7,
}

CVSS_METRIC_TYPE_PRECEDENCE: Dict[str, int] = {
    "Primary": 0,
    "Vendor": 1,
    "Secondary": 2,
}

PROVENANCE_VERIFIED = "VERIFIED"
PROVENANCE_INFERRED = "INFERRED"
PROVENANCE_UNKNOWN = "UNKNOWN"
PROVENANCE_CONFLICTED = "CONFLICTED"  # Legacy pre-split alias retained for migration compatibility only
PROVENANCE_STATUSES: Tuple[str, ...] = (
    PROVENANCE_VERIFIED,
    PROVENANCE_INFERRED,
    PROVENANCE_UNKNOWN,
)
PROVENANCE_TRUST_RANK: Dict[str, int] = {
    PROVENANCE_VERIFIED: 0,
    PROVENANCE_INFERRED: 1,
    PROVENANCE_UNKNOWN: 2,
}

CONSISTENCY_CONSISTENT = "CONSISTENT"
CONSISTENCY_CONFLICTED = "CONFLICTED"
CONSISTENCY_NOT_COMPARABLE = "NOT_COMPARABLE"
CONSISTENCY_STATUSES: Tuple[str, ...] = (
    CONSISTENCY_CONSISTENT,
    CONSISTENCY_CONFLICTED,
    CONSISTENCY_NOT_COMPARABLE,
)
NON_CVSS_SOURCES = frozenset({"CISA_KEV", "DEBIAN_TRACKER"})
VECTOR_ONLY_SOURCES = frozenset({"OSV"})

_CVSS40_RE = re.compile(
    r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]"
    r"/VC:[NLH]/VI:[NLH]/VA:[NLH]/SC:[NLH]/SI:[NLH]/SA:[NLH]"
    r"(?:/[A-Za-z0-9:._-]+)*$"
)
_CVSS3X_RE = re.compile(
    r"^CVSS:3\.(?P<minor>[01])/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]"
    r"/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH](?:/[A-Za-z0-9:._-]+)*$"
)
_CVSS20_RE = re.compile(
    r"^(?:CVSS:2\.0/)?\(?AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]\)?"
    r"(?:/[A-Za-z0-9:._-]+)*$"
)


@dataclass
class NormalizedCVSSMetric:
    """Single source-attributed CVSS score/vector record for one scoring version."""

    cvss_version: str  # "4.0", "3.1", "3.0", "2.0"
    source_name: str
    metric_type: str = "Primary"
    base_score: Optional[float] = None
    severity: str = "UNKNOWN"
    vector_string: Optional[str] = None
    published_at: Optional[datetime] = None
    source_updated_at: Optional[datetime] = None
    provenance_status: str = PROVENANCE_VERIFIED
    provenance_reason: Optional[str] = None
    consistency_status: str = CONSISTENCY_NOT_COMPARABLE


def severity_from_cvss(score: Optional[float]) -> str:
    """Derive qualitative severity string strictly from a numeric CVSS base score."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def calculate_cvss3_base_score(vector: Optional[str]) -> Optional[float]:
    """Deterministically compute CVSS v3.0 or v3.1 Base Score per FIRST.org specification."""
    if not vector or not isinstance(vector, str):
        return None
    vec = vector.strip()
    if not (vec.startswith("CVSS:3.0/") or vec.startswith("CVSS:3.1/")):
        return None
    parts = dict(p.split(":", 1) for p in vec.split("/")[1:] if ":" in p)
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(k not in parts for k in required):
        return None
    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts["AV"])
    ac_w = {"L": 0.77, "H": 0.44}.get(parts["AC"])
    scope = parts["S"]
    pr_w = {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.50},
    }.get(scope, {}).get(parts["PR"])
    ui_w = {"N": 0.85, "R": 0.62}.get(parts["UI"])
    cia = {"N": 0.0, "L": 0.22, "H": 0.56}
    c_w, i_w, a_w = cia.get(parts["C"]), cia.get(parts["I"]), cia.get(parts["A"])
    if None in (av_w, ac_w, pr_w, ui_w, c_w, i_w, a_w):
        return None
    iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w))
    if iss <= 0.0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploit = 8.22 * av_w * ac_w * pr_w * ui_w
    raw = (impact + exploit) if scope == "U" else (1.08 * (impact + exploit))
    raw = min(raw, 10.0)
    # FIRST.org Roundup(x) = smallest number >= x to 1 decimal place
    return min(10.0, math.ceil((raw - 1e-6) * 10.0) / 10.0)


def parse_cvss_score(raw: Any) -> Optional[float]:
    """Parse and range-validate a CVSS numeric score (0.0..10.0), or return None."""
    if raw is None or isinstance(raw, bool):
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        val = round(float(s), 1)
    except (ValueError, TypeError):
        return None
    if not math.isfinite(val) or val < 0.0 or val > 10.0:
        return None
    return val


def normalize_cvss_version(raw_ver: Optional[str]) -> Optional[str]:
    """Normalize known CVSS version labels into '4.0', '3.1', '3.0', or '2.0'."""
    if not raw_ver:
        return None
    v = str(raw_ver).strip().upper()
    if v in ("4", "4.0", "V4", "V4.0", "CVSS_V4", "CVSS_V40"):
        return "4.0"
    if v in ("3.1", "3", "V3", "V3.1", "CVSS_V3", "CVSS_V31"):
        return "3.1"
    if v in ("3.0", "V3.0", "CVSS_V30"):
        return "3.0"
    if v in ("2.0", "2", "V2", "V2.0", "CVSS_V2"):
        return "2.0"
    return None


def validate_cvss_vector(
    raw_vector: Optional[str],
    *,
    expected_version: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Validate CVSS vector string and detect version without fabricating malformed inputs."""
    exp_norm = normalize_cvss_version(expected_version)
    if not raw_vector or not isinstance(raw_vector, str):
        return None, exp_norm
    vec = raw_vector.strip()
    if not vec:
        return None, exp_norm

    if _CVSS40_RE.match(vec):
        if exp_norm and exp_norm != "4.0":
            return None, exp_norm
        return vec, "4.0"

    m3 = _CVSS3X_RE.match(vec)
    if m3:
        detected = f"3.{m3.group('minor')}"
        if exp_norm and exp_norm not in ("3.0", "3.1"):
            return None, exp_norm
        if exp_norm and exp_norm != detected and expected_version in ("3.0", "3.1"):
            return None, exp_norm
        return vec, detected

    if _CVSS20_RE.match(vec):
        if exp_norm and exp_norm != "2.0":
            return None, exp_norm
        return vec, "2.0"

    return None, exp_norm


def _iso_or_none(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _parse_iso_dt(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except ValueError:
        return None


def _metric_rank(m: NormalizedCVSSMetric) -> Tuple[int, int, int, int]:
    """Lower tuple sorts first within a version group (scored first, authoritative source, Primary)."""
    unscored = 1 if m.base_score is None else 0
    src_rank = CVSS_SOURCE_PRECEDENCE.get((m.source_name or "").upper(), 50)
    type_rank = CVSS_METRIC_TYPE_PRECEDENCE.get(m.metric_type or "Primary", 5)
    no_vec = 1 if not m.vector_string else 0
    return (unscored, src_rank, type_rank, no_vec)


def metric_from_orm(row: Any) -> NormalizedCVSSMetric:
    """Convert a CVECVSSMetric ORM row (or duck-typed object) into NormalizedCVSSMetric."""
    raw_prov = str(getattr(row, "provenance_status", None) or PROVENANCE_INFERRED).upper()
    raw_cons = str(getattr(row, "consistency_status", None) or CONSISTENCY_NOT_COMPARABLE).upper()
    if raw_prov == PROVENANCE_CONFLICTED:
        raw_prov = PROVENANCE_VERIFIED
        if raw_cons == CONSISTENCY_NOT_COMPARABLE:
            raw_cons = CONSISTENCY_CONFLICTED
    if raw_prov not in PROVENANCE_STATUSES:
        raw_prov = PROVENANCE_INFERRED
    if raw_cons not in CONSISTENCY_STATUSES:
        raw_cons = CONSISTENCY_NOT_COMPARABLE
    return NormalizedCVSSMetric(
        cvss_version=row.cvss_version,
        source_name=row.source_name,
        metric_type=getattr(row, "metric_type", "Primary") or "Primary",
        base_score=getattr(row, "base_score", None),
        severity=(getattr(row, "severity", None) or severity_from_cvss(getattr(row, "base_score", None))).upper(),
        vector_string=getattr(row, "vector_string", None),
        published_at=getattr(row, "published_at", None),
        source_updated_at=getattr(row, "source_updated_at", None),
        provenance_status=raw_prov,
        provenance_reason=getattr(row, "provenance_reason", None),
        consistency_status=raw_cons,
    )


def reconcile_cvss_provenance(metrics: List[NormalizedCVSSMetric]) -> List[NormalizedCVSSMetric]:
    """Evaluate cross-source consistency per CVSS version without mutating VERIFIED provenance."""
    for m in metrics:
        if m.provenance_status == PROVENANCE_CONFLICTED:
            m.provenance_status = PROVENANCE_VERIFIED

    by_ver: Dict[str, List[NormalizedCVSSMetric]] = {}
    for m in metrics:
        by_ver.setdefault(m.cvss_version, []).append(m)

    for _ver, group in by_ver.items():
        verified_scored = [
            m
            for m in group
            if m.provenance_status == PROVENANCE_VERIFIED and m.base_score is not None
        ]
        if len(verified_scored) >= 2:
            distinct_scores = {round(float(m.base_score), 1) for m in verified_scored if m.base_score is not None}
            group_consistency = CONSISTENCY_CONFLICTED if len(distinct_scores) > 1 else CONSISTENCY_CONSISTENT
        else:
            group_consistency = CONSISTENCY_NOT_COMPARABLE

        verified_ids = {id(m) for m in verified_scored}
        for m in group:
            m.consistency_status = group_consistency if id(m) in verified_ids else CONSISTENCY_NOT_COMPARABLE
    return metrics


def summarize_cvss_provenance(
    metrics: Iterable[NormalizedCVSSMetric],
    selected: Optional[NormalizedCVSSMetric] = None,
) -> Dict[str, Any]:
    """Summarize metric provenance and cross-source consistency across stored CVSS versions."""
    m_list = list(metrics)
    counts: Dict[str, int] = {st: 0 for st in PROVENANCE_STATUSES}
    consistency_counts: Dict[str, int] = {st: 0 for st in CONSISTENCY_STATUSES}
    conflicting_vers: List[str] = []
    for m in m_list:
        st = m.provenance_status if m.provenance_status in counts else PROVENANCE_INFERRED
        counts[st] += 1
        cs = m.consistency_status if m.consistency_status in consistency_counts else CONSISTENCY_NOT_COMPARABLE
        consistency_counts[cs] += 1
        if cs == CONSISTENCY_CONFLICTED and m.cvss_version not in conflicting_vers:
            conflicting_vers.append(m.cvss_version)

    has_conflict = bool(conflicting_vers)
    if not m_list:
        overall = PROVENANCE_UNKNOWN
    elif selected is not None and selected.provenance_status in counts:
        overall = selected.provenance_status
    elif counts[PROVENANCE_VERIFIED] > 0:
        overall = PROVENANCE_VERIFIED
    elif counts[PROVENANCE_INFERRED] > 0:
        overall = PROVENANCE_INFERRED
    else:
        overall = PROVENANCE_UNKNOWN

    if has_conflict:
        overall_consistency = CONSISTENCY_CONFLICTED
    elif consistency_counts[CONSISTENCY_CONSISTENT] > 0:
        overall_consistency = CONSISTENCY_CONSISTENT
    else:
        overall_consistency = CONSISTENCY_NOT_COMPARABLE

    return {
        "overall_status": overall,
        "consistency_status": overall_consistency,
        "selected_provenance": selected.provenance_status if selected is not None else None,
        "selected_consistency": selected.consistency_status if selected is not None else None,
        "has_conflict": has_conflict,
        "conflicting_versions": sorted(conflicting_vers),
        "counts": counts,
        "consistency_counts": consistency_counts,
    }


def select_display_cvss(
    metrics: Iterable[NormalizedCVSSMetric],
    *,
    version_order: Tuple[str, ...] = CVSS_DISPLAY_VERSION_ORDER,
) -> Optional[NormalizedCVSSMetric]:
    """Pick the single representative CVSS metric according to the documented display-selection policy."""
    metric_list = [m for m in metrics if m.cvss_version in version_order]
    if not metric_list:
        return None

    for ver in version_order:
        scored = [m for m in metric_list if m.cvss_version == ver and m.base_score is not None]
        if scored:
            scored.sort(key=_metric_rank)
            return scored[0]

    # Fall back to unscored vector if no numeric scores exist yet
    for ver in version_order:
        unscored = [m for m in metric_list if m.cvss_version == ver]
        if unscored:
            unscored.sort(key=_metric_rank)
            return unscored[0]
    return None


def build_cvss_details_map(metrics: Iterable[NormalizedCVSSMetric]) -> Optional[Dict[str, Any]]:
    """Build per-version CVSS summary map keyed strictly by CVSS version ('4.0', '3.1', '3.0', '2.0')."""
    by_ver: Dict[str, List[NormalizedCVSSMetric]] = {}
    for m in metrics:
        ver = normalize_cvss_version(m.cvss_version)
        if not ver:
            continue
        by_ver.setdefault(ver, []).append(m)

    if not by_ver:
        return None

    details: Dict[str, Any] = {}
    for ver in ("4.0", "3.1", "3.0", "2.0"):
        group = by_ver.get(ver)
        if not group:
            continue
        ordered = sorted(group, key=_metric_rank)
        winner = ordered[0]
        sources_map: Dict[str, Dict[str, Any]] = {}
        for gm in ordered:
            key = gm.source_name if gm.source_name not in sources_map else f"{gm.source_name}:{gm.metric_type}"
            sources_map[key] = {
                "score": gm.base_score,
                "severity": gm.severity,
                "vector": gm.vector_string,
                "source": gm.source_name,
                "metric_type": gm.metric_type,
                "provenance": gm.provenance_status,
                "consistency": gm.consistency_status,
                "provenance_reason": gm.provenance_reason,
                "published_at": _iso_or_none(gm.published_at),
                "updated_at": _iso_or_none(gm.source_updated_at),
            }
        ver_has_conflict = any(gm.consistency_status == CONSISTENCY_CONFLICTED for gm in group)
        ver_consistency = (
            CONSISTENCY_CONFLICTED
            if ver_has_conflict
            else (
                CONSISTENCY_CONSISTENT
                if any(gm.consistency_status == CONSISTENCY_CONSISTENT for gm in group)
                else CONSISTENCY_NOT_COMPARABLE
            )
        )
        details[ver] = {
            "score": winner.base_score,
            "severity": winner.severity,
            "vector": winner.vector_string,
            "source": winner.source_name,
            "metric_type": winner.metric_type,
            "provenance": winner.provenance_status,
            "consistency": ver_consistency,
            "has_conflict": ver_has_conflict,
            "published_at": _iso_or_none(winner.published_at),
            "updated_at": _iso_or_none(winner.source_updated_at),
            "sources": sources_map,
        }
    return details or None


def serialize_cvss_metrics_list(
    metrics: Iterable[NormalizedCVSSMetric],
    selected: Optional[NormalizedCVSSMetric] = None,
) -> List[Dict[str, Any]]:
    """Serialize all stored CVSS metrics ordered by version preference and source precedence."""
    ver_rank = {v: i for i, v in enumerate(CVSS_DISPLAY_VERSION_ORDER)}
    ordered = sorted(metrics, key=lambda m: (ver_rank.get(m.cvss_version, 99), _metric_rank(m)))
    return [
        {
            "cvss_version": m.cvss_version,
            "score": m.base_score,
            "severity": m.severity,
            "vector": m.vector_string,
            "source": m.source_name,
            "metric_type": m.metric_type,
            "provenance_status": m.provenance_status,
            "consistency_status": m.consistency_status,
            "provenance_reason": m.provenance_reason,
            "published_at": _iso_or_none(m.published_at),
            "updated_at": _iso_or_none(m.source_updated_at),
            "is_primary_display": bool(
                selected is not None
                and m.cvss_version == selected.cvss_version
                and m.source_name == selected.source_name
                and m.metric_type == selected.metric_type
            ),
        }
        for m in ordered
    ]


def extract_redhat_cvss_metrics(
    item: Dict[str, Any],
    *,
    published_at: Optional[datetime] = None,
    updated_at: Optional[datetime] = None,
) -> List[NormalizedCVSSMetric]:
    """Extract validated CVSS v4/v3/v2 metrics from Red Hat list or detail API payloads."""
    out: List[NormalizedCVSSMetric] = []
    pub_dt = published_at or _parse_iso_dt(item.get("public_date"))

    # Support both flat Red Hat search list keys and nested single-CVE API dicts
    raw_cvss4 = item.get("cvss4")
    raw_cvss3 = item.get("cvss3")
    raw_cvss2 = item.get("cvss")
    cvss4_obj: Dict[str, Any] = raw_cvss4 if isinstance(raw_cvss4, dict) else {}
    cvss3_obj: Dict[str, Any] = raw_cvss3 if isinstance(raw_cvss3, dict) else {}
    cvss2_obj: Dict[str, Any] = raw_cvss2 if isinstance(raw_cvss2, dict) else {}

    candidates = [
        (
            "4.0",
            item.get("cvss4_score") or cvss4_obj.get("cvss4_base_score"),
            item.get("cvss4_scoring_vector") or cvss4_obj.get("cvss4_scoring_vector"),
        ),
        (
            "3.1",
            item.get("cvss3_score") or cvss3_obj.get("cvss3_base_score"),
            item.get("cvss3_scoring_vector") or cvss3_obj.get("cvss3_scoring_vector"),
        ),
        (
            "2.0",
            item.get("cvss_score") or cvss2_obj.get("cvss_base_score"),
            item.get("cvss_scoring_vector") or cvss2_obj.get("cvss_scoring_vector"),
        ),
    ]

    for default_ver, raw_score, raw_vec in candidates:
        score = parse_cvss_score(raw_score)
        clean_vec, detected_ver = validate_cvss_vector(
            raw_vec if isinstance(raw_vec, str) else None,
            expected_version=None if default_ver == "3.1" else default_ver,
        )
        # Validate version compatibility for cvss3 slot (allow 3.0 or 3.1 only)
        if default_ver == "3.1" and detected_ver not in (None, "3.0", "3.1"):
            clean_vec = None
            detected_ver = None

        ver = detected_ver or default_ver
        if score is None and clean_vec is None:
            continue
        out.append(
            NormalizedCVSSMetric(
                cvss_version=ver,
                source_name="REDHAT_RHSA",
                metric_type="Vendor",
                base_score=score,
                severity=severity_from_cvss(score),
                vector_string=clean_vec,
                published_at=pub_dt,
                source_updated_at=updated_at,
            )
        )
    return out
