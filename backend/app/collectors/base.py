"""Base CVE Collector with ETag/Last-Modified caching, backoff, and upsert."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import logging
import random
import time
from typing import Any, Callable, List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.cvss_utils import (
    CONSISTENCY_NOT_COMPARABLE,
    NON_CVSS_SOURCES,
    PROVENANCE_CONFLICTED,
    PROVENANCE_INFERRED,
    PROVENANCE_STATUSES,
    PROVENANCE_VERIFIED,
    VECTOR_ONLY_SOURCES,
    NormalizedCVSSMetric,
    build_cvss_details_map,
    metric_from_orm,
    normalize_cvss_version,
    parse_cvss_score,
    reconcile_cvss_provenance,
    select_display_cvss,
    severity_from_cvss,
    validate_cvss_vector,
)
from app.core.config import get_settings
from app.models.cve import AffectedProduct, CVE, CVECVSSMetric, VulnerabilitySource


logger = logging.getLogger(__name__)


@dataclass
class NormalizedAffectedProduct:
    source_name: str
    source_record_id: Optional[str] = None
    vendor: str = "UNKNOWN"
    product: str = "UNKNOWN"
    package_name: str = "UNKNOWN"
    ecosystem: str = "UNKNOWN"
    distro_release: Optional[str] = None
    cpe_uri: Optional[str] = None
    purl: Optional[str] = None
    version_start_including: Optional[str] = None
    version_start_excluding: Optional[str] = None
    version_end_including: Optional[str] = None
    version_end_excluding: Optional[str] = None
    fixed_version: Optional[str] = None
    affected_status: str = "AFFECTED"
    raw_fragment: Optional[dict] = None


@dataclass
class NormalizedCVE:
    cve_id: str
    title: str
    description: str
    primary_source_name: str
    source_record_id: Optional[str] = None
    record_status: str = "ACTIVE"  # ACTIVE, REJECTED, WITHDRAWN
    advisory_ids: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
    cvss_details: Optional[dict] = None
    cvss_metrics: List[NormalizedCVSSMetric] = field(default_factory=list)
    severity: str = "UNKNOWN"
    cwe_id: Optional[str] = None
    is_kev: bool = False
    kev_date_added: Optional[str] = None
    kev_due_date: Optional[str] = None
    kev_ransomware_use: Optional[str] = None
    exploitation_status: str = "UNKNOWN"
    published_at: Optional[datetime] = None
    last_modified_at: Optional[datetime] = None
    references: List[str] = field(default_factory=list)
    affected_products: List[NormalizedAffectedProduct] = field(default_factory=list)
    raw_payload: Optional[dict] = None


@dataclass
class CollectorResult:
    source_name: str
    status: str  # HEALTHY, NOT_MODIFIED, DEGRADED, ERROR
    cves: List[NormalizedCVE] = field(default_factory=list)
    new_etag: Optional[str] = None
    new_last_modified: Optional[str] = None
    new_cursor: Optional[str] = None
    error_message: Optional[str] = None
    total_reported: Optional[int] = None
    skipped_count: int = 0
    failed_count: int = 0
    pagination_completed: bool = True
    backfill_status: Optional[str] = None
    backfill_cursor: Optional[str] = None
    backfill_processed: Optional[int] = None
    backfill_total: Optional[int] = None


def parse_iso_datetime(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        cleaned = value.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _parse_retry_after(raw_val: Optional[str]) -> int:
    if not raw_val:
        return 5
    cleaned = raw_val.strip()
    if cleaned.isdigit():
        return max(1, int(cleaned))
    try:
        dt = parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = int((dt - datetime.now(timezone.utc)).total_seconds())
        return max(1, delta)
    except Exception:
        return 5


class BaseCollector:
    source_name: str = "BASE"
    display_name: str = "Base Collector"
    base_url: str = ""

    def __init__(self, client: Optional[httpx.Client] = None):
        settings = get_settings()
        self.timeout = settings.HTTP_TIMEOUT_SECONDS
        self.large_feed_timeout = settings.LARGE_FEED_TIMEOUT_SECONDS
        self.max_retries = settings.HTTP_MAX_RETRIES
        self._external_client = client

    def _get_client(self, timeout_override: Optional[float] = None) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(
            timeout=timeout_override or self.timeout,
            headers={"User-Agent": "TechStack-CVE-Watch/1.0 (+internal-secops)"},
            follow_redirects=True,
        )

    def _sleep(self, seconds: float) -> None:
        if self._external_client is None and seconds > 0:
            time.sleep(seconds)

    def request_with_retry(
        self,
        method: str,
        url: str,
        *,
        params: Optional[dict] = None,
        json_body: Optional[dict] = None,
        headers: Optional[dict] = None,
        etag: Optional[str] = None,
        last_modified: Optional[str] = None,
        timeout: Optional[float] = None,
        max_bytes: Optional[int] = None,
    ) -> Tuple[Optional[httpx.Response], Optional[str]]:
        """Execute HTTP request with ETag/Last-Modified, 429 Retry-After, jittered backoff, and size guard."""
        req_headers = dict(headers or {})
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified

        close_after = self._external_client is None
        client = self._get_client(timeout_override=timeout)
        last_err = None
        try:
            for attempt in range(self.max_retries):
                try:
                    resp = client.request(method, url, params=params, json=json_body, headers=req_headers)
                    if resp.status_code == 304:
                        return resp, None
                    if resp.status_code == 429:
                        wait_s = min(_parse_retry_after(resp.headers.get("Retry-After")), 30) + random.uniform(0.15, 0.75)
                        logger.warning("[%s] Rate limited (429). Waiting %.1fs", self.source_name, wait_s)
                        if attempt < self.max_retries - 1:
                            self._sleep(wait_s)
                            continue
                    if resp.status_code in (400, 401, 403, 404, 410):
                        last_err = f"HTTP {resp.status_code} (non-retryable client error)"
                        break
                    if resp.status_code >= 500:
                        wait_s = min((2 ** attempt) + random.uniform(0.1, 0.5), 15.0)
                        logger.warning("[%s] Server %s; retry in %.1fs", self.source_name, resp.status_code, wait_s)
                        if attempt < self.max_retries - 1:
                            self._sleep(wait_s)
                            continue
                    resp.raise_for_status()
                    if max_bytes and len(resp.content) > max_bytes:
                        return None, f"Payload exceeded {max_bytes // (1024 * 1024)}MB safety limit"
                    return resp, None
                except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                    last_err = str(exc)
                    if attempt < self.max_retries - 1:
                        self._sleep(min((2 ** attempt) + random.uniform(0.1, 0.5), 8.0))
            return None, last_err or "Unknown HTTP failure"
        finally:
            if close_after:
                client.close()

    @staticmethod
    def parse_json_safe(resp: httpx.Response) -> Tuple[Optional[Any], Optional[str]]:
        try:
            return resp.json(), None
        except (ValueError, json.JSONDecodeError) as exc:
            return None, f"Invalid JSON payload from source: {exc}"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        raise NotImplementedError

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        """Default batch execution wraps collect() cleanly for test/legacy collectors."""
        res = self.collect(db, source)
        if batch_cb is not None and res.cves:
            batch_cb(res)
        return res


def _normalize_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _collect_incoming_cvss_metrics(item: NormalizedCVE) -> List[NormalizedCVSSMetric]:
    """Gather validated CVSS metrics with strict source provenance guards."""
    merged: dict[Tuple[str, str, str], NormalizedCVSSMetric] = {}
    for m in item.cvss_metrics or []:
        src = (m.source_name or item.primary_source_name or "").upper()
        if src in NON_CVSS_SOURCES:
            continue
        ver = normalize_cvss_version(m.cvss_version)
        clean_vec, det_ver = validate_cvss_vector(m.vector_string)
        final_ver = det_ver or ver
        sc = None if src in VECTOR_ONLY_SOURCES else parse_cvss_score(m.base_score)
        if clean_vec is None and (sc is None or sc == 0.0):
            continue
        if not final_ver:
            continue
        sev = (m.severity or severity_from_cvss(sc)).upper()
        if sev == "UNKNOWN" and sc is not None:
            sev = severity_from_cvss(sc)
        prov = str(getattr(m, "provenance_status", None) or PROVENANCE_VERIFIED).upper()
        if prov not in PROVENANCE_STATUSES:
            prov = PROVENANCE_VERIFIED
        reason = getattr(m, "provenance_reason", None) or f"Direct {src} collector payload"
        key = (final_ver, src, m.metric_type or "Primary")
        merged[key] = NormalizedCVSSMetric(
            cvss_version=final_ver,
            source_name=src,
            metric_type=key[2],
            base_score=sc,
            severity=sev,
            vector_string=clean_vec,
            published_at=m.published_at or item.published_at,
            source_updated_at=m.source_updated_at or item.last_modified_at,
            provenance_status=prov,
            provenance_reason=reason[:255],
        )

    if not merged and isinstance(item.cvss_details, dict):
        for ver_key, entry in item.cvss_details.items():
            if not isinstance(entry, dict):
                continue
            src = str(entry.get("source") or item.primary_source_name or "").upper()
            if src in NON_CVSS_SOURCES:
                continue
            ver = normalize_cvss_version(ver_key)
            clean_vec, det_ver = validate_cvss_vector(entry.get("vector"))
            final_ver = det_ver or ver
            sc = None if src in VECTOR_ONLY_SOURCES else parse_cvss_score(entry.get("score"))
            if clean_vec is None and (sc is None or sc == 0.0):
                continue
            if not final_ver:
                continue
            mtype = str(entry.get("metric_type") or "Primary")
            sev = str(entry.get("severity") or severity_from_cvss(sc)).upper()
            merged[(final_ver, src, mtype)] = NormalizedCVSSMetric(
                cvss_version=final_ver,
                source_name=src,
                metric_type=mtype,
                base_score=sc,
                severity=sev,
                vector_string=clean_vec,
                published_at=item.published_at,
                source_updated_at=item.last_modified_at,
                provenance_status=PROVENANCE_INFERRED,
                provenance_reason=f"Derived from {src} cvss_details without individual CVSS metric list"[:255],
            )

    prim_src = (item.primary_source_name or "").upper()
    sc_scalar = None if prim_src in VECTOR_ONLY_SOURCES else parse_cvss_score(item.cvss_score)
    vec_scalar, det_scalar = validate_cvss_vector(item.cvss_vector)
    ver_scalar = det_scalar or normalize_cvss_version(item.cvss_version) or ("3.1" if sc_scalar is not None else None)
    if prim_src not in NON_CVSS_SOURCES and ver_scalar and (vec_scalar is not None or (sc_scalar is not None and sc_scalar > 0.0)):
        has_ver = any(k[0] == ver_scalar for k in merged)
        if not has_ver:
            mtype_s = "Vendor" if prim_src in ("REDHAT_RHSA", "UBUNTU_USN", "MSRC") else "Primary"
            sev_s = item.severity.upper() if item.severity and item.severity != "UNKNOWN" else severity_from_cvss(sc_scalar)
            merged[(ver_scalar, prim_src, mtype_s)] = NormalizedCVSSMetric(
                cvss_version=ver_scalar,
                source_name=prim_src,
                metric_type=mtype_s,
                base_score=sc_scalar,
                severity=sev_s,
                vector_string=vec_scalar,
                published_at=item.published_at,
                source_updated_at=item.last_modified_at,
                provenance_status=PROVENANCE_VERIFIED if item.raw_payload else PROVENANCE_INFERRED,
                provenance_reason=(
                    f"Direct {prim_src} scalar CVSS with raw payload"
                    if item.raw_payload
                    else f"Scalar fallback from {prim_src} without cvss_metrics list"
                )[:255],
            )

    return reconcile_cvss_provenance(list(merged.values()))


def _sync_cve_cvss_metrics(db: Session, cve: CVE, incoming: List[NormalizedCVSSMetric]) -> Tuple[bool, Optional[NormalizedCVSSMetric]]:
    """Upsert source+version metrics into cve_cvss_metrics and sync CVE display, provenance, & summary fields."""
    existing_rows = list(cve.cvss_metrics or [])
    by_key = {(r.cvss_version, r.source_name, r.metric_type): r for r in existing_rows}
    changed = False

    for m in incoming:
        key = (m.cvss_version, m.source_name, m.metric_type)
        row = by_key.get(key)
        if row is None:
            row = CVECVSSMetric(
                cve_pk=cve.id,
                cvss_version=m.cvss_version,
                source_name=m.source_name,
                metric_type=m.metric_type,
                base_score=m.base_score,
                severity=m.severity,
                vector_string=m.vector_string,
                provenance_status=m.provenance_status,
                consistency_status=getattr(m, "consistency_status", CONSISTENCY_NOT_COMPARABLE) or CONSISTENCY_NOT_COMPARABLE,
                provenance_reason=m.provenance_reason,
                published_at=m.published_at,
                source_updated_at=m.source_updated_at,
            )
            cve.cvss_metrics.append(row)
            existing_rows.append(row)
            by_key[key] = row
            changed = True
        else:
            if m.base_score is not None and row.base_score != m.base_score:
                row.base_score = m.base_score
                changed = True
            if m.severity and m.severity != "UNKNOWN" and row.severity != m.severity:
                row.severity = m.severity
                changed = True
            if m.vector_string and row.vector_string != m.vector_string:
                row.vector_string = m.vector_string
                changed = True
            # Upgrade INFERRED/UNKNOWN -> VERIFIED when authentic upstream metric arrives; never downgrade VERIFIED -> INFERRED
            if m.provenance_status == PROVENANCE_VERIFIED and row.provenance_status != PROVENANCE_VERIFIED:
                row.provenance_status = PROVENANCE_VERIFIED
                row.provenance_reason = m.provenance_reason
                changed = True
            elif not row.provenance_reason and m.provenance_reason:
                row.provenance_reason = m.provenance_reason
                changed = True
            if m.published_at and row.published_at is None:
                row.published_at = m.published_at
                changed = True
            if m.source_updated_at:
                new_upd = _normalize_utc(m.source_updated_at)
                old_upd = _normalize_utc(row.source_updated_at)
                if new_upd is not None and (old_upd is None or new_upd > old_upd):
                    row.source_updated_at = new_upd
                    changed = True

    all_metrics = reconcile_cvss_provenance([metric_from_orm(r) for r in existing_rows])
    for row, norm_m in zip(existing_rows, all_metrics):
        if row.provenance_status != norm_m.provenance_status:
            row.provenance_status = norm_m.provenance_status
            changed = True
        if row.consistency_status != norm_m.consistency_status:
            row.consistency_status = norm_m.consistency_status
            changed = True
        if not row.provenance_reason and norm_m.provenance_reason:
            row.provenance_reason = norm_m.provenance_reason
            changed = True

    selected = select_display_cvss(all_metrics)
    details_map = build_cvss_details_map(all_metrics)
    if details_map is not None and details_map != (cve.cvss_details_json or None):
        cve.cvss_details_json = details_map
        changed = True

    if selected is not None:
        new_score = selected.base_score if selected.base_score is not None else cve.cvss_score
        new_ver = selected.cvss_version or cve.cvss_version
        new_vec = selected.vector_string or cve.cvss_vector
        new_sev = (
            selected.severity
            if selected.severity != "UNKNOWN"
            else (severity_from_cvss(new_score) if new_score is not None else cve.severity)
        )
        if cve.cvss_score != new_score or cve.cvss_version != new_ver or cve.cvss_vector != new_vec or (
            new_sev != "UNKNOWN" and cve.severity != new_sev
        ):
            cve.cvss_score = new_score
            cve.cvss_version = new_ver
            cve.cvss_vector = new_vec
            if new_sev and new_sev != "UNKNOWN":
                cve.severity = new_sev
            changed = True

    return changed, selected


def upsert_normalized_cve_with_outcome(db: Session, item: NormalizedCVE) -> Tuple[CVE, str]:
    """Insert or update a CVE, merge multi-source provenance/aliases, and return (CVE, INSERTED|UPDATED|DEDUPED)."""
    now_utc = datetime.now(timezone.utc)
    cve = db.scalar(select(CVE).where(CVE.cve_id == item.cve_id))
    if cve is None and item.advisory_ids:
        cve = db.scalar(select(CVE).where(CVE.cve_id.in_(item.advisory_ids)))
    if cve is None and item.source_record_id and not item.cve_id.startswith("CVE-"):
        cve = db.scalar(select(CVE).where(CVE.source_record_id == item.source_record_id))

    merged_aliases = list(
        dict.fromkeys(
            [
                x
                for x in ([item.source_record_id] + list(item.advisory_ids or []))
                if x and x != item.cve_id
            ]
        )
    )[:30]
    incoming_metrics = _collect_incoming_cvss_metrics(item)
    display_metric = select_display_cvss(incoming_metrics)
    initial_vec, _ = validate_cvss_vector(item.cvss_vector)

    if cve is None:
        init_score = display_metric.base_score if display_metric and display_metric.base_score is not None else parse_cvss_score(item.cvss_score)
        init_ver = display_metric.cvss_version if display_metric else normalize_cvss_version(item.cvss_version)
        init_vec = (display_metric.vector_string if display_metric and display_metric.vector_string else initial_vec)
        init_sev = (
            display_metric.severity
            if display_metric and display_metric.severity != "UNKNOWN"
            else (item.severity if item.severity != "UNKNOWN" else severity_from_cvss(init_score))
        )
        cve = CVE(
            cve_id=item.cve_id,
            title=item.title[:512],
            description=item.description,
            cvss_score=init_score,
            cvss_version=init_ver,
            cvss_vector=init_vec,
            cvss_details_json=build_cvss_details_map(incoming_metrics) or item.cvss_details,
            severity=init_sev,
            cwe_id=item.cwe_id,
            is_kev=item.is_kev,
            kev_date_added=item.kev_date_added,
            kev_due_date=item.kev_due_date,
            kev_ransomware_use=item.kev_ransomware_use,
            exploitation_status="KNOWN_EXPLOITED" if item.is_kev else item.exploitation_status,
            published_at=item.published_at,
            last_modified_at=item.last_modified_at,
            references_json=item.references[:30],
            primary_source_name=item.primary_source_name,
            source_record_id=item.source_record_id,
            record_status=item.record_status or "ACTIVE",
            advisory_ids_json=merged_aliases,
            source_names_json=[item.primary_source_name],
            raw_payload=item.raw_payload,
            first_seen_at=now_utc,
            last_seen_at=now_utc,
            last_ingested_at=now_utc,
        )
        db.add(cve)
        db.flush()
        _sync_cve_cvss_metrics(db, cve, incoming_metrics)
        outcome = "INSERTED"
    else:
        changed = False
        cve.last_seen_at = now_utc
        if cve.first_seen_at is None:
            cve.first_seen_at = cve.created_at or now_utc

        # Upgrade placeholder advisory ID (e.g. GHSA-xxxx) to canonical CVE-ID if incoming record carries one
        if not cve.cve_id.startswith("CVE-") and item.cve_id.startswith("CVE-"):
            if db.scalar(select(CVE.id).where(CVE.cve_id == item.cve_id)) is None:
                merged_aliases = list(dict.fromkeys([cve.cve_id] + merged_aliases))[:30]
                cve.cve_id = item.cve_id
                changed = True

        existing_sources = list(cve.source_names_json or ([cve.primary_source_name] if cve.primary_source_name else []))
        if item.primary_source_name not in existing_sources:
            existing_sources.append(item.primary_source_name)
            cve.source_names_json = existing_sources
            changed = True
        elif cve.source_names_json is None:
            cve.source_names_json = existing_sources

        existing_aliases = list(cve.advisory_ids_json or [])
        combined_aliases = list(dict.fromkeys(existing_aliases + merged_aliases))[:30]
        if combined_aliases != existing_aliases:
            cve.advisory_ids_json = combined_aliases
            changed = True

        if item.record_status and item.record_status != "ACTIVE" and item.primary_source_name in ("NVD", cve.primary_source_name):
            if cve.record_status != item.record_status:
                cve.record_status = item.record_status
                changed = True

        # Preserve all CVSS versions independently without overwriting one version with another
        cvss_changed, _ = _sync_cve_cvss_metrics(db, cve, incoming_metrics)
        if cvss_changed:
            changed = True

        # Persist upstream evidence payload when missing or upgrading from a non-CVSS primary feed
        if (
            item.raw_payload is not None
            and cve.raw_payload != item.raw_payload
            and (
                cve.raw_payload is None
                or (
                    item.primary_source_name in ("NVD", "MSRC", "REDHAT_RHSA", "GITHUB_GHSA")
                    and (cve.primary_source_name or "").upper() in NON_CVSS_SOURCES
                )
            )
        ):
            cve.raw_payload = item.raw_payload
            changed = True

        if item.severity != "UNKNOWN" and cve.severity == "UNKNOWN":
            cve.severity = item.severity
            changed = True
        if item.cwe_id and not cve.cwe_id:
            cve.cwe_id = item.cwe_id
            changed = True
        if item.is_kev and not cve.is_kev:
            cve.is_kev = True
            changed = True
        if item.is_kev:
            cve.kev_date_added = item.kev_date_added or cve.kev_date_added
            cve.kev_due_date = item.kev_due_date or cve.kev_due_date
            cve.kev_ransomware_use = item.kev_ransomware_use or cve.kev_ransomware_use
            cve.exploitation_status = "KNOWN_EXPLOITED"
        if item.published_at and cve.published_at is None:
            cve.published_at = item.published_at
            changed = True
        if item.last_modified_at:
            item_lm = _normalize_utc(item.last_modified_at)
            existing_lm = _normalize_utc(cve.last_modified_at)
            if item_lm is not None and (existing_lm is None or item_lm > existing_lm):
                cve.last_modified_at = item_lm
                changed = True
        if item.references:
            merged_refs = list(dict.fromkeys((cve.references_json or []) + item.references))[:30]
            if merged_refs != (cve.references_json or []):
                cve.references_json = merged_refs
                changed = True
        outcome = "UPDATED" if changed else "DEDUPED"

    # Merge affected products safely
    existing_keys = {
        (
            ap.source_name,
            ap.vendor,
            ap.product,
            ap.package_name,
            ap.ecosystem,
            ap.distro_release,
            ap.version_end_excluding,
            ap.fixed_version,
        )
        for ap in cve.affected_products
    }
    added_products = 0
    for ap_in in item.affected_products:
        key = (
            ap_in.source_name,
            ap_in.vendor,
            ap_in.product,
            ap_in.package_name,
            ap_in.ecosystem,
            ap_in.distro_release,
            ap_in.version_end_excluding,
            ap_in.fixed_version,
        )
        if key in existing_keys:
            continue
        existing_keys.add(key)
        cve.affected_products.append(
            AffectedProduct(
                cve_pk=cve.id,
                source_name=ap_in.source_name,
                source_record_id=ap_in.source_record_id,
                vendor=ap_in.vendor,
                product=ap_in.product,
                package_name=ap_in.package_name,
                ecosystem=ap_in.ecosystem,
                distro_release=ap_in.distro_release,
                cpe_uri=ap_in.cpe_uri,
                purl=ap_in.purl,
                version_start_including=ap_in.version_start_including,
                version_start_excluding=ap_in.version_start_excluding,
                version_end_including=ap_in.version_end_including,
                version_end_excluding=ap_in.version_end_excluding,
                fixed_version=ap_in.fixed_version,
                affected_status=ap_in.affected_status,
                raw_fragment=ap_in.raw_fragment,
            )
        )
        added_products += 1
    if outcome == "DEDUPED" and added_products > 0:
        outcome = "UPDATED"
    if outcome in ("INSERTED", "UPDATED"):
        cve.last_ingested_at = now_utc
    db.flush()
    return cve, outcome


def upsert_normalized_cve(db: Session, item: NormalizedCVE) -> CVE:
    """Insert or update a CVE and merge its normalized affected products without duplicates."""
    cve, _ = upsert_normalized_cve_with_outcome(db, item)
    return cve

