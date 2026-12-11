"""Base CVE Collector with ETag/Last-Modified caching, backoff, and upsert."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import time
from typing import List, Optional, Tuple

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.cve import AffectedProduct, CVE, VulnerabilitySource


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
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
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


def severity_from_cvss(score: Optional[float]) -> str:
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
        self.max_retries = settings.HTTP_MAX_RETRIES
        self._external_client = client

    def _get_client(self) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(
            timeout=self.timeout,
            headers={"User-Agent": "TechStack-CVE-Watch/1.0 (+internal-secops)"},
            follow_redirects=True,
        )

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
    ) -> Tuple[Optional[httpx.Response], Optional[str]]:
        """Execute HTTP request with ETag/Last-Modified, 429 Retry-After, and exponential backoff."""
        req_headers = dict(headers or {})
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified

        close_after = self._external_client is None
        client = self._get_client()
        last_err = None
        try:
            for attempt in range(self.max_retries):
                try:
                    resp = client.request(method, url, params=params, json=json_body, headers=req_headers)
                    if resp.status_code == 304:
                        return resp, None
                    if resp.status_code == 429:
                        wait_s = min(_parse_retry_after(resp.headers.get("Retry-After")), 30)
                        logger.warning("[%s] Rate limited (429). Waiting %ss", self.source_name, wait_s)
                        if attempt < self.max_retries - 1:
                            time.sleep(wait_s)
                            continue
                    if resp.status_code in (400, 401, 403, 404, 410):
                        last_err = f"HTTP {resp.status_code} (non-retryable client error)"
                        break
                    if resp.status_code >= 500:
                        wait_s = 2 ** attempt
                        logger.warning("[%s] Server %s; retry in %ss", self.source_name, resp.status_code, wait_s)
                        if attempt < self.max_retries - 1:
                            time.sleep(wait_s)
                            continue
                    resp.raise_for_status()
                    return resp, None
                except (httpx.RequestError, httpx.HTTPStatusError) as exc:
                    last_err = str(exc)
                    if attempt < self.max_retries - 1:
                        time.sleep(min(2 ** attempt, 8))
            return None, last_err or "Unknown HTTP failure"
        finally:
            if close_after:
                client.close()

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        raise NotImplementedError


def upsert_normalized_cve(db: Session, item: NormalizedCVE) -> CVE:
    """Insert or update a CVE and merge its normalized affected products without duplicates."""
    cve = db.scalar(select(CVE).where(CVE.cve_id == item.cve_id))
    if cve is None:
        cve = CVE(
            cve_id=item.cve_id,
            title=item.title[:512],
            description=item.description,
            cvss_score=item.cvss_score,
            cvss_version=item.cvss_version,
            cvss_vector=item.cvss_vector,
            severity=item.severity if item.severity != "UNKNOWN" else severity_from_cvss(item.cvss_score),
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
            raw_payload=item.raw_payload,
        )
        db.add(cve)
        db.flush()
    else:
        # Merge richer metadata without wiping existing KEV or CVSS facts
        if item.cvss_score is not None and (cve.cvss_score is None or item.primary_source_name == "NVD"):
            cve.cvss_score = item.cvss_score
            cve.cvss_version = item.cvss_version
            cve.cvss_vector = item.cvss_vector
            cve.severity = item.severity if item.severity != "UNKNOWN" else severity_from_cvss(item.cvss_score)
        if item.severity != "UNKNOWN" and cve.severity == "UNKNOWN":
            cve.severity = item.severity
        if item.cwe_id and not cve.cwe_id:
            cve.cwe_id = item.cwe_id
        if item.is_kev:
            cve.is_kev = True
            cve.kev_date_added = item.kev_date_added or cve.kev_date_added
            cve.kev_due_date = item.kev_due_date or cve.kev_due_date
            cve.kev_ransomware_use = item.kev_ransomware_use or cve.kev_ransomware_use
            cve.exploitation_status = "KNOWN_EXPLOITED"
        if item.last_modified_at:
            item_lm = (
                item.last_modified_at.replace(tzinfo=timezone.utc)
                if item.last_modified_at.tzinfo is None
                else item.last_modified_at.astimezone(timezone.utc)
            )
            existing_lm = (
                (
                    cve.last_modified_at.replace(tzinfo=timezone.utc)
                    if cve.last_modified_at.tzinfo is None
                    else cve.last_modified_at.astimezone(timezone.utc)
                )
                if cve.last_modified_at is not None
                else None
            )
            if existing_lm is None or item_lm > existing_lm:
                cve.last_modified_at = item_lm
        if item.references:
            merged_refs = list(dict.fromkeys((cve.references_json or []) + item.references))
            cve.references_json = merged_refs[:30]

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
        db.add(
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
    db.flush()
    return cve

