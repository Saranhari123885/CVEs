"""NVD API 2.0 Collector with incremental lastModStartDate window and CPE parsing."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
    severity_from_cvss,
)
from app.core.config import get_settings
from app.models.cve import VulnerabilitySource


def _parse_cpe_parts(cpe_uri: str) -> Tuple[str, str]:
    # cpe:2.3:a:vendor:product:version:...
    parts = cpe_uri.split(":")
    if len(parts) >= 5:
        return parts[3] or "UNKNOWN", parts[4] or "UNKNOWN"
    return "UNKNOWN", "UNKNOWN"


def _extract_cvss(metrics: dict) -> Tuple[Optional[float], Optional[str], Optional[str], str]:
    for key, ver_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        arr = metrics.get(key)
        if arr and isinstance(arr, list):
            primary = arr[0]
            data = primary.get("cvssData", {})
            score = data.get("baseScore")
            sev = (data.get("baseSeverity") or primary.get("baseSeverity") or severity_from_cvss(score)).upper()
            return score, ver_label, data.get("vectorString"), sev
    return None, None, None, "UNKNOWN"


class NVDCollector(BaseCollector):
    source_name = "NVD"
    display_name = "National Vulnerability Database (NVD v2.0)"
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        settings = get_settings()
        now = datetime.now(timezone.utc)
        start_dt = (
            source.last_successful_sync - timedelta(minutes=10)
            if source.last_successful_sync
            else now - timedelta(days=7)
        )
        # Ensure timezone-aware UTC
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=timezone.utc)

        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        start_index = 0
        page_size = 200
        max_pages = 3  # Safe bounded incremental fetch per 5-min cycle
        collected: List[NormalizedCVE] = []

        for _ in range(max_pages):
            params = {
                "lastModStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                "resultsPerPage": page_size,
                "startIndex": start_index,
            }
            resp, err = self.request_with_retry("GET", self.base_url, params=params, headers=headers)
            if err or resp is None:
                return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)

            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            for item in vulns:
                cve_obj = item.get("cve", {})
                cve_id = cve_obj.get("id")
                if not cve_id:
                    continue
                descs = cve_obj.get("descriptions", [])
                en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                if not en_desc and descs:
                    en_desc = descs[0].get("value", "")

                score, cvss_ver, cvss_vec, sev = _extract_cvss(cve_obj.get("metrics", {}))
                weaknesses = cve_obj.get("weaknesses", [])
                cwe_id = None
                if weaknesses:
                    w_desc = weaknesses[0].get("description", [])
                    if w_desc:
                        cwe_id = w_desc[0].get("value")

                refs = [r.get("url") for r in cve_obj.get("references", []) if r.get("url")]

                affected: List[NormalizedAffectedProduct] = []
                for cfg in cve_obj.get("configurations", []):
                    for node in cfg.get("nodes", []):
                        for cm in node.get("cpeMatch", []):
                            if not cm.get("vulnerable", True):
                                continue
                            crit = cm.get("criteria", "")
                            vendor, product = _parse_cpe_parts(crit)
                            affected.append(
                                NormalizedAffectedProduct(
                                    source_name="NVD",
                                    source_record_id=cve_id,
                                    vendor=vendor,
                                    product=product,
                                    package_name=product,
                                    ecosystem="CPE",
                                    cpe_uri=crit,
                                    version_start_including=cm.get("versionStartIncluding"),
                                    version_start_excluding=cm.get("versionStartExcluding"),
                                    version_end_including=cm.get("versionEndIncluding"),
                                    version_end_excluding=cm.get("versionEndExcluding"),
                                    affected_status="AFFECTED",
                                )
                            )

                collected.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=(en_desc[:120] + "...") if len(en_desc) > 120 else (en_desc or cve_id),
                        description=en_desc or "No description provided by NVD.",
                        primary_source_name="NVD",
                        source_record_id=cve_id,
                        cvss_score=score,
                        cvss_version=cvss_ver,
                        cvss_vector=cvss_vec,
                        severity=sev,
                        cwe_id=cwe_id,
                        published_at=parse_iso_datetime(cve_obj.get("published")),
                        last_modified_at=parse_iso_datetime(cve_obj.get("lastModified")),
                        references=refs,
                        affected_products=affected,
                        raw_payload=cve_obj,
                    )
                )

            total_results = int(data.get("totalResults", 0))
            start_index += len(vulns)
            if not vulns or start_index >= total_results:
                break

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_cursor=now.isoformat(),
        )

