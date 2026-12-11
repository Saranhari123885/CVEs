"""CISA Known Exploited Vulnerabilities (KEV) Collector."""

from typing import List

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
)
from app.models.cve import VulnerabilitySource


class CISAKEVCollector(BaseCollector):
    source_name = "CISA_KEV"
    display_name = "CISA Known Exploited Vulnerabilities (KEV)"
    base_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            etag=source.etag,
            last_modified=source.last_modified_header,
        )
        if err or resp is None:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)

        if resp.status_code == 304:
            return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")

        payload = resp.json()
        vulns = payload.get("vulnerabilities", [])
        # Process recent entries first or all if catalog is ~1,200 entries (fast in-memory upsert)
        collected: List[NormalizedCVE] = []
        for entry in vulns:
            cve_id = entry.get("cveID")
            if not cve_id:
                continue
            vendor = (entry.get("vendorProject") or "UNKNOWN").strip().lower().replace(" ", "_")
            product = (entry.get("product") or "UNKNOWN").strip().lower().replace(" ", "_")
            vuln_name = entry.get("vulnerabilityName") or cve_id
            desc = entry.get("shortDescription") or vuln_name
            collected.append(
                NormalizedCVE(
                    cve_id=cve_id,
                    title=vuln_name[:512],
                    description=desc,
                    primary_source_name="CISA_KEV",
                    source_record_id=cve_id,
                    severity="HIGH",  # KEV entries are actively exploited; CVSS refined by NVD
                    cwe_id=(entry.get("cwes") or [None])[0] if isinstance(entry.get("cwes"), list) else None,
                    is_kev=True,
                    kev_date_added=entry.get("dateAdded"),
                    kev_due_date=entry.get("dueDate"),
                    kev_ransomware_use=entry.get("knownRansomwareCampaignUse"),
                    exploitation_status="KNOWN_EXPLOITED",
                    published_at=parse_iso_datetime(entry.get("dateAdded")),
                    affected_products=[
                        NormalizedAffectedProduct(
                            source_name="CISA_KEV",
                            source_record_id=cve_id,
                            vendor=vendor,
                            product=product,
                            package_name=product,
                            ecosystem="CISA_KEV",
                            affected_status="AFFECTED",
                            raw_fragment=entry,
                        )
                    ],
                    raw_payload=entry,
                )
            )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
            new_cursor=payload.get("catalogVersion"),
        )

