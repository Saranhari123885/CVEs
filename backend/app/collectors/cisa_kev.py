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
            return CollectorResult(
                source_name=self.source_name,
                status="NOT_MODIFIED",
                pagination_completed=True,
                backfill_status="COMPLETED",
            )

        payload, jerr = self.parse_json_safe(resp)
        if jerr or not isinstance(payload, dict):
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=jerr or "Invalid KEV JSON")
        vulns = payload.get("vulnerabilities", []) or []
        collected: List[NormalizedCVE] = []
        skipped = 0
        for entry in vulns:
            cve_id = entry.get("cveID")
            if not cve_id:
                skipped += 1
                continue
            vendor = (entry.get("vendorProject") or "UNKNOWN").strip().lower().replace(" ", "_")
            product = (entry.get("product") or "UNKNOWN").strip().lower().replace(" ", "_")
            vuln_name = entry.get("vulnerabilityName") or cve_id
            req_action = entry.get("requiredAction")
            desc = entry.get("shortDescription") or vuln_name
            if req_action:
                desc = f"{desc}\nRequired Action: {req_action}"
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
                    references=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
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
            total_reported=len(vulns),
            skipped_count=skipped,
            pagination_completed=True,
            backfill_status="COMPLETED",
            backfill_processed=len(collected),
            backfill_total=len(vulns),
        )

