"""Privacy-First FIRST EPSS Enrichment Collector.

Downloads top public EPSS scores in bulk without transmitting local CVE lists
or inventory details outbound, then enriches matching CVEs locally.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import BaseCollector, CollectorResult
from app.models.cve import CVE, VulnerabilitySource


class EPSSCollector(BaseCollector):
    source_name = "FIRST_EPSS"
    display_name = "FIRST EPSS Public Feed (Privacy-First)"
    base_url = "https://api.first.org/data/v1/epss"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        # Generic public query (no local CVE IDs or inventory identifiers sent)
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            params={"order": "!epss", "limit": 1000},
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
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=jerr or "Invalid EPSS JSON")

        rows = payload.get("data", []) or []
        epss_by_cve = {}
        for row in rows:
            cid = row.get("cve")
            if cid:
                try:
                    epss_by_cve[cid] = (float(row["epss"]), float(row["percentile"]))
                except (KeyError, ValueError, TypeError):
                    pass

        if epss_by_cve:
            local_cves = db.scalars(select(CVE).where(CVE.cve_id.in_(list(epss_by_cve.keys())))).all()
            for c in local_cves:
                if c.cve_id in epss_by_cve:
                    c.epss_score, c.epss_percentile = epss_by_cve[c.cve_id]
            db.flush()

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=[],
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
            total_reported=len(rows),
            pagination_completed=True,
            backfill_status="COMPLETED",
        )
