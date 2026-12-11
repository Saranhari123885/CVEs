"""Microsoft Security Response Center (MSRC) Public CVRF Collector."""

from typing import Dict, List

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
    severity_from_cvss,
)
from app.models.cve import VulnerabilitySource


class MSRCCollector(BaseCollector):
    source_name = "MSRC"
    display_name = "Microsoft Security Response Center (MSRC)"
    base_url = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            headers={"Accept": "application/json"},
            etag=source.etag,
            last_modified=source.last_modified_header,
        )
        if err or resp is None:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)
        if resp.status_code == 304:
            return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")

        updates = resp.json().get("value", [])
        if not updates:
            return CollectorResult(source_name=self.source_name, status="HEALTHY", cves=[])

        # Fetch the most recent monthly CVRF document
        latest = sorted(updates, key=lambda u: u.get("CurrentReleaseDate", ""), reverse=True)[0]
        doc_url = latest.get("CvrfUrl")
        if not doc_url:
            return CollectorResult(source_name=self.source_name, status="HEALTHY", cves=[])

        doc_resp, doc_err = self.request_with_retry(
            "GET",
            doc_url,
            headers={"Accept": "application/json"},
        )
        if doc_err or doc_resp is None:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=doc_err)

        doc = doc_resp.json()
        prod_map: Dict[str, str] = {}
        pt = doc.get("ProductTree") or {}
        for p in pt.get("FullProductName", []) or []:
            pid = p.get("ProductID")
            val = p.get("Value")
            if pid and val:
                prod_map[pid] = val

        collected: List[NormalizedCVE] = []
        for v in (doc.get("Vulnerability") or [])[:120]:
            cve_id = v.get("CVE")
            if not cve_id or not cve_id.startswith("CVE-"):
                continue
            title = (v.get("Title") or {}).get("Value") or cve_id
            notes = v.get("Notes") or []
            desc = next((n.get("Value", "") for n in notes if n.get("Type") == 1 or n.get("Title") == "Description"), title)

            score = None
            vector = None
            for cs in v.get("CVSSScoreSets") or []:
                score = cs.get("BaseScore")
                vector = cs.get("Vector")
                if score is not None:
                    break

            affected: List[NormalizedAffectedProduct] = []
            seen_prods = set()
            for ps in v.get("ProductStatuses") or []:
                if ps.get("Type") not in (1, 3):  # Known Affected
                    continue
                for pid in (ps.get("ProductID") or [])[:10]:
                    pname = prod_map.get(pid, "microsoft_product")
                    norm_p = pname.lower().split(" for ")[0].strip()
                    if norm_p in seen_prods:
                        continue
                    seen_prods.add(norm_p)
                    affected.append(
                        NormalizedAffectedProduct(
                            source_name="MSRC",
                            source_record_id=cve_id,
                            vendor="microsoft",
                            product=norm_p[:120],
                            package_name=norm_p[:120],
                            ecosystem="Windows",
                            affected_status="AFFECTED",
                        )
                    )

            collected.append(
                NormalizedCVE(
                    cve_id=cve_id,
                    title=title[:512],
                    description=desc,
                    primary_source_name="MSRC",
                    source_record_id=latest.get("ID"),
                    cvss_score=float(score) if score is not None else None,
                    cvss_version="3.1" if score is not None else None,
                    cvss_vector=vector,
                    severity=severity_from_cvss(float(score) if score is not None else None),
                    published_at=parse_iso_datetime(latest.get("InitialReleaseDate")),
                    last_modified_at=parse_iso_datetime(latest.get("CurrentReleaseDate")),
                    references=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"],
                    affected_products=affected,
                )
            )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
            new_cursor=latest.get("ID"),
        )

