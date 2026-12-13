"""Microsoft Security Response Center (MSRC) Public CVRF Collector."""

import json
from typing import Callable, Dict, List, Optional

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
    severity_from_cvss,
)
from app.collectors.cvss_utils import (
    NormalizedCVSSMetric,
    build_cvss_details_map,
    parse_cvss_score,
    select_display_cvss,
    validate_cvss_vector,
)
from app.core.config import get_settings
from app.models.cve import VulnerabilitySource


class MSRCCollector(BaseCollector):
    source_name = "MSRC"
    display_name = "Microsoft Security Response Center (MSRC)"
    base_url = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            headers={"Accept": "application/json"},
            etag=source.etag if source.backfill_status == "COMPLETED" else None,
            last_modified=source.last_modified_header if source.backfill_status == "COMPLETED" else None,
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
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=jerr or "Invalid MSRC JSON")

        updates = payload.get("value", []) or []
        if not updates:
            return CollectorResult(source_name=self.source_name, status="HEALTHY", cves=[], backfill_status="COMPLETED")

        processed_ids: List[str] = []
        if source.backfill_cursor:
            try:
                loaded = json.loads(source.backfill_cursor)
                if isinstance(loaded, dict):
                    processed_ids = list(loaded.get("processed_ids") or [])
            except (ValueError, TypeError):
                processed_ids = []

        min_date = parse_iso_datetime(f"{settings.HISTORICAL_BACKFILL_START_DATE}T00:00:00Z")
        ordered = sorted(updates, key=lambda u: u.get("CurrentReleaseDate", ""), reverse=True)
        eligible = [
            u
            for u in ordered
            if not settings.HISTORICAL_BACKFILL_ENABLED
            or min_date is None
            or (parse_iso_datetime(u.get("CurrentReleaseDate")) or min_date) >= min_date
        ] or ordered[:1]

        pending_docs = [u for u in eligible if u.get("ID") not in processed_ids]
        docs_to_fetch = pending_docs[:2] if (pending_docs and self._external_client is None) else ordered[:1]

        legacy_all: List[NormalizedCVE] = []
        total_processed = 0
        any_err: Optional[str] = None

        for doc_meta in docs_to_fetch:
            doc_url = doc_meta.get("CvrfUrl")
            doc_id = doc_meta.get("ID")
            if not doc_url:
                continue
            doc_resp, doc_err = self.request_with_retry(
                "GET",
                doc_url,
                headers={"Accept": "application/json"},
                timeout=self.large_feed_timeout,
            )
            if doc_err or doc_resp is None:
                any_err = doc_err
                continue

            doc, djerr = self.parse_json_safe(doc_resp)
            if djerr or not isinstance(doc, dict):
                any_err = djerr or f"Invalid MSRC CVRF doc {doc_id}"
                continue

            prod_map: Dict[str, str] = {}
            pt = doc.get("ProductTree") or {}
            for p in pt.get("FullProductName", []) or []:
                pid = p.get("ProductID")
                val = p.get("Value")
                if pid and val:
                    prod_map[pid] = val

            doc_cves: List[NormalizedCVE] = []
            for v in doc.get("Vulnerability") or []:
                cve_id = v.get("CVE")
                if not cve_id or not cve_id.startswith("CVE-"):
                    continue
                title = (v.get("Title") or {}).get("Value") or cve_id
                notes = v.get("Notes") or []
                desc = next((n.get("Value", "") for n in notes if n.get("Type") == 1 or n.get("Title") == "Description"), title)

                pub_dt = parse_iso_datetime(doc_meta.get("InitialReleaseDate"))
                mod_dt = parse_iso_datetime(doc_meta.get("CurrentReleaseDate"))
                msrc_metrics: List[NormalizedCVSSMetric] = []
                seen_msrc_vers: set[str] = set()
                for cs in v.get("CVSSScoreSets") or []:
                    sc = parse_cvss_score(cs.get("BaseScore"))
                    vec, det_ver = validate_cvss_vector(cs.get("Vector"))
                    ver = det_ver or ("3.1" if sc is not None else None)
                    if not ver or (sc is None and vec is None):
                        continue
                    if ver in seen_msrc_vers:
                        continue
                    seen_msrc_vers.add(ver)
                    msrc_metrics.append(
                        NormalizedCVSSMetric(
                            cvss_version=ver,
                            source_name="MSRC",
                            metric_type="Vendor",
                            base_score=sc,
                            severity=severity_from_cvss(sc),
                            vector_string=vec,
                            published_at=pub_dt,
                            source_updated_at=mod_dt,
                        )
                    )
                best_msrc = select_display_cvss(msrc_metrics)
                msrc_details = build_cvss_details_map(msrc_metrics)

                affected: List[NormalizedAffectedProduct] = []
                seen_prods = set()
                for ps in v.get("ProductStatuses") or []:
                    if ps.get("Type") not in (1, 3):  # Known Affected
                        continue
                    for pid in (ps.get("ProductID") or [])[:15]:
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

                doc_cves.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=title[:512],
                        description=desc,
                        primary_source_name="MSRC",
                        source_record_id=doc_id,
                        cvss_score=best_msrc.base_score if best_msrc else None,
                        cvss_version=best_msrc.cvss_version if best_msrc else None,
                        cvss_vector=best_msrc.vector_string if best_msrc else None,
                        cvss_details=msrc_details,
                        cvss_metrics=msrc_metrics,
                        severity=best_msrc.severity if best_msrc else "UNKNOWN",
                        published_at=pub_dt,
                        last_modified_at=mod_dt,
                        references=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve_id}"],
                        affected_products=affected,
                        raw_payload={
                            "CVE": cve_id,
                            "DocID": doc_id,
                            "Title": title[:200],
                            "CVSSScoreSets": v.get("CVSSScoreSets") or [],
                        },
                    )
                )

            if doc_id and doc_id not in processed_ids:
                processed_ids.append(doc_id)
            total_processed += len(doc_cves)
            remaining = len([u for u in eligible if u.get("ID") not in processed_ids])
            completed_now = remaining == 0 or self._external_client is not None

            if batch_cb is not None and doc_cves:
                batch_cb(
                    CollectorResult(
                        source_name=self.source_name,
                        status="HEALTHY",
                        cves=doc_cves,
                        total_reported=len(eligible),
                        pagination_completed=completed_now,
                        backfill_status="COMPLETED" if completed_now else "IN_PROGRESS",
                        backfill_cursor=json.dumps({"processed_ids": processed_ids[-100:]}),
                        backfill_processed=len(processed_ids),
                        backfill_total=len(eligible),
                    )
                )
            else:
                legacy_all.extend(doc_cves)

        remaining = len([u for u in eligible if u.get("ID") not in processed_ids])
        completed = remaining == 0 or self._external_client is not None
        if any_err and total_processed == 0:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=any_err)

        return CollectorResult(
            source_name=self.source_name,
            status="DEGRADED" if any_err else "HEALTHY",
            cves=[] if batch_cb is not None else legacy_all,
            error_message=any_err,
            new_etag=resp.headers.get("ETag") if completed else None,
            new_last_modified=resp.headers.get("Last-Modified") if completed else None,
            new_cursor=ordered[0].get("ID"),
            total_reported=len(eligible),
            pagination_completed=completed and not any_err,
            backfill_status="COMPLETED" if (completed and not any_err) else ("PARTIAL" if any_err else "IN_PROGRESS"),
            backfill_cursor=json.dumps({"processed_ids": processed_ids[-100:]}),
            backfill_processed=len(processed_ids),
            backfill_total=len(eligible),
        )


