"""Ubuntu Security Notices / CVE API & Debian Security Tracker Collectors."""

import json
from typing import Any, Callable, Dict, List, Optional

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


class UbuntuSecurityCollector(BaseCollector):
    source_name = "UBUNTU_USN"
    display_name = "Ubuntu Security Notices & CVE Tracker"
    base_url = "https://ubuntu.com/security/cves.json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        offset = 0
        if source.backfill_cursor and source.backfill_status in ("IN_PROGRESS", "PARTIAL"):
            try:
                offset = max(0, int(json.loads(source.backfill_cursor).get("offset", 0)))
            except (ValueError, TypeError):
                offset = 0

        limit = 20
        max_pages = 3 if self._external_client is not None else max(5, settings.BACKFILL_MAX_PAGES_PER_CYCLE * 2)
        legacy_all: List[NormalizedCVE] = []
        new_etag = source.etag
        new_lm = source.last_modified_header
        total_reported: Optional[int] = None
        total_processed = 0
        completed = False

        for page_idx in range(max_pages):
            resp, err = self.request_with_retry(
                "GET",
                self.base_url,
                params={"limit": limit, "offset": offset},
                etag=source.etag if offset == 0 and page_idx == 0 else None,
                last_modified=source.last_modified_header if offset == 0 and page_idx == 0 else None,
                timeout=self.large_feed_timeout,
            )
            if err or resp is None:
                if total_processed > 0:
                    return CollectorResult(
                        source_name=self.source_name,
                        status="DEGRADED",
                        cves=[] if batch_cb is not None else legacy_all,
                        error_message=err,
                        total_reported=total_reported,
                        pagination_completed=False,
                        backfill_status="PARTIAL",
                        backfill_cursor=json.dumps({"offset": offset}),
                        backfill_processed=offset,
                        backfill_total=total_reported,
                    )
                return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)
            if resp.status_code == 304:
                return CollectorResult(
                    source_name=self.source_name,
                    status="NOT_MODIFIED",
                    pagination_completed=True,
                    backfill_status="COMPLETED",
                )

            if offset == 0:
                new_etag = resp.headers.get("ETag") or new_etag
                new_lm = resp.headers.get("Last-Modified") or new_lm

            data, jerr = self.parse_json_safe(resp)
            if jerr or not isinstance(data, dict):
                return CollectorResult(
                    source_name=self.source_name,
                    status="DEGRADED" if total_processed > 0 else "ERROR",
                    cves=[] if batch_cb is not None else legacy_all,
                    error_message=jerr or "Malformed Ubuntu security JSON",
                    pagination_completed=False,
                )

            total_reported = data.get("total_results") or total_reported
            cves_raw = data.get("cves", []) or []
            if not cves_raw:
                completed = True
                break

            page_cves: List[NormalizedCVE] = []
            skipped = 0
            for item in cves_raw:
                cve_id = item.get("id")
                if not cve_id or not cve_id.startswith("CVE-"):
                    skipped += 1
                    continue
                desc = item.get("description") or item.get("ubuntu_description") or cve_id
                prio = (item.get("priority") or "unknown").upper()
                sev_map = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "LOW"}

                affected: List[NormalizedAffectedProduct] = []
                for pkg in item.get("packages", []) or []:
                    pkg_name = pkg.get("name", "UNKNOWN")
                    for st in pkg.get("statuses", []) or []:
                        rel = st.get("release_codename")
                        status = (st.get("status") or "").lower()
                        pocket_ver = st.get("description") or None
                        aff_status = "AFFECTED"
                        fixed_ver = None
                        if status == "released":
                            aff_status = "FIXED"
                            fixed_ver = pocket_ver
                        elif status in ("not-affected", "ignored", "dne"):
                            aff_status = "NOT_AFFECTED"
                        affected.append(
                            NormalizedAffectedProduct(
                                source_name="UBUNTU_USN",
                                source_record_id=cve_id,
                                vendor="ubuntu",
                                product=pkg_name,
                                package_name=pkg_name,
                                ecosystem="Ubuntu",
                                distro_release=rel,
                                fixed_version=fixed_ver,
                                affected_status=aff_status,
                            )
                        )

                pub_dt = parse_iso_datetime(item.get("published"))
                upd_dt = parse_iso_datetime(item.get("updated_at"))
                ubu_sev = sev_map.get(prio, "UNKNOWN")
                ubu_metrics: List[NormalizedCVSSMetric] = []
                seen_ubu_vers: set[str] = set()
                raw_impact = item.get("impact")
                impact: Dict[str, Any] = raw_impact if isinstance(raw_impact, dict) else {}
                for metric_key, sub_key, default_ver in (
                    ("baseMetricV4", "cvssV4", "4.0"),
                    ("baseMetricV3", "cvssV3", "3.1"),
                    ("baseMetricV2", "cvssV2", "2.0"),
                ):
                    raw_bm = impact.get(metric_key)
                    bm: Dict[str, Any] = raw_bm if isinstance(raw_bm, dict) else {}
                    raw_cobj = bm.get(sub_key)
                    cobj: Dict[str, Any] = raw_cobj if isinstance(raw_cobj, dict) else {}
                    if not cobj:
                        continue
                    sc = parse_cvss_score(cobj.get("baseScore"))
                    vec, det_ver = validate_cvss_vector(cobj.get("vectorString"), expected_version=None if default_ver == "3.1" else default_ver)
                    ver = det_ver or default_ver
                    if (sc is None and vec is None) or ver in seen_ubu_vers:
                        continue
                    seen_ubu_vers.add(ver)
                    sev_raw = str(cobj.get("baseSeverity") or severity_from_cvss(sc)).upper()
                    ubu_metrics.append(
                        NormalizedCVSSMetric(
                            cvss_version=ver,
                            source_name="UBUNTU_USN",
                            metric_type="Vendor",
                            base_score=sc,
                            severity=sev_raw if sev_raw != "NONE" or sc == 0.0 else severity_from_cvss(sc),
                            vector_string=vec,
                            published_at=pub_dt,
                            source_updated_at=upd_dt,
                        )
                    )

                for raw_field, ver_label in (("cvss4", "4.0"), ("cvss3", "3.1")):
                    sc = parse_cvss_score(item.get(raw_field))
                    if sc is not None and not any(m.cvss_version.startswith(ver_label[0]) for m in ubu_metrics):
                        seen_ubu_vers.add(ver_label)
                        ubu_metrics.append(
                            NormalizedCVSSMetric(
                                cvss_version=ver_label,
                                source_name="UBUNTU_USN",
                                metric_type="Vendor",
                                base_score=sc,
                                severity=severity_from_cvss(sc),
                                vector_string=None,
                                published_at=pub_dt,
                                source_updated_at=upd_dt,
                            )
                        )

                best_ubu = select_display_cvss(ubu_metrics)
                ubu_details = build_cvss_details_map(ubu_metrics)

                page_cves.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=desc[:200],
                        description=desc,
                        primary_source_name="UBUNTU_USN",
                        source_record_id=cve_id,
                        cvss_score=best_ubu.base_score if best_ubu else None,
                        cvss_version=best_ubu.cvss_version if best_ubu else None,
                        cvss_vector=best_ubu.vector_string if best_ubu else None,
                        cvss_details=ubu_details,
                        cvss_metrics=ubu_metrics,
                        severity=ubu_sev,
                        published_at=pub_dt,
                        last_modified_at=upd_dt,
                        references=[f"https://ubuntu.com/security/{cve_id}"],
                        affected_products=affected,
                        raw_payload=item,
                    )
                )

            offset += len(cves_raw)
            total_processed += len(page_cves)
            completed = (total_reported is not None and offset >= total_reported) or len(cves_raw) < limit
            # Bound incremental catchup cleanly once recent/backfill target is satisfied
            next_cursor = json.dumps({"offset": 0 if completed else offset})
            if batch_cb is not None and page_cves:
                batch_cb(
                    CollectorResult(
                        source_name=self.source_name,
                        status="HEALTHY",
                        cves=page_cves,
                        skipped_count=skipped,
                        total_reported=total_reported,
                        pagination_completed=completed,
                        backfill_status="COMPLETED" if completed else "IN_PROGRESS",
                        backfill_cursor=next_cursor,
                        backfill_processed=offset,
                        backfill_total=total_reported,
                    )
                )
            else:
                legacy_all.extend(page_cves)

            if completed:
                break

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=[] if batch_cb is not None else legacy_all,
            new_etag=new_etag,
            new_last_modified=new_lm,
            total_reported=total_reported,
            pagination_completed=completed,
            backfill_status="COMPLETED" if completed else "IN_PROGRESS",
            backfill_cursor=json.dumps({"offset": 0 if completed else offset}),
            backfill_processed=offset,
            backfill_total=total_reported,
        )


class DebianSecurityCollector(BaseCollector):
    source_name = "DEBIAN_TRACKER"
    display_name = "Debian Security Tracker"
    base_url = "https://security-tracker.debian.org/tracker/data/json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        in_backfill = source.backfill_status in ("IN_PROGRESS", "PARTIAL")
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            etag=source.etag if not in_backfill else None,
            last_modified=source.last_modified_header if not in_backfill else None,
            timeout=max(self.large_feed_timeout, 90),
            max_bytes=120 * 1024 * 1024,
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

        tracker, jerr = self.parse_json_safe(resp)
        if jerr or not isinstance(tracker, dict):
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=jerr or "Malformed Debian JSON")

        pkg_names = sorted(tracker.keys())
        start_pkg_idx = 0
        if in_backfill and source.backfill_cursor:
            try:
                start_pkg_idx = max(0, int(json.loads(source.backfill_cursor).get("pkg_idx", 0)))
            except (ValueError, TypeError):
                start_pkg_idx = 0

        # Store public CVEs across ALL Debian packages (NOT limited to inventory), bounded safely per cycle
        max_cves_per_cycle = 250 if self._external_client is not None else max(600, settings.BACKFILL_MAX_PAGES_PER_CYCLE * 200)
        batch_size = 200
        batch: List[NormalizedCVE] = []
        legacy_all: List[NormalizedCVE] = []
        processed_count = 0
        next_pkg_idx = start_pkg_idx

        for idx in range(start_pkg_idx, len(pkg_names)):
            pkg_name = pkg_names[idx]
            cve_dict = tracker.get(pkg_name)
            next_pkg_idx = idx + 1
            if not isinstance(cve_dict, dict):
                continue
            for cve_id, details in cve_dict.items():
                if not str(cve_id).startswith("CVE-") or not isinstance(details, dict):
                    continue
                desc = details.get("description") or f"Debian advisory for {pkg_name} ({cve_id})"
                affected: List[NormalizedAffectedProduct] = []
                for rel, rel_info in (details.get("releases") or {}).items():
                    st = (rel_info.get("status") or "").lower()
                    fixed_ver = rel_info.get("fixed_version")
                    aff_status = "FIXED" if st == "resolved" else ("NOT_AFFECTED" if st == "not-affected" else "AFFECTED")
                    affected.append(
                        NormalizedAffectedProduct(
                            source_name="DEBIAN_TRACKER",
                            source_record_id=f"{pkg_name}:{cve_id}",
                            vendor="debian",
                            product=pkg_name,
                            package_name=pkg_name,
                            ecosystem="Debian",
                            distro_release=rel,
                            fixed_version=fixed_ver,
                            affected_status=aff_status,
                        )
                    )
                item = NormalizedCVE(
                    cve_id=cve_id,
                    title=desc[:200],
                    description=desc,
                    primary_source_name="DEBIAN_TRACKER",
                    source_record_id=f"{pkg_name}:{cve_id}",
                    references=[f"https://security-tracker.debian.org/tracker/{cve_id}"],
                    affected_products=affected,
                )
                processed_count += 1
                if batch_cb is not None:
                    batch.append(item)
                    if len(batch) >= batch_size:
                        batch_cb(
                            CollectorResult(
                                source_name=self.source_name,
                                status="HEALTHY",
                                cves=batch,
                                total_reported=len(pkg_names),
                                pagination_completed=False,
                                backfill_status="IN_PROGRESS",
                                backfill_cursor=json.dumps({"pkg_idx": next_pkg_idx}),
                                backfill_processed=next_pkg_idx,
                                backfill_total=len(pkg_names),
                            )
                        )
                        batch = []
                else:
                    legacy_all.append(item)

            if processed_count >= max_cves_per_cycle:
                break

        completed = next_pkg_idx >= len(pkg_names)
        if batch_cb is not None and batch:
            batch_cb(
                CollectorResult(
                    source_name=self.source_name,
                    status="HEALTHY",
                    cves=batch,
                    total_reported=len(pkg_names),
                    pagination_completed=completed,
                    backfill_status="COMPLETED" if completed else "IN_PROGRESS",
                    backfill_cursor=json.dumps({"pkg_idx": 0 if completed else next_pkg_idx}),
                    backfill_processed=next_pkg_idx,
                    backfill_total=len(pkg_names),
                )
            )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=[] if batch_cb is not None else legacy_all,
            new_etag=resp.headers.get("ETag") if completed else None,
            new_last_modified=resp.headers.get("Last-Modified") if completed else None,
            total_reported=len(pkg_names),
            pagination_completed=completed,
            backfill_status="COMPLETED" if completed else "IN_PROGRESS",
            backfill_cursor=json.dumps({"pkg_idx": 0 if completed else next_pkg_idx}),
            backfill_processed=next_pkg_idx,
            backfill_total=len(pkg_names),
        )


