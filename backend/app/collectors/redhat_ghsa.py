"""Red Hat Security Data API & GitHub Security Advisories (GHSA) Collectors."""

from datetime import datetime, timedelta, timezone
import json
import re
from typing import Callable, List, Optional, Tuple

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
    extract_redhat_cvss_metrics,
    parse_cvss_score,
    select_display_cvss,
    validate_cvss_vector,
)
from app.core.config import get_settings
from app.models.cve import VulnerabilitySource


_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _parse_ghsa_range(raw_range: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """Parse GHSA range expressions like '>= 1.0.0, < 1.2.5' into bound fields."""
    if not raw_range:
        return None, None, None, None
    s_inc = s_exc = e_inc = e_exc = None
    for part in str(raw_range).split(","):
        tok = part.strip()
        if tok.startswith(">="):
            s_inc = tok[2:].strip() or s_inc
        elif tok.startswith(">"):
            s_exc = tok[1:].strip() or s_exc
        elif tok.startswith("<="):
            e_inc = tok[2:].strip() or e_inc
        elif tok.startswith("<"):
            e_exc = tok[1:].strip() or e_exc
        elif tok.startswith("="):
            val = tok[1:].strip()
            s_inc = val or s_inc
            e_inc = val or e_inc
    return s_inc, s_exc, e_inc, e_exc


class RedHatCollector(BaseCollector):
    source_name = "REDHAT_RHSA"
    display_name = "Red Hat Security Data API"
    base_url = "https://access.redhat.com/hydra/rest/securitydata/cve.json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        if source.last_successful_sync:
            after_date = (source.last_successful_sync - timedelta(days=1)).strftime("%Y-%m-%d")
        elif settings.HISTORICAL_BACKFILL_ENABLED and self._external_client is None:
            after_date = settings.HISTORICAL_BACKFILL_START_DATE
        else:
            after_date = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")

        page = 1
        if source.backfill_cursor and source.backfill_status in ("IN_PROGRESS", "PARTIAL"):
            try:
                st = json.loads(source.backfill_cursor)
                after_date = st.get("after") or after_date
                page = max(1, int(st.get("page", 1)))
            except (ValueError, TypeError):
                pass

        per_page = 100
        max_pages = 5 if self._external_client is not None else max(3, settings.BACKFILL_MAX_PAGES_PER_CYCLE * 2)
        legacy_all: List[NormalizedCVE] = []
        total_processed = 0
        latest_etag = source.etag
        latest_lm = source.last_modified_header
        completed = False

        for _ in range(max_pages):
            resp, err = self.request_with_retry(
                "GET",
                self.base_url,
                params={"after": after_date, "per_page": per_page, "page": page},
                etag=source.etag if page == 1 else None,
                last_modified=source.last_modified_header if page == 1 else None,
            )
            if err or resp is None:
                if total_processed > 0 or batch_cb is not None and page > 1:
                    return CollectorResult(
                        source_name=self.source_name,
                        status="DEGRADED",
                        cves=[] if batch_cb is not None else legacy_all,
                        error_message=err,
                        pagination_completed=False,
                        backfill_status="PARTIAL",
                        backfill_cursor=json.dumps({"after": after_date, "page": page}),
                        backfill_processed=total_processed,
                    )
                return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)

            if resp.status_code == 304:
                return CollectorResult(
                    source_name=self.source_name,
                    status="NOT_MODIFIED",
                    pagination_completed=True,
                    backfill_status="COMPLETED",
                )

            if page == 1:
                latest_etag = resp.headers.get("ETag") or latest_etag
                latest_lm = resp.headers.get("Last-Modified") or latest_lm

            entries, jerr = self.parse_json_safe(resp)
            if jerr or not isinstance(entries, list):
                return CollectorResult(
                    source_name=self.source_name,
                    status="DEGRADED" if total_processed > 0 else "ERROR",
                    cves=[] if batch_cb is not None else legacy_all,
                    error_message=jerr or "Invalid JSON list from Red Hat API",
                    pagination_completed=False,
                )

            page_cves: List[NormalizedCVE] = []
            skipped = 0
            for item in entries:
                cve_id = item.get("CVE")
                if not cve_id:
                    skipped += 1
                    continue
                sev = (item.get("severity") or "UNKNOWN").upper()
                if sev == "IMPORTANT":
                    sev = "HIGH"
                elif sev == "MODERATE":
                    sev = "MEDIUM"
                desc = item.get("bugzilla_description") or cve_id
                affected: List[NormalizedAffectedProduct] = []
                for pkg in (item.get("affected_packages") or [])[:25]:
                    raw_pkg = str(pkg).strip()
                    parts = raw_pkg.rsplit("-", 2)
                    pkg_name = parts[0] if len(parts) == 3 and any(ch.isdigit() for ch in parts[1]) else raw_pkg.split("-")[0]
                    affected.append(
                        NormalizedAffectedProduct(
                            source_name="REDHAT_RHSA",
                            source_record_id=cve_id,
                            vendor="redhat",
                            product=pkg_name,
                            package_name=pkg_name,
                            ecosystem="RedHat",
                            affected_status="AFFECTED",
                        )
                    )
                pub_dt = parse_iso_datetime(item.get("public_date"))
                rh_metrics = extract_redhat_cvss_metrics(item, published_at=pub_dt)
                best_m = select_display_cvss(rh_metrics)
                cvss_details = build_cvss_details_map(rh_metrics)
                final_sev = sev if sev != "UNKNOWN" else (best_m.severity if best_m else "UNKNOWN")
                page_cves.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=desc[:200],
                        description=desc,
                        primary_source_name="REDHAT_RHSA",
                        source_record_id=cve_id,
                        cvss_score=best_m.base_score if best_m else None,
                        cvss_version=best_m.cvss_version if best_m else None,
                        cvss_vector=best_m.vector_string if best_m else None,
                        cvss_details=cvss_details,
                        cvss_metrics=rh_metrics,
                        severity=final_sev,
                        cwe_id=item.get("CWE"),
                        published_at=pub_dt,
                        references=[item.get("resource_url")] if item.get("resource_url") else [],
                        affected_products=affected,
                        raw_payload=item,
                    )
                )

            total_processed += len(page_cves)
            completed = len(entries) < per_page
            page += 1
            next_cursor = json.dumps({"after": after_date, "page": 1 if completed else page})
            if batch_cb is not None and page_cves:
                batch_cb(
                    CollectorResult(
                        source_name=self.source_name,
                        status="HEALTHY",
                        cves=page_cves,
                        skipped_count=skipped,
                        pagination_completed=completed,
                        backfill_status="COMPLETED" if completed else "IN_PROGRESS",
                        backfill_cursor=next_cursor,
                        backfill_processed=total_processed,
                    )
                )
            else:
                legacy_all.extend(page_cves)

            if completed or not entries:
                completed = True
                break

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=[] if batch_cb is not None else legacy_all,
            new_etag=latest_etag,
            new_last_modified=latest_lm,
            new_cursor=datetime.now(timezone.utc).isoformat(),
            pagination_completed=completed,
            backfill_status="COMPLETED" if completed else "IN_PROGRESS",
            backfill_cursor=json.dumps({"after": after_date, "page": 1 if completed else page}),
            backfill_processed=total_processed,
        )


class GitHubAdvisoryCollector(BaseCollector):
    source_name = "GITHUB_GHSA"
    display_name = "GitHub Security Advisories (Reviewed)"
    base_url = "https://api.github.com/advisories"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        headers = {"Accept": "application/vnd.github+json"}
        if settings.GITHUB_ADVISORY_TOKEN:
            headers["Authorization"] = f"Bearer {settings.GITHUB_ADVISORY_TOKEN}"

        next_url: Optional[str] = None
        params: Optional[dict] = {"per_page": 100, "type": "reviewed", "sort": "updated", "direction": "desc"}
        if source.backfill_cursor and source.backfill_status in ("IN_PROGRESS", "PARTIAL"):
            try:
                st = json.loads(source.backfill_cursor)
                if st.get("next_url"):
                    next_url = st["next_url"]
                    params = None
            except (ValueError, TypeError):
                pass
        elif source.last_successful_sync and self._external_client is None:
            since = (source.last_successful_sync - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
            params["modified"] = f">={since}"
        elif settings.HISTORICAL_BACKFILL_ENABLED and self._external_client is None and source.backfill_status == "NOT_STARTED":
            params["published"] = f">={settings.HISTORICAL_BACKFILL_START_DATE}"

        max_pages = 5 if self._external_client is not None else max(3, settings.BACKFILL_MAX_PAGES_PER_CYCLE)
        legacy_all: List[NormalizedCVE] = []
        total_processed = 0
        latest_etag = source.etag
        latest_lm = source.last_modified_header
        completed = False

        for page_num in range(max_pages):
            target_url = next_url or self.base_url
            resp, err = self.request_with_retry(
                "GET",
                target_url,
                params=params if next_url is None else None,
                headers=headers,
                etag=source.etag if page_num == 0 and next_url is None else None,
                last_modified=source.last_modified_header if page_num == 0 and next_url is None else None,
            )
            if err or resp is None:
                if total_processed > 0:
                    return CollectorResult(
                        source_name=self.source_name,
                        status="DEGRADED",
                        cves=[] if batch_cb is not None else legacy_all,
                        error_message=err,
                        pagination_completed=False,
                        backfill_status="PARTIAL",
                        backfill_cursor=json.dumps({"next_url": next_url}),
                        backfill_processed=total_processed,
                    )
                return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)

            if resp.status_code == 304:
                return CollectorResult(
                    source_name=self.source_name,
                    status="NOT_MODIFIED",
                    pagination_completed=True,
                    backfill_status="COMPLETED",
                )

            if page_num == 0 and next_url is None:
                latest_etag = resp.headers.get("ETag") or latest_etag
                latest_lm = resp.headers.get("Last-Modified") or latest_lm

            advisories, jerr = self.parse_json_safe(resp)
            if jerr or not isinstance(advisories, list):
                return CollectorResult(
                    source_name=self.source_name,
                    status="DEGRADED" if total_processed > 0 else "ERROR",
                    cves=[] if batch_cb is not None else legacy_all,
                    error_message=jerr or "Invalid JSON list from GitHub Advisory API",
                    pagination_completed=False,
                )

            page_cves: List[NormalizedCVE] = []
            skipped = 0
            for adv in advisories:
                ghsa_id = adv.get("ghsa_id")
                cve_id = adv.get("cve_id") or ghsa_id
                if not cve_id:
                    skipped += 1
                    continue
                is_withdrawn = bool(adv.get("withdrawn_at"))
                cvss = adv.get("cvss") or {}
                affected: List[NormalizedAffectedProduct] = []
                if not is_withdrawn:
                    for vuln in adv.get("vulnerabilities", []) or []:
                        pkg = vuln.get("package") or {}
                        pkg_name = pkg.get("name", "UNKNOWN")
                        eco = pkg.get("ecosystem", "UNKNOWN")
                        patched = vuln.get("first_patched_version")
                        s_inc, s_exc, e_inc, e_exc = _parse_ghsa_range(vuln.get("vulnerable_version_range"))
                        affected.append(
                            NormalizedAffectedProduct(
                                source_name="GITHUB_GHSA",
                                source_record_id=ghsa_id,
                                vendor=eco.lower(),
                                product=pkg_name,
                                package_name=pkg_name,
                                ecosystem=eco,
                                version_start_including=s_inc,
                                version_start_excluding=s_exc,
                                version_end_including=e_inc,
                                version_end_excluding=e_exc or patched,
                                fixed_version=patched,
                                affected_status="AFFECTED",
                            )
                        )
                raw_sev = (adv.get("severity") or "UNKNOWN").upper()
                sev_mapped = "MEDIUM" if raw_sev == "MODERATE" else raw_sev
                aliases = [x for x in (adv.get("identifiers") or []) if isinstance(x, dict) and x.get("value")]
                alias_ids = [str(x["value"]) for x in aliases] + ([ghsa_id] if ghsa_id else [])
                refs = [adv.get("html_url")] if adv.get("html_url") else []
                refs.extend([r for r in (adv.get("references") or []) if isinstance(r, str)][:10])

                pub_dt = parse_iso_datetime(adv.get("published_at"))
                upd_dt = parse_iso_datetime(adv.get("updated_at"))
                ghsa_metrics: List[NormalizedCVSSMetric] = []
                cvss_sevs = adv.get("cvss_severities") if isinstance(adv.get("cvss_severities"), dict) else {}
                for field_key, fallback_ver in (("cvss_v4", "4.0"), ("cvss_v3", "3.1")):
                    sub = cvss_sevs.get(field_key)
                    if isinstance(sub, dict):
                        sc = parse_cvss_score(sub.get("score"))
                        vec, det_ver = validate_cvss_vector(sub.get("vector_string"))
                        # GitHub omits unset CVSS slots using {"score": 0.0, "vector_string": null}
                        if vec is None and (sc is None or sc == 0.0):
                            continue
                        ver = det_ver or fallback_ver
                        ghsa_metrics.append(
                            NormalizedCVSSMetric(
                                cvss_version=ver,
                                source_name="GITHUB_GHSA",
                                metric_type="Vendor",
                                base_score=sc,
                                severity=severity_from_cvss(sc) if sc is not None else sev_mapped,
                                vector_string=vec,
                                published_at=pub_dt,
                                source_updated_at=upd_dt,
                            )
                        )
                cvss_sc = parse_cvss_score(cvss.get("score"))
                cvss_vec, det_cv = validate_cvss_vector(cvss.get("vector_string"))
                if cvss_vec is None and (cvss_sc is None or cvss_sc == 0.0):
                    cvss_sc = None
                if (cvss_sc is not None or cvss_vec is not None) and not any(
                    m.cvss_version == (det_cv or "3.1") for m in ghsa_metrics
                ):
                    ver = det_cv or ("3.1" if cvss_sc is not None else None)
                    if ver:
                        ghsa_metrics.append(
                            NormalizedCVSSMetric(
                                cvss_version=ver,
                                source_name="GITHUB_GHSA",
                                metric_type="Vendor",
                                base_score=cvss_sc,
                                severity=severity_from_cvss(cvss_sc) if cvss_sc is not None else sev_mapped,
                                vector_string=cvss_vec,
                                published_at=pub_dt,
                                source_updated_at=upd_dt,
                            )
                        )
                best_ghsa = select_display_cvss(ghsa_metrics)
                ghsa_details = build_cvss_details_map(ghsa_metrics)

                page_cves.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=(adv.get("summary") or cve_id)[:512],
                        description=adv.get("description") or adv.get("summary") or cve_id,
                        primary_source_name="GITHUB_GHSA",
                        source_record_id=ghsa_id,
                        record_status="WITHDRAWN" if is_withdrawn else "ACTIVE",
                        advisory_ids=[a for a in alias_ids if a != cve_id],
                        cvss_score=best_ghsa.base_score if best_ghsa else cvss_sc,
                        cvss_version=best_ghsa.cvss_version if best_ghsa else det_cv,
                        cvss_vector=best_ghsa.vector_string if best_ghsa else cvss_vec,
                        cvss_details=ghsa_details,
                        cvss_metrics=ghsa_metrics,
                        severity=sev_mapped,
                        published_at=pub_dt,
                        last_modified_at=upd_dt,
                        references=refs,
                        affected_products=affected,
                        raw_payload=adv,
                    )
                )

            link_hdr = resp.headers.get("Link") or ""
            m_next = _LINK_NEXT_RE.search(link_hdr)
            next_url = m_next.group(1) if m_next else None
            params = None
            total_processed += len(page_cves)
            completed = next_url is None or not advisories

            if batch_cb is not None and page_cves:
                batch_cb(
                    CollectorResult(
                        source_name=self.source_name,
                        status="HEALTHY",
                        cves=page_cves,
                        skipped_count=skipped,
                        pagination_completed=completed,
                        backfill_status="COMPLETED" if completed else "IN_PROGRESS",
                        backfill_cursor=json.dumps({"next_url": next_url}),
                        backfill_processed=total_processed,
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
            new_etag=latest_etag,
            new_last_modified=latest_lm,
            new_cursor=datetime.now(timezone.utc).isoformat(),
            pagination_completed=completed,
            backfill_status="COMPLETED" if completed else "IN_PROGRESS",
            backfill_cursor=json.dumps({"next_url": next_url}),
            backfill_processed=total_processed,
        )


