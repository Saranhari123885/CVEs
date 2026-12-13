"""NVD API 2.0 Collector with full offset pagination, 120-day chunking, multi-CVSS extraction, and resumable backfill."""

from datetime import datetime, timedelta, timezone
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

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


def _parse_cpe_parts(cpe_uri: str) -> Tuple[str, str]:
    # cpe:2.3:a:vendor:product:version:...
    parts = cpe_uri.split(":")
    if len(parts) >= 5:
        return parts[3] or "UNKNOWN", parts[4] or "UNKNOWN"
    return "UNKNOWN", "UNKNOWN"


def _extract_cvss(
    metrics: dict,
    *,
    published_at: Optional[datetime] = None,
    updated_at: Optional[datetime] = None,
) -> Tuple[Optional[float], Optional[str], Optional[str], str, Optional[Dict[str, Any]], List[NormalizedCVSSMetric]]:
    """Extract all available CVSS versions (v4.0, v3.1, v3.0, v2.0) and preserve per-version metrics."""
    extracted: List[NormalizedCVSSMetric] = []
    seen_keys: set[Tuple[str, str, str]] = set()

    for key, ver_label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        arr = metrics.get(key)
        if not arr or not isinstance(arr, list):
            continue
        for entry in arr:
            if not isinstance(entry, dict):
                continue
            data = entry.get("cvssData", {}) or {}
            score = parse_cvss_score(data.get("baseScore"))
            clean_vec, detected_ver = validate_cvss_vector(data.get("vectorString"), expected_version=ver_label)
            final_ver = detected_ver or ver_label
            if score is None and clean_vec is None:
                continue
            sev = str(data.get("baseSeverity") or entry.get("baseSeverity") or severity_from_cvss(score)).upper()
            m_type = str(entry.get("type") or "Primary")
            src_label = "NVD"
            dedupe_k = (final_ver, src_label, m_type)
            if dedupe_k in seen_keys:
                continue
            seen_keys.add(dedupe_k)
            extracted.append(
                NormalizedCVSSMetric(
                    cvss_version=final_ver,
                    source_name=src_label,
                    metric_type=m_type,
                    base_score=score,
                    severity=sev,
                    vector_string=clean_vec,
                    published_at=published_at,
                    source_updated_at=updated_at,
                )
            )

    best = select_display_cvss(extracted)
    details = build_cvss_details_map(extracted)
    if best is not None:
        return best.base_score, best.cvss_version, best.vector_string, best.severity, details, extracted
    return None, None, None, "UNKNOWN", None, extracted


def _parse_nvd_vuln(item: dict) -> Optional[NormalizedCVE]:
    cve_obj = item.get("cve", {}) or {}
    cve_id = cve_obj.get("id")
    if not cve_id:
        return None

    vuln_status = (cve_obj.get("vulnStatus") or "Analyzed").strip()
    record_status = "REJECTED" if vuln_status.lower() == "rejected" else "ACTIVE"

    descs = cve_obj.get("descriptions", []) or []
    en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    if not en_desc and descs:
        en_desc = descs[0].get("value", "")

    pub_dt = parse_iso_datetime(cve_obj.get("published"))
    mod_dt = parse_iso_datetime(cve_obj.get("lastModified"))
    score, cvss_ver, cvss_vec, sev, cvss_details, cvss_metrics = _extract_cvss(
        cve_obj.get("metrics", {}) or {},
        published_at=pub_dt,
        updated_at=mod_dt,
    )
    weaknesses = cve_obj.get("weaknesses", []) or []
    cwe_id = None
    if weaknesses:
        w_desc = weaknesses[0].get("description", []) or []
        if w_desc:
            cwe_id = w_desc[0].get("value")

    refs = [r.get("url") for r in (cve_obj.get("references") or []) if r.get("url")]

    affected: List[NormalizedAffectedProduct] = []
    if record_status != "REJECTED":
        for cfg in cve_obj.get("configurations", []) or []:
            for node in cfg.get("nodes", []) or []:
                for cm in node.get("cpeMatch", []) or []:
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

    return NormalizedCVE(
        cve_id=cve_id,
        title=(en_desc[:120] + "...") if len(en_desc) > 120 else (en_desc or cve_id),
        description=en_desc or "No description provided by NVD.",
        primary_source_name="NVD",
        source_record_id=cve_id,
        record_status=record_status,
        cvss_score=score,
        cvss_version=cvss_ver,
        cvss_vector=cvss_vec,
        cvss_details=cvss_details,
        cvss_metrics=cvss_metrics,
        severity=sev,
        cwe_id=cwe_id,
        published_at=pub_dt,
        last_modified_at=mod_dt,
        references=refs,
        affected_products=affected,
        raw_payload=cve_obj,
    )


class NVDCollector(BaseCollector):
    source_name = "NVD"
    display_name = "National Vulnerability Database (NVD v2.0)"
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def _fetch_window_pages(
        self,
        *,
        date_prefix: str,
        win_start: datetime,
        win_end: datetime,
        start_index: int,
        page_size: int,
        max_pages: int,
        headers: dict,
        pace_seconds: float,
        batch_cb: Optional[Callable[[CollectorResult], None]],
        cursor_builder: Optional[Callable[[int, int], str]] = None,
        backfill_mode: bool = False,
        total_so_far: int = 0,
    ) -> Tuple[List[NormalizedCVE], int, int, bool, Optional[str]]:
        """Fetch paginated pages for one <=120-day NVD window, persisting each batch cleanly."""
        collected_all: List[NormalizedCVE] = []
        pages_fetched = 0
        total_results = 0
        completed_window = False
        cur_idx = start_index

        while pages_fetched < max_pages:
            if pages_fetched > 0:
                self._sleep(pace_seconds)
            params = {
                f"{date_prefix}StartDate": win_start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                f"{date_prefix}EndDate": win_end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                "resultsPerPage": page_size,
                "startIndex": cur_idx,
            }
            resp, err = self.request_with_retry("GET", self.base_url, params=params, headers=headers)
            if err or resp is None:
                return collected_all, cur_idx, total_results, False, err or "Request failed"

            data, jerr = self.parse_json_safe(resp)
            if jerr or not isinstance(data, dict):
                return collected_all, cur_idx, total_results, False, jerr or "Malformed NVD JSON"

            total_results = int(data.get("totalResults", 0))
            vulns = data.get("vulnerabilities", []) or []
            page_cves: List[NormalizedCVE] = []
            skipped = 0
            for item in vulns:
                parsed = _parse_nvd_vuln(item)
                if parsed is None:
                    skipped += 1
                    continue
                page_cves.append(parsed)

            cur_idx += len(vulns)
            pages_fetched += 1
            completed_window = (not vulns) or (cur_idx >= total_results)

            if batch_cb is not None:
                cursor_val = cursor_builder(cur_idx, total_results) if cursor_builder else None
                batch_cb(
                    CollectorResult(
                        source_name=self.source_name,
                        status="HEALTHY",
                        cves=page_cves,
                        total_reported=total_results,
                        skipped_count=skipped,
                        pagination_completed=completed_window,
                        backfill_status=("IN_PROGRESS" if backfill_mode and not completed_window else None),
                        backfill_cursor=(cursor_val if backfill_mode else None),
                        backfill_processed=(total_so_far + len(collected_all) + len(page_cves)) if backfill_mode else None,
                        backfill_total=(total_results if backfill_mode and total_results else None),
                    )
                )
            else:
                collected_all.extend(page_cves)

            if completed_window:
                break

        return collected_all, cur_idx, total_results, completed_window, None

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        return self.collect_batches(db, source, batch_cb=None)

    def collect_batches(
        self,
        db: Session,
        source: VulnerabilitySource,
        batch_cb: Optional[Callable[[CollectorResult], None]] = None,
    ) -> CollectorResult:
        settings = get_settings()
        now = datetime.now(timezone.utc)
        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY
        pace_seconds = 0.7 if settings.NVD_API_KEY else 6.2
        page_size = 2000

        # 1. Incremental sync over lastModStartDate in <= 120-day chunks (complete offset pagination)
        inc_start = (
            source.last_successful_sync - timedelta(minutes=10)
            if source.last_successful_sync
            else now - timedelta(days=7)
        )
        if inc_start.tzinfo is None:
            inc_start = inc_start.replace(tzinfo=timezone.utc)

        # Resume incomplete incremental offset if prior incremental fetch stopped mid-way
        resume_inc_idx = 0
        if source.last_cursor and source.last_cursor.startswith("INC|"):
            try:
                parts = source.last_cursor.split("|")
                inc_start = parse_iso_datetime(parts[1]) or inc_start
                resume_inc_idx = max(0, int(parts[2]))
            except (ValueError, IndexError):
                resume_inc_idx = 0

        all_collected: List[NormalizedCVE] = []
        inc_max_pages = max(10, settings.BACKFILL_MAX_PAGES_PER_CYCLE * 4)
        total_inc_reported = 0
        win_start = inc_start
        first_chunk = True
        while win_start < now:
            win_end = min(win_start + timedelta(days=119), now)
            start_idx = resume_inc_idx if first_chunk else 0
            first_chunk = False

            def _inc_cursor(next_i: int, _tot: int, ws: datetime = win_start) -> str:
                return f"INC|{ws.isoformat()}|{next_i}"

            chunk_cves, next_idx, chunk_total, chunk_done, err = self._fetch_window_pages(
                date_prefix="lastMod",
                win_start=win_start,
                win_end=win_end,
                start_index=start_idx,
                page_size=page_size,
                max_pages=inc_max_pages,
                headers=headers,
                pace_seconds=pace_seconds,
                batch_cb=batch_cb,
                cursor_builder=_inc_cursor,
            )
            all_collected.extend(chunk_cves)
            total_inc_reported += chunk_total
            if err or not chunk_done:
                partial_cursor = f"INC|{win_start.isoformat()}|{next_idx}"
                had_progress = bool(all_collected or batch_cb is not None and next_idx > start_idx)
                return CollectorResult(
                    source_name=self.source_name,
                    status="DEGRADED" if had_progress else "ERROR",
                    cves=[] if batch_cb is not None else all_collected,
                    new_cursor=partial_cursor,
                    error_message=err or f"Incremental NVD pagination incomplete at startIndex={next_idx}/{chunk_total}",
                    total_reported=total_inc_reported or None,
                    pagination_completed=False,
                )
            win_start = win_end

        # 2. Resumable historical backfill (bounded per cycle) when HISTORICAL_BACKFILL_ENABLED=True
        bf_status = source.backfill_status or "NOT_STARTED"
        bf_cursor = source.backfill_cursor
        bf_processed = source.backfill_processed or 0
        bf_total = source.backfill_total
        if (
            self._external_client is None
            and settings.HISTORICAL_BACKFILL_ENABLED
            and bf_status != "COMPLETED"
            and batch_cb is not None
        ):
            bf_start_bound = parse_iso_datetime(f"{settings.HISTORICAL_BACKFILL_START_DATE}T00:00:00Z") or (
                now - timedelta(days=365)
            )
            cur_ws = bf_start_bound
            cur_we = min(cur_ws + timedelta(days=119), now)
            cur_idx = 0
            if bf_cursor:
                try:
                    c_obj = json.loads(bf_cursor)
                    cur_ws = parse_iso_datetime(c_obj.get("ws")) or cur_ws
                    cur_we = parse_iso_datetime(c_obj.get("we")) or min(cur_ws + timedelta(days=119), now)
                    cur_idx = int(c_obj.get("idx", 0))
                except (ValueError, TypeError):
                    pass

            if cur_ws < now:
                def _bf_cursor(next_i: int, _tot: int, ws: datetime = cur_ws, we: datetime = cur_we) -> str:
                    return json.dumps({"ws": ws.isoformat(), "we": we.isoformat(), "idx": next_i})

                bf_cves, bf_next_idx, bf_win_total, bf_win_done, bf_err = self._fetch_window_pages(
                    date_prefix="pub",
                    win_start=cur_ws,
                    win_end=cur_we,
                    start_index=cur_idx,
                    page_size=page_size,
                    max_pages=max(1, settings.BACKFILL_MAX_PAGES_PER_CYCLE),
                    headers=headers,
                    pace_seconds=pace_seconds,
                    batch_cb=batch_cb,
                    cursor_builder=_bf_cursor,
                    backfill_mode=True,
                    total_so_far=bf_processed,
                )
                bf_processed += len(bf_cves)
                bf_total = bf_win_total or bf_total
                if bf_err:
                    bf_status = "PARTIAL"
                    bf_cursor = json.dumps({"ws": cur_ws.isoformat(), "we": cur_we.isoformat(), "idx": bf_next_idx})
                elif bf_win_done:
                    next_ws = cur_we
                    if next_ws >= now - timedelta(hours=1):
                        bf_status = "COMPLETED"
                        bf_cursor = json.dumps({"ws": cur_ws.isoformat(), "we": cur_we.isoformat(), "idx": bf_next_idx, "done": True})
                    else:
                        next_we = min(next_ws + timedelta(days=119), now)
                        bf_status = "IN_PROGRESS"
                        bf_cursor = json.dumps({"ws": next_ws.isoformat(), "we": next_we.isoformat(), "idx": 0})
                else:
                    bf_status = "IN_PROGRESS"
                    bf_cursor = json.dumps({"ws": cur_ws.isoformat(), "we": cur_we.isoformat(), "idx": bf_next_idx})

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=[] if batch_cb is not None else all_collected,
            new_cursor=now.isoformat(),
            total_reported=total_inc_reported or len(all_collected),
            pagination_completed=True,
            backfill_status=bf_status,
            backfill_cursor=bf_cursor,
            backfill_processed=bf_processed,
            backfill_total=bf_total,
        )

    def collect_cve_ids(
        self,
        db: Session,
        cve_ids: List[str],
    ) -> Dict[str, Any]:
        """Targeted, rate-limit-compliant NVD API 2.0 recovery for specific CVE IDs."""
        from app.collectors.base import upsert_normalized_cve_with_outcome

        settings = get_settings()
        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY
        pace_seconds = 0.7 if settings.NVD_API_KEY else 6.2

        summary: Dict[str, Any] = {
            "requested": len(cve_ids),
            "found": 0,
            "not_found": [],
            "errors": {},
            "inserted": 0,
            "updated": 0,
            "deduped": 0,
        }
        for idx, cid in enumerate(cve_ids):
            if idx > 0:
                self._sleep(pace_seconds)
            resp, err = self.request_with_retry(
                "GET",
                self.base_url,
                params={"cveId": cid},
                headers=headers,
            )
            if err or resp is None:
                summary["errors"][cid] = err or "Request failed"
                continue
            data, jerr = self.parse_json_safe(resp)
            if jerr or not isinstance(data, dict):
                summary["errors"][cid] = jerr or "Malformed NVD JSON"
                continue
            vulns = data.get("vulnerabilities") or []
            if not vulns:
                summary["not_found"].append(cid)
                continue
            parsed = _parse_nvd_vuln(vulns[0])
            if parsed is None:
                summary["not_found"].append(cid)
                continue
            summary["found"] += 1
            _cve, outcome = upsert_normalized_cve_with_outcome(db, parsed)
            summary[outcome.lower()] += 1
        db.flush()
        return summary


