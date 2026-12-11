"""Privacy-First OSV.dev Bulk Feed Collector.

Downloads public OSV bulk ecosystem ZIP archives (Ubuntu, PyPI, npm, etc.)
with ETag/Last-Modified caching and filters/matches locally.
NEVER sends private organizational package names to external APIs.
"""

import io
import json
import re
from typing import List, Optional
import zipfile

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
)
from app.models.cve import VulnerabilitySource


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")


class OSVCollector(BaseCollector):
    source_name = "OSV"
    display_name = "OSV.dev Public Bulk Feeds (Privacy-First Local Sync)"
    base_url = "https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip"

    # Public bulk ecosystem archives (zero inventory data transmitted; bounded size)
    # Ubuntu & Debian advisories are also fetched via UBUNTU_USN & DEBIAN_TRACKER.
    BULK_ECOSYSTEM_FEEDS = [
        ("Alpine", "https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip"),
    ]

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        collected: List[NormalizedCVE] = []
        latest_etag = source.etag
        latest_lm = source.last_modified_header
        any_error: Optional[str] = None
        all_not_modified = True

        for eco_label, feed_url in self.BULK_ECOSYSTEM_FEEDS:
            resp, err = self.request_with_retry(
                "GET",
                feed_url,
                etag=source.etag,
                last_modified=source.last_modified_header,
            )
            if err or resp is None:
                any_error = err or f"Failed fetching {feed_url}"
                all_not_modified = False
                continue
            if resp.status_code == 304:
                continue

            all_not_modified = False
            if len(resp.content) > 60 * 1024 * 1024:
                any_error = f"Bulk feed {feed_url} exceeded 60MB safety limit"
                continue
            latest_etag = resp.headers.get("ETag") or latest_etag
            latest_lm = resp.headers.get("Last-Modified") or latest_lm

            try:
                zf = zipfile.ZipFile(io.BytesIO(resp.content))
            except zipfile.BadZipFile:
                any_error = f"Corrupted ZIP archive received from {feed_url}"
                continue

            # Parse newest entries first (reverse alphabetical by year/ID) bounded to 250 per cycle
            names = sorted((n for n in zf.namelist() if n.endswith(".json")), reverse=True)[:250]
            for entry_name in names:
                try:
                    vuln = json.loads(zf.read(entry_name).decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                vid = vuln.get("id", entry_name)
                if vuln.get("withdrawn"):
                    continue
                aliases = vuln.get("aliases", [])
                cve_id = next((a for a in aliases if a.startswith("CVE-")), None)
                if not cve_id:
                    m = CVE_RE.search(vid)
                    cve_id = m.group(0) if m else vid

                summary = vuln.get("summary") or vuln.get("details") or vid
                details = vuln.get("details") or summary
                refs = [r.get("url") for r in vuln.get("references", []) if r.get("url")]

                affected_list: List[NormalizedAffectedProduct] = []
                for aff in vuln.get("affected", []):
                    pkg = aff.get("package", {})
                    pkg_name = pkg.get("name", "UNKNOWN")
                    eco = pkg.get("ecosystem", eco_label)
                    purl = pkg.get("purl")
                    distro_rel: Optional[str] = None
                    if ":" in eco:
                        base_eco, distro_rel = eco.split(":", 1)
                    else:
                        base_eco = eco

                    fixed_ver = None
                    intro_ver = None
                    for rng in aff.get("ranges", []):
                        for ev in rng.get("events", []):
                            if "introduced" in ev:
                                intro_ver = ev["introduced"]
                            if "fixed" in ev:
                                fixed_ver = ev["fixed"]

                    affected_list.append(
                        NormalizedAffectedProduct(
                            source_name="OSV",
                            source_record_id=vid,
                            vendor=base_eco.lower(),
                            product=pkg_name,
                            package_name=pkg_name,
                            ecosystem=base_eco,
                            distro_release=distro_rel,
                            purl=purl,
                            version_start_including=intro_ver,
                            version_end_excluding=fixed_ver,
                            fixed_version=fixed_ver,
                            affected_status="AFFECTED",
                            raw_fragment=aff,
                        )
                    )

                collected.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=summary[:512],
                        description=details,
                        primary_source_name="OSV",
                        source_record_id=vid,
                        published_at=parse_iso_datetime(vuln.get("published")),
                        last_modified_at=parse_iso_datetime(vuln.get("modified")),
                        references=refs,
                        affected_products=affected_list,
                        raw_payload=vuln,
                    )
                )

        if all_not_modified:
            return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")
        if any_error and not collected:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=any_error)
        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=latest_etag,
            new_last_modified=latest_lm,
        )
