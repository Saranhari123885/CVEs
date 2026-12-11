"""Ubuntu Security Notices / CVE API & Debian Security Tracker Collectors."""

from typing import List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
)
from app.models.cve import VulnerabilitySource
from app.models.inventory import Technology


class UbuntuSecurityCollector(BaseCollector):
    source_name = "UBUNTU_USN"
    display_name = "Ubuntu Security Notices & CVE Tracker"
    base_url = "https://ubuntu.com/security/cves.json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        collected: List[NormalizedCVE] = []
        new_etag = source.etag
        new_lm = source.last_modified_header

        for offset in (0, 20, 40):
            resp, err = self.request_with_retry(
                "GET",
                self.base_url,
                params={"limit": 20, "offset": offset},
                etag=source.etag if offset == 0 else None,
                last_modified=source.last_modified_header if offset == 0 else None,
            )
            if err or resp is None:
                if offset == 0:
                    return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)
                break
            if resp.status_code == 304:
                return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")

            if offset == 0:
                new_etag = resp.headers.get("ETag")
                new_lm = resp.headers.get("Last-Modified")

            data = resp.json()
            cves_raw = data.get("cves", [])
            if not cves_raw:
                break
            for item in cves_raw:
                cve_id = item.get("id")
                if not cve_id or not cve_id.startswith("CVE-"):
                    continue
                desc = item.get("description") or item.get("ubuntu_description") or cve_id
                prio = (item.get("priority") or "unknown").upper()
                sev_map = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "LOW"}

                affected: List[NormalizedAffectedProduct] = []
                for pkg in item.get("packages", []):
                    pkg_name = pkg.get("name", "UNKNOWN")
                    for st in pkg.get("statuses", []):
                        rel = st.get("release_codename")
                        status = (st.get("status") or "").lower()
                        pocket_ver = st.get("description") or None
                        aff_status = "AFFECTED"
                        fixed_ver = None
                        if status == "released":
                            aff_status = "FIXED"
                            fixed_ver = pocket_ver
                        elif status in ("not-affected", "ignored", "DNE"):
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

                collected.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=desc[:200],
                        description=desc,
                        primary_source_name="UBUNTU_USN",
                        source_record_id=cve_id,
                        cvss_score=item.get("cvss3"),
                        cvss_version="3.1" if item.get("cvss3") else None,
                        severity=sev_map.get(prio, "UNKNOWN"),
                        published_at=parse_iso_datetime(item.get("published")),
                        last_modified_at=parse_iso_datetime(item.get("updated_at")),
                        references=[f"https://ubuntu.com/security/{cve_id}"],
                        affected_products=affected,
                        raw_payload=item,
                    )
                )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=new_etag,
            new_last_modified=new_lm,
        )


class DebianSecurityCollector(BaseCollector):
    source_name = "DEBIAN_TRACKER"
    display_name = "Debian Security Tracker"
    base_url = "https://security-tracker.debian.org/tracker/data/json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        # Use conditional GET (ETag / Last-Modified) because tracker JSON is large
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

        # Index only packages present in our active inventory to avoid storing 50,000 unrelated packages
        inv_names = {
            (t.source_package_name or t.normalized_name)
            for t in db.scalars(select(Technology).where(Technology.active_in_latest_import == True)).all()  # noqa: E712
        }
        tracker = resp.json()
        collected: List[NormalizedCVE] = []

        for pkg_name, cve_dict in tracker.items():
            if pkg_name not in inv_names or not isinstance(cve_dict, dict):
                continue
            for cve_id, details in list(cve_dict.items())[:20]:
                if not cve_id.startswith("CVE-"):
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
                collected.append(
                    NormalizedCVE(
                        cve_id=cve_id,
                        title=desc[:200],
                        description=desc,
                        primary_source_name="DEBIAN_TRACKER",
                        source_record_id=f"{pkg_name}:{cve_id}",
                        references=[f"https://security-tracker.debian.org/tracker/{cve_id}"],
                        affected_products=affected,
                    )
                )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected[:200],
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
        )

