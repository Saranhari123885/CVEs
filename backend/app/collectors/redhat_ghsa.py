"""Red Hat Security Data API & GitHub Security Advisories (GHSA) Collectors."""

from datetime import datetime, timedelta, timezone
from typing import List

from sqlalchemy.orm import Session

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    NormalizedAffectedProduct,
    NormalizedCVE,
    parse_iso_datetime,
)
from app.core.config import get_settings
from app.models.cve import VulnerabilitySource


class RedHatCollector(BaseCollector):
    source_name = "REDHAT_RHSA"
    display_name = "Red Hat Security Data API"
    base_url = "https://access.redhat.com/hydra/rest/securitydata/cve.json"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        after_date = (
            (source.last_successful_sync - timedelta(days=1)).strftime("%Y-%m-%d")
            if source.last_successful_sync
            else (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
        )
        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            params={"after": after_date, "per_page": 50},
            etag=source.etag,
            last_modified=source.last_modified_header,
        )
        if err or resp is None:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)
        if resp.status_code == 304:
            return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")

        entries = resp.json()
        collected: List[NormalizedCVE] = []
        for item in entries:
            cve_id = item.get("CVE")
            if not cve_id:
                continue
            sev = (item.get("severity") or "UNKNOWN").upper()
            if sev == "IMPORTANT":
                sev = "HIGH"
            elif sev == "MODERATE":
                sev = "MEDIUM"
            desc = item.get("bugzilla_description") or cve_id
            affected: List[NormalizedAffectedProduct] = []
            for pkg in item.get("affected_packages", [])[:15]:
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
            collected.append(
                NormalizedCVE(
                    cve_id=cve_id,
                    title=desc[:200],
                    description=desc,
                    primary_source_name="REDHAT_RHSA",
                    source_record_id=cve_id,
                    cvss_score=float(item["cvss3_score"]) if item.get("cvss3_score") else None,
                    cvss_version="3.1" if item.get("cvss3_score") else None,
                    severity=sev,
                    cwe_id=item.get("CWE"),
                    published_at=parse_iso_datetime(item.get("public_date")),
                    references=[item.get("resource_url")] if item.get("resource_url") else [],
                    affected_products=affected,
                    raw_payload=item,
                )
            )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
        )


class GitHubAdvisoryCollector(BaseCollector):
    source_name = "GITHUB_GHSA"
    display_name = "GitHub Security Advisories (Reviewed)"
    base_url = "https://api.github.com/advisories"

    def collect(self, db: Session, source: VulnerabilitySource) -> CollectorResult:
        settings = get_settings()
        headers = {"Accept": "application/vnd.github+json"}
        if settings.GITHUB_ADVISORY_TOKEN:
            headers["Authorization"] = f"Bearer {settings.GITHUB_ADVISORY_TOKEN}"

        resp, err = self.request_with_retry(
            "GET",
            self.base_url,
            params={"per_page": 50, "type": "reviewed"},
            headers=headers,
            etag=source.etag,
            last_modified=source.last_modified_header,
        )
        if err or resp is None:
            return CollectorResult(source_name=self.source_name, status="ERROR", error_message=err)
        if resp.status_code == 304:
            return CollectorResult(source_name=self.source_name, status="NOT_MODIFIED")

        advisories = resp.json()
        collected: List[NormalizedCVE] = []
        for adv in advisories:
            cve_id = adv.get("cve_id") or adv.get("ghsa_id")
            if not cve_id:
                continue
            cvss = adv.get("cvss") or {}
            affected: List[NormalizedAffectedProduct] = []
            for vuln in adv.get("vulnerabilities", []):
                pkg = vuln.get("package") or {}
                pkg_name = pkg.get("name", "UNKNOWN")
                eco = pkg.get("ecosystem", "UNKNOWN")
                patched = vuln.get("first_patched_version")
                affected.append(
                    NormalizedAffectedProduct(
                        source_name="GITHUB_GHSA",
                        source_record_id=adv.get("ghsa_id"),
                        vendor=eco.lower(),
                        product=pkg_name,
                        package_name=pkg_name,
                        ecosystem=eco,
                        version_end_excluding=patched,
                        fixed_version=patched,
                        affected_status="AFFECTED",
                    )
                )
            raw_sev = (adv.get("severity") or "UNKNOWN").upper()
            sev_mapped = "MEDIUM" if raw_sev == "MODERATE" else raw_sev
            collected.append(
                NormalizedCVE(
                    cve_id=cve_id,
                    title=(adv.get("summary") or cve_id)[:512],
                    description=adv.get("description") or adv.get("summary") or cve_id,
                    primary_source_name="GITHUB_GHSA",
                    source_record_id=adv.get("ghsa_id"),
                    cvss_score=cvss.get("score"),
                    cvss_vector=cvss.get("vector_string"),
                    severity=sev_mapped,
                    published_at=parse_iso_datetime(adv.get("published_at")),
                    last_modified_at=parse_iso_datetime(adv.get("updated_at")),
                    references=[adv.get("html_url")] if adv.get("html_url") else [],
                    affected_products=affected,
                    raw_payload=adv,
                )
            )

        return CollectorResult(
            source_name=self.source_name,
            status="HEALTHY",
            cves=collected,
            new_etag=resp.headers.get("ETag"),
            new_last_modified=resp.headers.get("Last-Modified"),
        )

