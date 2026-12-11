"""Operating System Identification & Verified Host Registration Service."""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.inventory import Asset, OperatingSystem


SUPPORTED_DISTROS = (
    "Ubuntu",
    "Debian",
    "RHEL",
    "Rocky Linux",
    "AlmaLinux",
    "Fedora",
    "SUSE",
    "Alpine",
    "Windows",
    "UNKNOWN",
)


def register_operating_system(
    db: Session,
    distribution_name: str = "UNKNOWN",
    distribution_version: str = "UNKNOWN",
    release_codename: str = "UNKNOWN",
    architecture: str = "UNKNOWN",
    kernel_version: str = "UNKNOWN",
    package_manager: str = "UNKNOWN",
    verification_status: str = "DECLARED",
    evidence_notes: Optional[str] = None,
    hostname: Optional[str] = None,
    criticality: str = "UNKNOWN",
    exposure: str = "UNKNOWN",
) -> OperatingSystem:
    """Register or update an OS profile, keeping missing fields explicitly as UNKNOWN."""
    dist = distribution_name.strip() or "UNKNOWN"
    ver = distribution_version.strip() or "UNKNOWN"
    codename = release_codename.strip() or "UNKNOWN"
    arch = architecture.strip() or "UNKNOWN"
    kernel = kernel_version.strip() or "UNKNOWN"
    pkg_mgr = package_manager.strip() or "UNKNOWN"

    existing = db.scalar(
        select(OperatingSystem).where(
            OperatingSystem.distribution_name == dist,
            OperatingSystem.distribution_version == ver,
            OperatingSystem.release_codename == codename,
            OperatingSystem.architecture == arch,
            OperatingSystem.kernel_version == kernel,
        )
    )
    if existing:
        existing.package_manager = pkg_mgr
        existing.verification_status = verification_status
        if evidence_notes:
            existing.evidence_notes = evidence_notes
        existing.inventory_collection_date = datetime.now(timezone.utc)
        os_obj = existing
    else:
        os_obj = OperatingSystem(
            distribution_name=dist,
            distribution_version=ver,
            release_codename=codename,
            architecture=arch,
            kernel_version=kernel,
            package_manager=pkg_mgr,
            verification_status=verification_status,
            evidence_notes=evidence_notes,
            inventory_collection_date=datetime.now(timezone.utc),
        )
        db.add(os_obj)
        db.flush()

    if hostname:
        asset = db.scalar(select(Asset).where(Asset.hostname == hostname.strip()))
        if asset is None:
            db.add(
                Asset(
                    hostname=hostname.strip(),
                    criticality=criticality or "UNKNOWN",
                    exposure=exposure or "UNKNOWN",
                    operating_system_id=os_obj.id,
                )
            )
        else:
            asset.operating_system_id = os_obj.id
            if criticality and criticality != "UNKNOWN":
                asset.criticality = criticality
            if exposure and exposure != "UNKNOWN":
                asset.exposure = exposure

    db.flush()
    return os_obj

