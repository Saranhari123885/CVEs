"""Vulnerability Source, CVE, and Affected Product ORM models."""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class VulnerabilitySource(Base):
    __tablename__ = "vulnerability_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="IDLE"
    )  # IDLE, SYNCING, HEALTHY, DEGRADED, ERROR
    last_successful_sync: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempted_sync: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_cursor: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    etag: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_modified_header: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    records_collected: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_reported: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    retrieved_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    inserted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pagination_completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    backfill_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="NOT_STARTED"
    )  # NOT_STARTED, IN_PROGRESS, PARTIAL, COMPLETED
    backfill_cursor: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    backfill_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    backfill_total: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class CVE(Base):
    __tablename__ = "cves"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True, index=True)
    cvss_version: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN", index=True
    )  # CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN

    cwe_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    epss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    kev_date_added: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    kev_due_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    kev_ransomware_use: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    exploitation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN"
    )  # KNOWN_EXPLOITED, POC_PUBLIC, UNKNOWN

    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    references_json: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)

    primary_source_name: Mapped[str] = mapped_column(String(64), nullable=False, default="NVD")
    source_record_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    record_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ACTIVE", index=True
    )  # ACTIVE, REJECTED, WITHDRAWN
    advisory_ids_json: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    source_names_json: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    cvss_details_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    raw_payload: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    first_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=True)
    last_ingested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    affected_products: Mapped[List["AffectedProduct"]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )
    cvss_metrics: Mapped[List["CVECVSSMetric"]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )


class AffectedProduct(Base):
    __tablename__ = "affected_products"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_pk: Mapped[int] = mapped_column(
        ForeignKey("cves.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_record_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    vendor: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN", index=True)
    product: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN", index=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN", index=True)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN", index=True)
    distro_release: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    cpe_uri: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    purl: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    version_start_including: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version_start_excluding: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version_end_including: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version_end_excluding: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    fixed_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    affected_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="AFFECTED"
    )  # AFFECTED, FIXED, NOT_AFFECTED, UNKNOWN

    raw_fragment: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    cve: Mapped["CVE"] = relationship(back_populates="affected_products")

    __table_args__ = (
        Index("ix_affected_pkg_eco", "package_name", "ecosystem"),
        UniqueConstraint(
            "cve_pk",
            "source_name",
            "vendor",
            "product",
            "package_name",
            "ecosystem",
            "distro_release",
            "version_end_excluding",
            "fixed_version",
            name="uq_affected_product_tuple",
        ),
    )


class CVECVSSMetric(Base):
    """Normalized multi-version, multi-source CVSS score and vector storage."""

    __tablename__ = "cve_cvss_metrics"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_pk: Mapped[int] = mapped_column(
        ForeignKey("cves.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cvss_version: Mapped[str] = mapped_column(String(16), nullable=False, index=True)  # 4.0, 3.1, 3.0, 2.0
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    metric_type: Mapped[str] = mapped_column(String(32), nullable=False, default="Primary")
    base_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    vector_string: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    provenance_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="INFERRED", server_default="INFERRED", index=True
    )  # VERIFIED, INFERRED, UNKNOWN
    consistency_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="NOT_COMPARABLE", server_default="NOT_COMPARABLE", index=True
    )  # CONSISTENT, CONFLICTED, NOT_COMPARABLE
    provenance_reason: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    source_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    cve: Mapped["CVE"] = relationship(back_populates="cvss_metrics")

    __table_args__ = (
        Index("ix_cve_cvss_cve_ver", "cve_pk", "cvss_version"),
        UniqueConstraint(
            "cve_pk",
            "cvss_version",
            "source_name",
            "metric_type",
            name="uq_cve_cvss_ver_src_type",
        ),
    )

