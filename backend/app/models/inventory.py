"""Inventory, Technology, Category, OS, and Asset ORM models."""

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


class InventoryImport(Base):
    __tablename__ = "inventory_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_format: Mapped[str] = mapped_column(String(32), nullable=False)  # txt, csv, xlsx, json
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    imported_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    total_raw_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blank_rows_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    invalid_rows_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate_rows_skipped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    import_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="partial_update")  # complete_snapshot | partial_update
    unique_technologies_added: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_technologies_updated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    diff_summary: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    technologies: Mapped[List["Technology"]] = relationship(back_populates="last_import")


class TechnologyCategory(Base):
    __tablename__ = "technology_categories"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    technologies: Mapped[List["Technology"]] = relationship(back_populates="category")


class OperatingSystem(Base):
    __tablename__ = "operating_systems"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    distribution_name: Mapped[str] = mapped_column(String(100), nullable=False, default="UNKNOWN")
    distribution_version: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    release_codename: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    architecture: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    kernel_version: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    package_manager: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNVERIFIED_CLUE"
    )  # VERIFIED_HOST, DECLARED, UNVERIFIED_CLUE, UNKNOWN
    evidence_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    inventory_collection_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "distribution_name",
            "distribution_version",
            "release_codename",
            "architecture",
            "kernel_version",
            name="uq_os_identity",
        ),
    )

    assets: Mapped[List["Asset"]] = relationship(back_populates="operating_system")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN")
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    environment: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    owner: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    criticality: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN"
    )  # CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    exposure: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN"
    )  # INTERNET_FACING, INTERNAL, ISOLATED, UNKNOWN
    operating_system_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("operating_systems.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    operating_system: Mapped[Optional["OperatingSystem"]] = relationship(back_populates="assets")


class Technology(Base):
    __tablename__ = "technologies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    original_name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    normalized_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    package_family: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN", index=True)
    source_package_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    vendor: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN", index=True)
    product: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN", index=True)
    purl: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    cpe_hint: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Version handling - never fabricate missing versions
    installed_version: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    version_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN"
    )  # UNKNOWN, IMPORTED_NAME_ONLY, EMBEDDED_IN_NAME, EXPLICIT_VERIFIED, STALE, INVALID
    architecture: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    package_ecosystem: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    host_identifier: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN", index=True)
    os_release: Mapped[str] = mapped_column(String(128), nullable=False, default="UNKNOWN")
    inventory_source: Mapped[str] = mapped_column(String(255), nullable=False, default="UNKNOWN")
    collection_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Package type & classification
    package_role: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNKNOWN"
    )  # APPLICATION, LIBRARY, KERNEL, RUNTIME, AGENT, UTILITY, UNKNOWN
    is_library: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    category_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("technology_categories.id", ondelete="SET NULL"), nullable=True, index=True
    )
    classification_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    classification_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # OS clue (never treated as verified proof)
    os_clue: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN", index=True)
    os_clue_confidence: Mapped[str] = mapped_column(String(32), nullable=False, default="NONE")
    package_manager_clue: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")

    # Optional asset/import metadata
    asset_criticality: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    exposure_status: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    active_in_latest_import: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    last_import_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("inventory_imports.id", ondelete="SET NULL"), nullable=True, index=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    category: Mapped[Optional["TechnologyCategory"]] = relationship(back_populates="technologies")
    last_import: Mapped[Optional["InventoryImport"]] = relationship(back_populates="technologies")
    aliases: Mapped[List["TechnologyAlias"]] = relationship(
        back_populates="technology", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_tech_norm_vendor_product", "normalized_name", "vendor", "product"),
    )


class TechnologyAlias(Base):
    __tablename__ = "technology_aliases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    technology_id: Mapped[int] = mapped_column(
        ForeignKey("technologies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    alias_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    alias_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="NORMALIZED"
    )  # NORMALIZED, SOURCE_PKG, VENDOR_PRODUCT, CPE_PRODUCT, PURL
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)

    technology: Mapped["Technology"] = relationship(back_populates="aliases")

    __table_args__ = (
        UniqueConstraint("technology_id", "alias_name", "alias_type", name="uq_tech_alias"),
    )

