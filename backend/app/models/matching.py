"""Technology-CVE Match and Explainable Risk Assessment ORM models."""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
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


class TechnologyCVEMatch(Base):
    __tablename__ = "technology_cve_matches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    technology_id: Mapped[int] = mapped_column(
        ForeignKey("technologies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_pk: Mapped[int] = mapped_column(
        ForeignKey("cves.id", ondelete="CASCADE"), nullable=False, index=True
    )
    affected_product_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("affected_products.id", ondelete="SET NULL"), nullable=True, index=True
    )

    match_classification: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # CONFIRMED_AFFECTED, POTENTIAL_MATCH, RELATED_MATCH, NOT_AFFECTED, UNKNOWN
    match_method: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # EXACT_PACKAGE, NORMALIZED_PACKAGE, ALIAS, VENDOR_PRODUCT, PURL, CPE, DISTRO_SOURCE, VERSION_EVAL
    match_confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    version_verification_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="MISSING_INSTALLED_VERSION"
    )
    evidence_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    risk_assessment: Mapped[Optional["RiskAssessment"]] = relationship(
        back_populates="match", uselist=False, cascade="all, delete-orphan"
    )

    __table_args__ = (
        UniqueConstraint("technology_id", "cve_pk", name="uq_tech_cve_match"),
        Index("ix_match_class_conf", "match_classification", "match_confidence_score"),
        Index("ix_match_class_created", "match_classification", "created_at"),
        Index("ix_match_tech_class", "technology_id", "match_classification"),
    )


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    match_id: Mapped[int] = mapped_column(
        ForeignKey("technology_cve_matches.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    priority_level: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # P1, P2, P3, P4, Informational
    priority_label: Mapped[str] = mapped_column(String(32), nullable=False)  # Critical, High, Medium, Low, Informational
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    factors_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    match: Mapped["TechnologyCVEMatch"] = relationship(back_populates="risk_assessment")

    __table_args__ = (
        Index("ix_risk_score_match", "risk_score", "match_id"),
    )

