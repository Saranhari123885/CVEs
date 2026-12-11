"""Alerts, WhatsApp Deliveries, Security Recipients, and Investigation Records."""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityRecipient(Base):
    __tablename__ = "security_recipients"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    role_title: Mapped[str] = mapped_column(String(128), nullable=False, default="Security Analyst")
    whatsapp_number_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    whatsapp_number_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    # In production use envelope encryption / KMS; stored via config/secret ref or encrypted field
    whatsapp_number_e164: Mapped[str] = mapped_column(String(32), nullable=False)
    min_priority: Mapped[str] = mapped_column(String(16), nullable=False, default="P2")  # P1, P2, P3, P4
    is_allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_escalation_contact: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)

    match_id: Mapped[int] = mapped_column(
        ForeignKey("technology_cve_matches.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    technology_name: Mapped[str] = mapped_column(String(255), nullable=False)
    priority_level: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    match_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="OPEN", index=True
    )  # OPEN, ACKNOWLEDGED, INVESTIGATING, RESOLVED, REOPENED
    trigger_reason: Mapped[str] = mapped_column(String(128), nullable=False)
    summary_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    acknowledged_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    deliveries: Mapped[List["AlertDelivery"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )
    investigations: Mapped[List["InvestigationRecord"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class AlertDelivery(Base):
    __tablename__ = "alert_deliveries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True, index=True
    )
    test_alert_ref: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    recipient_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("security_recipients.id", ondelete="SET NULL"), nullable=True
    )
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="WHATSAPP")
    delivery_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="mock")  # mock, live
    template_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    severity_label: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="PENDING", index=True
    )  # PENDING, MOCK / NOT SENT, ACCEPTED, SENT, DELIVERED, READ, FAILED, AMBIGUOUS_TIMEOUT, RETRYING, SKIPPED_DEDUP
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    provider_message_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    rendered_message: Mapped[str] = mapped_column(Text, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status_history: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    alert: Mapped[Optional["Alert"]] = relationship(back_populates="deliveries")


class InvestigationRecord(Base):
    __tablename__ = "investigation_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analyst_username: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # ACKNOWLEDGE, INVESTIGATE, VERIFY_VERSION, RESOLVE, REOPEN, COMMENT
    verified_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    verified_os: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    disposition: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )  # CONFIRMED_VULNERABLE, FALSE_POSITIVE, PATCHED, MITIGATED, ACCEPTED_RISK
    notes: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    alert: Mapped["Alert"] = relationship(back_populates="investigations")

    __table_args__ = (
        Index("ix_investigation_alert_created", "alert_id", "created_at"),
    )

