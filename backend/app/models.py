"""SQLAlchemy models for Anubis.

All timestamps are stored as naive UTC. API responses format them explicitly
with a ``Z`` suffix so browsers do not misinterpret them as local time.
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

ROLE_ADMIN = "admin"
ROLE_USER = "user"

STATUS_OPEN = "open"
STATUS_ACCEPTED = "accepted"
STATUS_RESOLVED = "resolved"

DEPARTMENTS = ("IT", "PowerBI", "HR", "SalesUseDevices", "EntraDevices", "ComplianceDevices")
ENVIRONMENTS = ("Production", "Staging", "Development")
VPR_BANDS = ("Low", "Medium", "High", "Critical", "Unknown")
PATCH_STATUSES = ("available", "not_yet_available", "unknown")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default=ROLE_USER)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    tags: Mapped[list["Tag"]] = relationship(secondary="user_tags", lazy="selectin")
    sessions: Mapped[list["AppSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class AppSession(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(80), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    user: Mapped[User] = relationship(back_populates="sessions")


class Tag(Base):
    __tablename__ = "tags"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    tag_type: Mapped[str] = mapped_column(String(20), nullable=False)  # dept | env
    name: Mapped[str] = mapped_column(String(80), nullable=False)


user_tags = Table(
    "user_tags",
    Base.metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
)

asset_tags = Table(
    "asset_tags",
    Base.metadata,
    Column("asset_id", ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True),
)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    os_family: Mapped[str] = mapped_column(String(80), nullable=False, default="Windows")
    os_name: Mapped[str] = mapped_column(String(120), nullable=False, default="Windows")
    os_version: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    inventory_source: Mapped[str] = mapped_column(String(80), nullable=False, default="central_inventory")
    classification_source: Mapped[str] = mapped_column(String(80), nullable=False, default="unclassified")
    classified_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    tags: Mapped[list[Tag]] = relationship(secondary=asset_tags, lazy="selectin")
    findings: Mapped[list["Finding"]] = relationship(back_populates="asset")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vuln_key: Mapped[str] = mapped_column(String(180), unique=True, nullable=False, index=True)
    plugin_id: Mapped[Optional[str]] = mapped_column(String(60), nullable=True, index=True)
    cve: Mapped[Optional[str]] = mapped_column(String(40), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(500), nullable=False)
    family: Mapped[str] = mapped_column(String(160), nullable=False, default="General")
    severity: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    synopsis: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    solution: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[Optional[str]] = mapped_column(String(12), nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    vpr_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True, index=True)
    vpr_band: Mapped[str] = mapped_column(String(20), nullable=False, default="Unknown", index=True)

    patch_status: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown", index=True)
    patch_kb: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    patch_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    patch_source: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    patch_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    patch_details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)

    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    kev_date_added: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    kev_ransomware: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    kev_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    threat_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    threat_as_of: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    threat_details: Mapped[Optional[list[dict[str, Any]]]] = mapped_column(JSON, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    findings: Mapped[list["Finding"]] = relationship(back_populates="vulnerability")


class KevEntry(Base):
    __tablename__ = "kev_entries"
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    vendor_project: Mapped[Optional[str]] = mapped_column(String(240), nullable=True)
    product: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    vulnerability_name: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    date_added: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    short_description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    required_action: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    due_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    known_ransomware_use: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)


class ThreatActor(Base):
    __tablename__ = "threat_actors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_key: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(80), nullable=False, default="ransomware")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    confidence: Mapped[str] = mapped_column(String(30), nullable=False, default="medium")
    aliases: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    targeting_evidence: Mapped[list["ThreatTargetingEvidence"]] = relationship(
        back_populates="actor", cascade="all, delete-orphan", lazy="selectin"
    )
    cve_mappings: Mapped[list["ThreatCveMapping"]] = relationship(
        back_populates="actor", cascade="all, delete-orphan", lazy="selectin"
    )


class ThreatTargetingEvidence(Base):
    __tablename__ = "threat_targeting_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("threat_actors.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    source_name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    published_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    retrieved_at: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    excerpt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    actor: Mapped[ThreatActor] = relationship(back_populates="targeting_evidence")


class ThreatCveMapping(Base):
    __tablename__ = "threat_cve_mappings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("threat_actors.id", ondelete="CASCADE"), nullable=False, index=True)
    cve: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    source_name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_url: Mapped[str] = mapped_column(String(1000), nullable=False)
    published_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    retrieved_at: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    confidence: Mapped[str] = mapped_column(String(30), nullable=False, default="medium")

    actor: Mapped[ThreatActor] = relationship(back_populates="cve_mappings")


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    checksum: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(30), nullable=False)  # nessus_api | existing_data
    external_scan_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    external_history_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    filename: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    report_name: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    scan_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    raw_path: Mapped[Optional[str]] = mapped_column(String(800), nullable=True)
    host_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    imported_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    ingestion_run_id: Mapped[Optional[int]] = mapped_column(ForeignKey("ingestion_runs.id", ondelete="SET NULL"), nullable=True)


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mode: Mapped[str] = mapped_column(String(30), nullable=False)  # nessus_api | existing_data
    date_from: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    date_to: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="running", index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    requested_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    total_items: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    imported_scans: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_scans: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_scans: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    new_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    resolved_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    retry_of_run_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    items: Mapped[list["IngestionItem"]] = relationship(back_populates="run", cascade="all, delete-orphan", lazy="selectin")


class IngestionItem(Base):
    __tablename__ = "ingestion_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("ingestion_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    source_ref: Mapped[str] = mapped_column(String(1000), nullable=False)
    display_name: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    checksum: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="discovered", index=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)

    run: Mapped[IngestionRun] = relationship(back_populates="items")


class Finding(Base):
    """A finding episode (one asset + one vulnerability across scans)."""
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    first_seen_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=STATUS_OPEN, index=True)
    resolved_scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    asset: Mapped[Asset] = relationship(back_populates="findings", lazy="selectin")
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="findings", lazy="selectin")
    acceptances: Mapped[list["RiskAcceptance"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan", lazy="selectin", order_by="RiskAcceptance.accepted_at"
    )

    __table_args__ = (
        Index("ix_findings_asset_vuln_status", "asset_id", "vulnerability_id", "status"),
        Index("ix_findings_status_first_seen", "status", "first_seen_at"),
    )


class RiskAcceptance(Base):
    __tablename__ = "risk_acceptances"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    owner: Mapped[str] = mapped_column(String(160), nullable=False)
    accepted_by: Mapped[str] = mapped_column(String(80), nullable=False)
    accepted_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)

    finding: Mapped[Finding] = relationship(back_populates="acceptances")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    actor_username: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    entity_type: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    entity_id: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    details: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
