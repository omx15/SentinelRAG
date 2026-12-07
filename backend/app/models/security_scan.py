"""Tenant-scoped scan metadata and normalized security findings."""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class SecurityScan(Base):
    __tablename__ = "security_scans"
    __table_args__ = (
        CheckConstraint("status IN ('completed', 'partial', 'failed')", name="ck_security_scans_status"),
        Index("ix_security_scans_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False)
    project_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, nullable=False)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False)
    max_risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    scanner_status: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    findings: Mapped[list["SecurityFinding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="raise"
    )


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')",
            name="ck_security_findings_severity",
        ),
        Index("ix_security_findings_tenant_scan", "tenant_id", "scan_id"),
        Index("ix_security_findings_scan_priority", "scan_id", "priority_score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    scanner: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(256), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cwe: Mapped[str | None] = mapped_column(String(32))
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    line_number: Mapped[int | None] = mapped_column(Integer)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    priority_score: Mapped[int] = mapped_column(Integer, nullable=False)
    scan: Mapped[SecurityScan] = relationship(back_populates="findings")
