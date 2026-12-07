"""Persistence queries for tenant-owned application security scans."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.security_scan import SecurityFinding, SecurityScan


def save_scan(db: Session, scan: SecurityScan, findings: list[SecurityFinding]) -> SecurityScan:
    scan.findings = findings
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def list_tenant_scans(db: Session, tenant_id: str, limit: int, offset: int) -> list[SecurityScan]:
    query = (
        select(SecurityScan)
        .where(SecurityScan.tenant_id == tenant_id)
        .order_by(SecurityScan.created_at.desc(), SecurityScan.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(query).all())


def get_tenant_scan(db: Session, tenant_id: str, scan_id: str) -> SecurityScan | None:
    return db.scalar(
        select(SecurityScan).where(
            SecurityScan.tenant_id == tenant_id,
            SecurityScan.id == scan_id,
        )
    )


def list_scan_findings(
    db: Session, tenant_id: str, scan_id: str, limit: int, offset: int
) -> list[SecurityFinding]:
    query = (
        select(SecurityFinding)
        .where(SecurityFinding.tenant_id == tenant_id, SecurityFinding.scan_id == scan_id)
        .order_by(SecurityFinding.priority_score.desc(), SecurityFinding.file_path, SecurityFinding.line_number)
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(query).all())
