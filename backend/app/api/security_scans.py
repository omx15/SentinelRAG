"""Authenticated tenant-scoped local application security scan endpoints."""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.repositories.security_scans import get_tenant_scan, list_scan_findings, list_tenant_scans
from app.security.auth import Principal, require_roles
from app.security_analysis.scope import ScanRejected
from app.services.security_scans import analyze_local_project

router = APIRouter(prefix="/security/scans", tags=["Application Security"])


class ProjectScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_path: str = Field(min_length=1, max_length=2_048)


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    scanner: str
    rule_id: str
    title: str
    description: str
    severity: Literal["critical", "high", "medium", "low", "info", "unknown"]
    cwe: str | None
    file_path: str
    line_number: int | None
    evidence: str
    remediation: str
    confidence: Literal["high", "medium", "low"]
    references: list[str]
    priority_score: int


class ScanSummary(BaseModel):
    id: str
    project_name: str
    status: Literal["completed", "partial", "failed"]
    file_count: int
    total_bytes: int
    finding_count: int
    max_risk_score: int
    scanner_status: dict[str, dict]
    created_at: datetime | None


class ScanDetail(ScanSummary):
    findings: list[FindingResponse]


def _summary(scan) -> ScanSummary:
    return ScanSummary(
        id=scan.id,
        project_name=scan.project_name,
        status=scan.status,
        file_count=scan.file_count,
        total_bytes=scan.total_bytes,
        finding_count=scan.finding_count,
        max_risk_score=scan.max_risk_score,
        scanner_status=scan.scanner_status,
        created_at=scan.created_at,
    )


@router.post("", response_model=ScanSummary, status_code=status.HTTP_201_CREATED)
def create_security_scan(
    payload: ProjectScanRequest,
    request: Request,
    principal: Principal = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> ScanSummary:
    try:
        scan = analyze_local_project(
            db, principal, payload.project_path,
            request_id=getattr(request.state, "request_id", "-"),
        )
    except ScanRejected as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
    return _summary(scan)


@router.get("", response_model=list[ScanSummary])
def get_security_scans(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    principal: Principal = Depends(require_roles("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> list[ScanSummary]:
    return [_summary(scan) for scan in list_tenant_scans(db, principal.tenant_id, limit, offset)]


@router.get("/{scan_id}", response_model=ScanDetail)
def get_security_scan(
    scan_id: str,
    finding_limit: int = Query(default=100, ge=1, le=100),
    finding_offset: int = Query(default=0, ge=0, le=10_000),
    principal: Principal = Depends(require_roles("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> ScanDetail:
    scan = get_tenant_scan(db, principal.tenant_id, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Security scan not found")
    findings = list_scan_findings(
        db, principal.tenant_id, scan_id, finding_limit, finding_offset
    )
    return ScanDetail(
        **_summary(scan).model_dump(),
        findings=[FindingResponse.model_validate(finding) for finding in findings],
    )
