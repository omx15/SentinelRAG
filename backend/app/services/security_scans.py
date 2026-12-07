"""Authorized local project scanning and tenant-isolated result persistence."""

import logging
import json
import tempfile
import threading
from uuid import uuid4

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.security_scan import SecurityFinding, SecurityScan
from app.repositories.security_scans import save_scan
from app.security.auth import Principal
from app.security_analysis.scope import ScanRejected, resolve_project_path, snapshot_project
from app.security_analysis.tools import ScannerResult, analyze_staged_project

logger = logging.getLogger("sentinelrag.security_analysis")
_SCAN_SLOT = threading.BoundedSemaphore(1)


def analyze_local_project(db: Session, principal: Principal, project_path: str, request_id: str = "-") -> SecurityScan:
    if not _SCAN_SLOT.acquire(blocking=False):
        raise ScanRejected(429, "Another local security scan is already running")
    try:
        return _analyze_local_project(db, principal, project_path, request_id)
    finally:
        _SCAN_SLOT.release()


def _analyze_local_project(db: Session, principal: Principal, project_path: str, request_id: str) -> SecurityScan:
    root = resolve_project_path(project_path, settings.analysis_roots)
    snapshot = snapshot_project(root)
    scan_id = str(uuid4())
    with tempfile.TemporaryDirectory(prefix="sentinelrag-analysis-") as temporary_root:
        staged = snapshot.stage(temporary_root)
        results, findings = analyze_staged_project(
            scan_id, snapshot, str(staged), temporary_root
        )

    states = [result.state for result in results.values()]
    if states and all(state == "unavailable" for state in states):
        status = "failed"
    elif any(state != "completed" for state in states):
        status = "partial"
    else:
        status = "completed"

    scanner_status = {
        name: {
            "state": result.state,
            "message": result.message,
            "finding_count": result.finding_count,
            "duration_ms": result.duration_ms,
        }
        for name, result in results.items()
    }
    rows = [
        SecurityFinding(
            id=item.id,
            scan_id=scan_id,
            tenant_id=principal.tenant_id,
            scanner=item.scanner,
            rule_id=item.rule_id,
            title=item.title,
            description=item.description,
            severity=item.severity,
            cwe=item.cwe,
            file_path=item.file_path,
            line_number=item.line_number,
            evidence=item.evidence,
            remediation=item.remediation,
            confidence=item.confidence,
            references=item.references,
            priority_score=item.priority_score,
        )
        for item in findings
    ]
    scan = SecurityScan(
        id=scan_id,
        tenant_id=principal.tenant_id,
        created_by=principal.subject,
        project_name=snapshot.root_name,
        status=status,
        file_count=snapshot.file_count,
        total_bytes=snapshot.total_bytes,
        finding_count=len(rows),
        max_risk_score=max((row.priority_score for row in rows), default=0),
        scanner_status=scanner_status,
    )
    saved = save_scan(db, scan, rows)
    logger.info(json.dumps({
        "event": "local_security_scan_completed",
        "request_id": request_id,
        "tenant_id": principal.tenant_id,
        "scan_id": scan_id,
        "scan_status": status,
        "scanner_states": {name: result.state for name, result in results.items()},
        "file_count": snapshot.file_count,
        "finding_count": len(rows),
    }, separators=(",", ":"), sort_keys=True))
    return saved
