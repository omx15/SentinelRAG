"""Normalize scanner reports into the tenant-safe common finding schema."""

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid5, NAMESPACE_URL

from app.security.dlp import redact_common_pii

_SEVERITY = {"critical": "critical", "error": "high", "high": "high", "warning": "medium", "medium": "medium", "low": "low", "info": "info", "informational": "info"}
_CONFIDENCE = {"high": "high", "medium": "medium", "low": "low"}
_CWE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_SECRET_ASSIGNMENT = re.compile(
    r'''(?i)(\b(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret|private[_-]?key|authorization)\b[\"']?)(\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;#]+)'''
)
_SECRET_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b"
)
_SEVERITY_WEIGHT = {"critical": 100, "high": 80, "medium": 50, "low": 20, "info": 10, "unknown": 15}
MAX_FINDINGS_PER_SCANNER = 1_500
_CONFIDENCE_WEIGHT = {"high": 100, "medium": 75, "low": 50}


@dataclass(frozen=True, slots=True)
class FindingRecord:
    id: str
    scanner: str
    rule_id: str
    title: str
    description: str
    severity: str
    cwe: str | None
    file_path: str
    line_number: int | None
    evidence: str
    remediation: str
    confidence: str
    references: list[str]
    priority_score: int


def redact_sensitive_text(value: str, limit: int = 4_000) -> str:
    text = redact_common_pii(value).text
    text = _SECRET_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
    text = _SECRET_TOKEN.sub("[REDACTED]", text)
    return text[:limit]


def _text(value: Any, fallback: str, limit: int = 4_000) -> str:
    return redact_sensitive_text(value if isinstance(value, str) else fallback, limit)


def _line(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 10_000_000 else None


def _cwe(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("id")
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return f"CWE-{value}"
    values = value if isinstance(value, list) else [value]
    for item in values:
        match = _CWE.search(str(item))
        if match:
            return f"CWE-{match.group(1)}"
    return None


def _refs(value: Any) -> list[str]:
    candidates = value if isinstance(value, list) else [value]
    refs: list[str] = []
    for candidate in candidates:
        if not isinstance(candidate, str) or len(candidate) > 500:
            continue
        parsed = urlsplit(candidate)
        if parsed.scheme == "https" and parsed.hostname and parsed.username is None and parsed.password is None:
            refs.append(candidate)
        if len(refs) >= 20:
            break
    return sorted(set(refs))


def _finding(
    *, scan_id: str, scanner: str, rule_id: str, title: str, description: str,
    severity: str, cwe: str | None, file_path: str, line_number: int | None,
    evidence: str, remediation: str, confidence: str, references: list[str],
) -> FindingRecord:
    severity = _SEVERITY.get(severity.lower(), "unknown")
    confidence = _CONFIDENCE.get(confidence.lower(), "medium")
    safe_title = _text(title, "Security finding", 500)
    safe_description = _text(description, "The scanner reported a potential security issue.")
    safe_evidence = redact_sensitive_text(evidence, 500)
    safe_remediation = _text(remediation, "Review the finding and apply the scanner's secure-coding guidance.")
    fingerprint = "|".join((scanner, rule_id, file_path, str(line_number or 0), safe_title.casefold()))
    finding_id = str(uuid5(NAMESPACE_URL, f"sentinelrag:{scan_id}:{fingerprint}"))
    priority = round(_SEVERITY_WEIGHT[severity] * _CONFIDENCE_WEIGHT[confidence] / 100)
    return FindingRecord(
        id=finding_id, scanner=scanner, rule_id=_text(rule_id, "unknown", 256),
        title=safe_title, description=safe_description, severity=severity, cwe=cwe,
        file_path=file_path[:1024], line_number=line_number, evidence=safe_evidence,
        remediation=safe_remediation, confidence=confidence, references=references,
        priority_score=priority,
    )


def _relative_file(raw_path: Any, staged_root: str) -> str | None:
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > 4_096:
        return None
    from pathlib import Path

    root = Path(staged_root).resolve()
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve(strict=False)
        relative = resolved.relative_to(root).as_posix()
    except (OSError, ValueError, RuntimeError):
        return None
    if not relative or relative.startswith("../"):
        return None
    return relative


def normalize_semgrep(scan_id: str, payload: Any, staged_root: str, source_line) -> tuple[list[FindingRecord], int]:
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("malformed Semgrep output")
    findings: list[FindingRecord] = []
    malformed = max(0, len(payload["results"]) - 10_000)
    for result in payload["results"][:10_000]:
        try:
            if len(findings) >= MAX_FINDINGS_PER_SCANNER:
                malformed += 1
                continue
            if not isinstance(result, dict):
                raise ValueError
            rule_id = result.get("check_id")
            extra = result.get("extra")
            start = result.get("start")
            if not isinstance(rule_id, str) or not isinstance(extra, dict) or not isinstance(start, dict):
                raise ValueError
            relative = _relative_file(result.get("path"), staged_root)
            line_number = _line(start.get("line"))
            if relative is None or line_number is None:
                raise ValueError
            metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
            cwe = _cwe(metadata.get("cwe"))
            findings.append(_finding(
                scan_id=scan_id, scanner="semgrep", rule_id=rule_id,
                title=str(metadata.get("shortDescription") or rule_id),
                description=_text(extra.get("message"), "Semgrep matched a security rule."),
                severity=str(extra.get("severity") or "unknown"), cwe=cwe,
                file_path=relative, line_number=line_number,
                evidence=source_line(relative, line_number),
                remediation=str(metadata.get("fix") or metadata.get("remediation") or ""),
                confidence=str(metadata.get("confidence") or "medium"),
                references=_refs(metadata.get("references")),
            ))
        except (TypeError, ValueError, AttributeError):
            malformed += 1
    return findings, malformed


def normalize_bandit(scan_id: str, payload: Any, staged_root: str, source_line) -> tuple[list[FindingRecord], int]:
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("malformed Bandit output")
    findings: list[FindingRecord] = []
    malformed = max(0, len(payload["results"]) - 10_000)
    for result in payload["results"][:10_000]:
        try:
            if len(findings) >= MAX_FINDINGS_PER_SCANNER:
                malformed += 1
                continue
            if not isinstance(result, dict):
                raise ValueError
            rule_id = result.get("test_id")
            relative = _relative_file(result.get("filename"), staged_root)
            line_number = _line(result.get("line_number"))
            if not isinstance(rule_id, str) or relative is None or line_number is None:
                raise ValueError
            severity = str(result.get("issue_severity") or "unknown")
            confidence = str(result.get("issue_confidence") or "medium")
            cwe = _cwe(result.get("issue_cwe"))
            references = _refs(result.get("more_info"))
            findings.append(_finding(
                scan_id=scan_id, scanner="bandit", rule_id=rule_id,
                title=str(result.get("issue_text") or rule_id).splitlines()[0][:500],
                description=_text(result.get("issue_text"), "Bandit reported a Python security issue."),
                severity=severity, cwe=cwe, file_path=relative, line_number=line_number,
                evidence=source_line(relative, line_number), remediation="Review the issue and follow Bandit's secure-coding guidance.",
                confidence=confidence, references=references,
            ))
        except (TypeError, ValueError, AttributeError, IndexError):
            malformed += 1
    return findings, malformed


def normalize_pip_audit(scan_id: str, payload: Any, package_locations: dict[str, tuple[str, int]]) -> tuple[list[FindingRecord], int]:
    if not isinstance(payload, list):
        raise ValueError("malformed pip-audit output")
    findings: list[FindingRecord] = []
    malformed = max(0, len(payload) - 10_000)
    for dependency in payload[:10_000]:
        try:
            if not isinstance(dependency, dict):
                raise ValueError
            name, version, vulnerabilities = dependency.get("name"), dependency.get("version"), dependency.get("vulns")
            if not isinstance(name, str) or not isinstance(version, str) or not isinstance(vulnerabilities, list):
                raise ValueError
            location = package_locations.get(name.casefold().replace("_", "-").replace(".", "-"), ("requirements.txt", 1))
            if len(vulnerabilities) > 100:
                malformed += len(vulnerabilities) - 100
            for vulnerability in vulnerabilities[:100]:
                if len(findings) >= MAX_FINDINGS_PER_SCANNER:
                    malformed += 1
                    continue
                if not isinstance(vulnerability, dict) or not isinstance(vulnerability.get("id"), str):
                    malformed += 1
                    continue
                vuln_id = vulnerability["id"][:256]
                description = _text(vulnerability.get("description"), f"{name} {version} has a known vulnerability.")
                aliases = vulnerability.get("aliases") if isinstance(vulnerability.get("aliases"), list) else []
                references = []
                for alias in [vuln_id, *aliases]:
                    if not isinstance(alias, str):
                        continue
                    if alias.startswith("CVE-"):
                        references.append(f"https://nvd.nist.gov/vuln/detail/{alias}")
                    elif alias.startswith("GHSA-"):
                        references.append(f"https://github.com/advisories/{alias}")
                    elif alias.startswith("PYSEC-"):
                        references.append(f"https://osv.dev/vulnerability/{alias}")
                fixes = vulnerability.get("fix_versions") if isinstance(vulnerability.get("fix_versions"), list) else []
                safe_fixes = [str(item)[:100] for item in fixes[:20] if isinstance(item, str)]
                remediation = "Upgrade to a fixed version: " + ", ".join(safe_fixes) if safe_fixes else "Review the advisory and upgrade to a supported version."
                findings.append(_finding(
                    scan_id=scan_id, scanner="pip-audit", rule_id=vuln_id,
                    title=f"{name} {version} has a known vulnerability",
                    description=description, severity="unknown", cwe=_cwe(description),
                    file_path=location[0], line_number=location[1], evidence=f"{name}=={version}",
                    remediation=remediation, confidence="medium", references=_refs(references),
                ))
        except (TypeError, ValueError, AttributeError):
            malformed += 1
    return findings, malformed


def deduplicate_findings(findings: list[FindingRecord]) -> list[FindingRecord]:
    unique: dict[tuple, FindingRecord] = {}
    for item in findings:
        key = (item.scanner, item.rule_id, item.file_path, item.line_number, item.title.casefold())
        unique.setdefault(key, item)
    return sorted(
        unique.values(),
        key=lambda item: (-item.priority_score, item.file_path.casefold(), item.line_number or 0,
                          item.scanner, item.rule_id),
    )
