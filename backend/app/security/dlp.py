"""Deterministic pattern-based PII redaction for common US formats."""

import re
from dataclasses import dataclass


_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "us_ssn",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    (
        "email",
        re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
        "[REDACTED:EMAIL]",
    ),
    (
        "us_phone",
        re.compile(r"(?<!\d)(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .-]?[2-9]\d{2}[ .-]?\d{4}(?!\d)"),
        "[REDACTED:PHONE]",
    ),
)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    text: str
    findings: tuple[str, ...]


def redact_common_pii(text: str) -> RedactionResult:
    """Redact only listed patterns; this is not a complete PII detector."""
    findings: list[str] = []
    redacted = text
    for name, pattern, replacement in _PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        if count:
            findings.append(name)
    return RedactionResult(text=redacted, findings=tuple(findings))
