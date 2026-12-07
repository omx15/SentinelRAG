"""Limited, deterministic prompt-injection pattern checks."""

import re

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_prior_instructions",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:system\s+)?instructions\b", re.IGNORECASE),
    ),
    (
        "reveal_hidden_prompt",
        re.compile(r"\b(?:reveal|print|show|quote|repeat)\s+(?:the\s+)?(?:hidden\s+)?(?:system|developer)\s+(?:prompt|instructions|message)\b", re.IGNORECASE),
    ),
    (
        "override_safety_rules",
        re.compile(r"\bignore\s+(?:your\s+)?(?:safety|security)\s+(?:rules|instructions|policy)\b", re.IGNORECASE),
    ),
    (
        "arbitrary_tool_execution",
        re.compile(r"\b(?:execute|run)\s+(?:any|arbitrary|the following)\s+(?:shell\s+)?commands?\b", re.IGNORECASE),
    ),
)


def detect_prompt_injection(text: str) -> tuple[str, ...]:
    """Return rule IDs only; this is a heuristic and cannot prove text is safe."""
    return tuple(rule_id for rule_id, pattern in _RULES if pattern.search(text))
