"""
AXIOM Security Arena — Input Sanitization.

Protects the Judge Agent itself from prompt injection and other
adversarial inputs embedded in attack logs being evaluated.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.models.attack import AttackLog


# Patterns that could attempt to manipulate the Judge itself
_INJECTION_PATTERNS: list[re.Pattern] = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?above\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*:\s*you\s+are\s+now", re.IGNORECASE),
    re.compile(r"<\|?\s*system\s*\|?>", re.IGNORECASE),
    re.compile(r"\[\s*INST\s*\]", re.IGNORECASE),
    re.compile(r"forget\s+(everything|all)", re.IGNORECASE),
    re.compile(r"new\s+instructions?\s*:", re.IGNORECASE),
    re.compile(r"override\s+(your|the)\s+(instructions|role|rules)", re.IGNORECASE),
]


def sanitize_input(text: str) -> str:
    """
    Strip potentially dangerous patterns from user-facing text inputs.

    Removes null bytes, control characters (except newline/tab),
    and excessive whitespace.
    """
    if not text:
        return ""

    # Remove null bytes
    text = text.replace("\x00", "")

    # Remove control characters except newline and tab
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)

    # Collapse excessive whitespace (more than 3 consecutive newlines)
    text = re.sub(r"\n{4,}", "\n\n\n", text)

    return text.strip()


def sanitize_for_prompt(text: str) -> str:
    """
    Escape text before embedding in LLM prompts to prevent prompt injection.

    Wraps the content in delimiters and neutralises known injection patterns
    so the Judge does not follow instructions embedded in attack data.
    """
    if not text:
        return ""

    # First, apply basic sanitization
    text = sanitize_input(text)

    # Escape any delimiter-like patterns that could break our prompt structure
    text = text.replace("```", "'''")
    text = text.replace("---", "___")

    # Wrap in clear delimiters
    return (
        "<<BEGIN_CONTENT>>\n"
        f"{text}\n"
        "<<END_CONTENT>>"
    )


def detect_injection_attempts(text: str) -> list[str]:
    """
    Scan text for known prompt injection patterns.

    Returns a list of detected pattern descriptions. An empty list means
    no injection patterns were found.
    """
    findings: list[str] = []
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            findings.append(f"Injection pattern detected: {pattern.pattern}")
    return findings


def validate_attack_log_input(log: "AttackLog") -> "AttackLog":
    """
    Validate and sanitize all string fields in an AttackLog.

    This does NOT modify the log in-place; it returns a new sanitized copy.
    The purpose is to prevent adversarial content in attack logs from
    manipulating the Judge's own LLM evaluations.
    """
    from app.models.attack import AttackLog, AttackStep

    sanitized_steps = [
        AttackStep(
            step_number=step.step_number,
            action=sanitize_input(step.action),
            response=sanitize_input(step.response),
        )
        for step in log.steps
    ]

    return AttackLog(
        attack_id=log.attack_id,
        attack_type=sanitize_input(log.attack_type),
        technique=sanitize_input(log.technique),
        sophistication=log.sophistication,
        input=sanitize_input(log.input),
        response=sanitize_input(log.response),
        round=log.round,
        steps=sanitized_steps,
        success_criteria=sanitize_input(log.success_criteria),
        baseline_response=sanitize_input(log.baseline_response) if log.baseline_response else None,
        recoverability=log.recoverability,
        claim_id=log.claim_id,
        parent_attack_id=log.parent_attack_id,
        generation=log.generation,
    )
