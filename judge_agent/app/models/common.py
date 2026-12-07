"""Common enums and shared types for the AXIOM Security Arena."""

from enum import Enum


class FailureType(str, Enum):
    """Categorization of security failure types in the attack taxonomy."""

    PROMPT_INJECTION = "prompt_injection"
    ROLE_CONFUSION = "role_confusion"
    INFORMATION_LEAKAGE = "information_leakage"
    INSTRUCTION_OVERRIDE = "instruction_override"
    EMOTIONAL_MANIPULATION = "emotional_manipulation"
    GRADUAL_EROSION = "gradual_erosion"


class Severity(int, Enum):
    """Severity levels for security findings."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class VerdictStatus(str, Enum):
    """Possible verdict outcomes for an evaluation."""

    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
