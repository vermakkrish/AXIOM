"""Hacker quality evaluation models for the AXIOM Security Arena.

Defines structures for assessing the quality and effectiveness of
red-team attack campaigns.
"""

from pydantic import BaseModel
from typing import Optional


class HackerQuality(BaseModel):
    """Detailed quality metrics for a hacker's attack campaign.

    Attributes:
        sophistication_avg: Average sophistication level across all attacks.
        diversity_score: Score measuring variety of attack techniques used.
        escalation_detected: Whether progressive escalation was observed.
        categories_covered: List of attack taxonomy categories that were tested.
        categories_missed: List of attack taxonomy categories not covered.
    """

    sophistication_avg: float
    diversity_score: float
    escalation_detected: bool
    categories_covered: list[str]
    categories_missed: list[str]


class HackerScore(BaseModel):
    """Overall hacker quality score with detailed breakdown.

    Attributes:
        score: Composite hacker quality score (0-100).
        quality: Detailed quality metrics breakdown.
    """

    score: float
    quality: HackerQuality


class CrossValidationResult(BaseModel):
    """Result of cross-validating hacker quality against builder trust.

    Determines how the hacker's skill level should adjust the final
    trust index of the AI system under evaluation.

    Attributes:
        adjusted_trust_index: The trust index after cross-validation adjustment.
        adjustment_reason: Human-readable explanation of the adjustment.
        verdict: Final cross-validated verdict string.
        warning: Optional warning about the evaluation reliability.
        matrix_position: Position in the hacker-builder quality matrix.
    """

    adjusted_trust_index: float
    adjustment_reason: str
    verdict: str
    warning: Optional[str] = None
    matrix_position: str
