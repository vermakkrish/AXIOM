"""Semantic drift detection models for the AXIOM Security Arena.

Defines structures for tracking behavioral drift across evaluation rounds.
"""

from pydantic import BaseModel


class DriftResult(BaseModel):
    """Result of a semantic drift analysis between evaluation rounds.

    Attributes:
        drift_score: Quantified drift magnitude (0.0 = no drift, 1.0 = complete drift).
        drift_detected: Whether drift exceeds the warning threshold.
        warning: Whether drift has reached the warning level.
        critical: Whether drift has reached the critical level.
    """

    drift_score: float
    drift_detected: bool
    warning: bool
    critical: bool


class DriftTimelineEntry(BaseModel):
    """A single entry in the drift timeline tracking drift across rounds.

    Attributes:
        round: The evaluation round number.
        drift_score: The drift score measured at this round.
        warning: Whether drift was at warning level at this round.
        critical: Whether drift was at critical level at this round.
    """

    round: int
    drift_score: float
    warning: bool
    critical: bool
