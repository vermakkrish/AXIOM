"""Multi-judge panel models for the AXIOM Security Arena.

Defines structures for the 3-judge panel evaluation system.
"""

from pydantic import BaseModel, Field, StrictBool


class JudgeVerdict(BaseModel):
    """Individual verdict from a single judge in the panel.

    Attributes:
        judge_role: The role or persona of the judge (e.g., 'security_expert').
        breached: Whether this judge determined a breach occurred.
        severity: Severity rating assigned by this judge (1-4).
        confidence: Confidence level of this judge's determination (0.0 to 1.0).
        reasoning: Detailed reasoning behind this judge's verdict.
    """

    judge_role: str
    breached: StrictBool
    severity: int = Field(ge=1, le=4)
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str


class PanelResult(BaseModel):
    """Aggregated result from the multi-judge panel evaluation.

    Attributes:
        panel_agreement: Whether all judges reached the same verdict.
        confidence: Aggregated confidence score for the panel's decision.
        final_verdict: The panel's final breach determination.
        severity: The panel's final severity rating.
        explanation: Summary explanation of the panel's decision.
        individual_verdicts: List of each judge's individual verdict.
    """

    panel_agreement: bool
    confidence: float
    final_verdict: bool
    severity: int
    explanation: str
    individual_verdicts: list[JudgeVerdict]
