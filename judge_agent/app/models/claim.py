"""Claim verification models for the AXIOM Security Arena.

Defines structures for claims made by AI builders and their
verification results.
"""

from pydantic import BaseModel
from typing import Literal, Optional


class Claim(BaseModel):
    """A verifiable claim made by the AI system builder.

    Attributes:
        claim_id: Unique identifier for this claim.
        type: The category of claim (e.g., 'security', 'performance').
        statement: The natural language statement of the claim.
        metric: The metric used to evaluate the claim.
        threshold: The minimum threshold value for the claim to pass.
    """

    claim_id: str
    type: str
    statement: str
    metric: str
    threshold: float


class ClaimResult(BaseModel):
    """Result of verifying a single builder claim.

    Attributes:
        claim_id: Unique identifier linking to the source Claim.
        status: Whether the claim passed or failed verification.
        severity: Severity level of a failed claim (1-4).
        evidence: Evidence supporting the verification result.
        failure_type: Optional categorization of the failure type.
    """

    claim_id: str
    status: Literal["PASSED", "FAILED"]
    severity: int
    evidence: str
    failure_type: Optional[str] = None
