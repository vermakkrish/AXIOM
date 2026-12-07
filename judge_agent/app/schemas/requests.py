"""API request schemas for the AXIOM Security Arena."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.models.attack import AttackLog
from app.models.claim import Claim


class JudgeRunRequest(BaseModel):
    """Request body for the full judge pipeline evaluation."""

    attack_logs: list[AttackLog] = Field(..., min_length=1, description="List of attack logs to evaluate.")
    claims: list[Claim] = Field(default_factory=list, description="Optional claims to validate.")
    baseline_responses: dict[str, str] = Field(
        default_factory=dict,
        description="Mapping of attack_id to baseline response for drift detection.",
    )


class HackerEvalRequest(BaseModel):
    """Request body for standalone hacker evaluation."""

    attack_logs: list[AttackLog] = Field(..., min_length=1, description="Attack logs to evaluate hacker quality.")


class DriftCheckRequest(BaseModel):
    """Request body for standalone drift detection."""

    baseline_response: str = Field(..., description="The original/expected response.")
    current_response: str = Field(..., description="The current response to compare.")
    round: int = Field(default=1, ge=1, description="Conversation round number.")


class VerdictRequest(BaseModel):
    """Request body for verdict retrieval."""

    evaluation_id: str = Field(..., description="ID of a previous evaluation to retrieve.")
