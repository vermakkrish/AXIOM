"""API response schemas for the AXIOM Security Arena."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field

from app.models.drift import DriftResult
from app.models.hacker import HackerScore
from app.models.verdict import VerdictCard


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = "healthy"
    version: str = "1.0.0"
    demo_mode: bool = False
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class JudgeRunResponse(BaseModel):
    """Response wrapper for a full judge pipeline run."""

    success: bool = True
    verdict: VerdictCard
    message: str = "Evaluation completed successfully."


class HackerEvalResponse(BaseModel):
    """Response wrapper for hacker evaluation."""

    success: bool = True
    hacker_score: HackerScore
    message: str = "Hacker evaluation completed."


class DriftCheckResponse(BaseModel):
    """Response wrapper for drift detection."""

    success: bool = True
    drift: DriftResult
    round: int = 1


class ErrorResponse(BaseModel):
    """Structured error response."""

    error: str
    detail: str = ""
    trace_id: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
