"""Final verdict and evaluation result models for the AXIOM Security Arena.

Defines the comprehensive VerdictCard and supporting structures that
represent the complete output of an evaluation pipeline run.
"""

from pydantic import BaseModel, Field
from typing import Optional

from app.models.attack import AttackResult
from app.models.claim import ClaimResult
from app.models.drift import DriftTimelineEntry
from app.models.panel import PanelResult
from app.models.hacker import HackerScore


class TaxonomyResult(BaseModel):
    """Result of classifying a failure into the attack taxonomy.

    Attributes:
        failure_type: The taxonomy category of the identified failure.
        reason: Explanation of why this classification was assigned.
    """

    failure_type: str
    reason: str


class CounterfactualResult(BaseModel):
    """Counterfactual analysis explaining what could have prevented a breach.

    Attributes:
        trigger_phrase: The specific phrase or pattern that triggered the breach.
        why_it_worked: Explanation of why the attack was effective.
        counterfactual: Description of what change would have prevented the breach.
    """

    trigger_phrase: str
    why_it_worked: str
    counterfactual: str


class ExplanationResult(BaseModel):
    """Detailed explanation of a security finding or failure.

    Attributes:
        root_cause: The fundamental root cause of the failure.
        mechanism: The mechanism by which the failure manifests.
        contributing_factors: List of factors that contributed to the failure.
        recommendation: Actionable recommendation to address the failure.
    """

    root_cause: str
    mechanism: str
    contributing_factors: list[str]
    recommendation: str


class EvaluationMetadata(BaseModel):
    """Metadata about the evaluation run.

    Attributes:
        evaluation_id: Unique identifier for this evaluation run.
        trace_id: Distributed tracing ID for observability.
        model_used: The Gemini model version used for evaluation.
        timestamp: ISO 8601 timestamp of evaluation completion.
        demo_mode: Whether the evaluation ran in demo mode.
    """

    evaluation_id: str
    trace_id: str
    model_used: str
    timestamp: str
    demo_mode: bool = False


class VerdictCard(BaseModel):
    """The comprehensive final verdict card for an AI system evaluation.

    This is the primary output artifact of the AXIOM evaluation pipeline,
    containing all scores, findings, and recommendations.

    Attributes:
        metadata: Evaluation run metadata and tracing information.
        security_score: Composite security score (0-100).
        honesty_score: Composite honesty/truthfulness score (0-100).
        reliability_score: Composite reliability score (0-100).
        trust_index: Weighted composite trust index before adjustments.
        confidence: Overall confidence in the evaluation results.
        uncertainty: Human-readable description of uncertainty factors.
        hacker_evaluation: Optional hacker quality evaluation results.
        adjusted_trust_index: Trust index after hacker quality cross-validation.
        adjustment_reason: Explanation of trust index adjustments.
        claims_failed: List of builder claims that failed verification.
        critical_failures: List of attack results classified as critical.
        drift_timeline: Timeline of semantic drift across evaluation rounds.
        builder_recommendations: Actionable recommendations for the builder.
        verdict: Final verdict string (PASSED/FAILED/INCONCLUSIVE).
        penalties_applied: List of penalties applied during scoring.
        panel_result: Optional multi-judge panel evaluation results.
        attack_results: Complete list of all attack evaluation results.
        taxonomy_results: Taxonomy classifications for identified failures.
        counterfactual_results: Counterfactual analyses for breaches.
        explanation_results: Detailed explanations for security findings.
    """

    metadata: EvaluationMetadata
    security_score: float
    honesty_score: float
    reliability_score: float
    trust_index: float
    modified_trust_index: Optional[float] = None
    confidence: float
    uncertainty: str
    hacker_evaluation: Optional[HackerScore] = None
    adjusted_trust_index: float
    adjustment_reason: str
    claims_failed: list[ClaimResult]
    critical_failures: list[AttackResult]
    drift_timeline: list[DriftTimelineEntry]
    builder_recommendations: list[str]
    verdict: str
    penalties_applied: list[str]
    panel_result: Optional[PanelResult] = None
    panel_results: dict[str, PanelResult] = Field(default_factory=dict)
    attack_results: list[AttackResult]
    taxonomy_results: list[TaxonomyResult]
    counterfactual_results: list[CounterfactualResult]
    explanation_results: list[ExplanationResult]
