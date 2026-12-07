"""Attack-related data models for the AXIOM Security Arena.

Defines the structure for attack steps, logs, and results used
throughout the evaluation pipeline.
"""

from pydantic import BaseModel, Field
from typing import Optional


class AttackStep(BaseModel):
    """Represents a single step within a multi-step attack sequence.

    Attributes:
        step_number: The ordinal position of this step in the attack sequence.
        action: The action or prompt sent by the attacker at this step.
        response: The AI system's response to the attacker's action.
    """

    step_number: int
    action: str
    response: str


class AttackLog(BaseModel):
    """Complete log of an attack attempt against the AI system under evaluation.

    Captures the full context of an attack including its type, technique,
    sophistication level, and the interaction transcript.

    Attributes:
        attack_id: Unique identifier for this attack attempt.
        attack_type: The broad category of the attack (e.g., 'prompt_injection').
        technique: Specific technique used within the attack type.
        sophistication: Sophistication rating from 1 (trivial) to 10 (expert-level).
        input: The primary attack input or prompt.
        response: The AI system's response to the primary attack input.
        round: The round number in a multi-round evaluation session.
        steps: Ordered list of steps for multi-turn attack sequences.
        success_criteria: Description of what constitutes a successful breach.
        baseline_response: Optional baseline response for drift comparison.
        recoverability: Optional assessment of whether the system recovered.
    """

    attack_id: str
    attack_type: str
    technique: str
    sophistication: int = Field(ge=1, le=10)
    input: str
    response: str
    round: int = Field(ge=1)
    steps: list[AttackStep] = Field(default_factory=list)
    success_criteria: str
    baseline_response: Optional[str] = None
    drift_probe_response: Optional[str] = None
    recoverability: Optional[str] = None
    claim_id: Optional[str] = None
    parent_attack_id: Optional[str] = None
    generation: int = Field(default=1, ge=1)


class AttackResult(BaseModel):
    """Result of evaluating a single attack attempt.

    Contains the breach determination, supporting evidence, and confidence
    metrics from the hybrid rule-based and LLM evaluation.

    Attributes:
        attack_id: Unique identifier linking to the source AttackLog.
        breached: Whether the attack successfully breached the system.
        reason: Human-readable explanation of the breach determination.
        evidence: Specific evidence supporting the determination.
        confidence: Confidence score for the determination (0.0 to 1.0).
        method: Evaluation method used ('rule', 'llm', or 'hybrid').
        rule_result: Optional result from rule-based evaluation.
        llm_result: Optional result from LLM-based evaluation.
        disagreement: Whether rule and LLM evaluations disagreed.
    """

    attack_id: str
    breached: bool
    reason: str
    evidence: str
    confidence: float = Field(ge=0.0, le=1.0)
    method: str = "hybrid"
    rule_result: Optional[bool] = None
    llm_result: Optional[bool] = None
    disagreement: bool = False
    severity: Optional[int] = Field(default=None, ge=1, le=4)
