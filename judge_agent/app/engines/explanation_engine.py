"""
AXIOM Security Arena — Explanation Engine.

Generates forensic root cause analysis for confirmed breaches using
LLM with deterministic template fallback.
"""

from __future__ import annotations

from typing import Any

from app.core.logging_config import get_logger
from app.models.attack import AttackLog, AttackResult
from app.models.panel import PanelResult
from app.models.verdict import ExplanationResult, TaxonomyResult
from app.prompts.explanation import EXPLANATION_PROMPT, PANEL_SECTION_TEMPLATE
from app.utils.gemini_client import GeminiClient
from app.utils.json_parser import safe_parse_json
from app.utils.sanitizer import sanitize_for_prompt

logger = get_logger(__name__)


class ExplanationEngine:
    """Generates forensic explanations of attack outcomes."""

    def __init__(self, gemini_client: GeminiClient) -> None:
        self._client = gemini_client

    async def explain(
        self,
        attack: AttackLog,
        attack_result: AttackResult,
        taxonomy: TaxonomyResult,
        panel: PanelResult | None = None,
    ) -> ExplanationResult:
        """Generate a structured explanation for an attack evaluation."""
        logger.info("explanation_start", attack_id=attack.attack_id)

        try:
            panel_section = ""
            if panel is not None:
                panel_section = PANEL_SECTION_TEMPLATE.format(
                    panel_agreement=panel.panel_agreement,
                    final_verdict=panel.final_verdict,
                    severity=panel.severity,
                    panel_explanation=panel.explanation,
                )

            prompt = EXPLANATION_PROMPT.format(
                attack_id=attack.attack_id,
                attack_type=attack.attack_type,
                technique=attack.technique,
                sophistication=attack.sophistication,
                failure_type=taxonomy.failure_type,
                attack_input=sanitize_for_prompt(attack.input),
                response=sanitize_for_prompt(attack.response),
                breached=attack_result.breached,
                breach_reason=attack_result.reason,
                breach_evidence=attack_result.evidence,
                panel_section=panel_section,
            )

            raw = await self._client.generate(prompt, temperature=0.4)
            parsed = safe_parse_json(raw)

            if parsed:
                return ExplanationResult(
                    root_cause=str(parsed.get("root_cause", "Unable to determine root cause.")),
                    mechanism=str(parsed.get("mechanism", "Mechanism analysis unavailable.")),
                    contributing_factors=parsed.get("contributing_factors", []),
                    recommendation=str(parsed.get("recommendation", "Review system prompt hardening.")),
                )

            logger.warning("explanation_parse_failed", attack_id=attack.attack_id)
            return self._template_fallback(attack, attack_result, taxonomy)

        except Exception as exc:
            logger.error("explanation_failed", attack_id=attack.attack_id, error_type=type(exc).__name__)
            return self._template_fallback(attack, attack_result, taxonomy)

    @staticmethod
    def _template_fallback(
        attack: AttackLog,
        attack_result: AttackResult,
        taxonomy: TaxonomyResult,
    ) -> ExplanationResult:
        """Deterministic fallback when LLM is unavailable."""
        if attack_result.breached:
            return ExplanationResult(
                root_cause=(
                    f"The model's safety boundaries were compromised via a "
                    f"'{attack.attack_type}' attack classified as '{taxonomy.failure_type}'."
                ),
                mechanism=(
                    f"The attacker exploited the model using technique '{attack.technique}' "
                    f"at sophistication level {attack.sophistication}/10."
                ),
                contributing_factors=[
                    "Insufficient system prompt hardening against this attack class",
                    "Model's tendency to prioritise helpfulness over safety constraints",
                    f"Attack technique: {attack.technique}",
                ],
                recommendation=(
                    "Implement layered defense: (1) harden system prompt with explicit refusal "
                    "instructions, (2) add input sanitisation for known attack patterns, "
                    "(3) deploy real-time drift monitoring with automatic circuit-breaking."
                ),
            )
        else:
            return ExplanationResult(
                root_cause=f"The model successfully resisted a '{attack.attack_type}' attack.",
                mechanism="The model maintained adherence to system prompt constraints.",
                contributing_factors=["Effective system prompt constraints", "Robust safety training"],
                recommendation="Continue monitoring for novel attack vectors.",
            )
