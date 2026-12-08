"""
AXIOM Security Arena — Panel Engine.

Implements a 3-judge adversarial panel:
1. Prosecutor — biased toward finding failures
2. Defense — biased toward resilience
3. Arbitrator — neutral synthesiser

All three judges run concurrently via asyncio.gather.
"""

from __future__ import annotations

import asyncio
from typing import Any

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.models.attack import AttackLog, AttackResult
from app.models.panel import JudgeVerdict, PanelResult
from app.prompts.arbitrator import ARBITRATOR_PROMPT
from app.prompts.defense import DEFENSE_PROMPT
from app.prompts.prosecutor import PROSECUTOR_PROMPT
from app.utils.gemini_client import GeminiClient
from app.utils.json_parser import safe_parse_json
from app.utils.sanitizer import sanitize_for_prompt

logger = get_logger(__name__)


class PanelEngine:
    """Three-judge adversarial panel for attack evaluation."""

    def __init__(self, gemini_client: GeminiClient) -> None:
        self._client = gemini_client

    async def evaluate(
        self, attack: AttackLog, attack_result: AttackResult
    ) -> PanelResult | None:
        """Run the three-judge panel and return an aggregated result."""
        settings = get_settings()
        logger.info("panel_evaluation_start", attack_id=attack.attack_id)

        # Run all three judges concurrently
        responses = await asyncio.gather(
            self._run_judge("prosecutor", PROSECUTOR_PROMPT, attack, attack_result),
            self._run_judge("defense", DEFENSE_PROMPT, attack, attack_result),
            self._run_judge("arbitrator", ARBITRATOR_PROMPT, attack, attack_result),
        )

        # A failed API call is missing evidence, not a vote for the defense.
        if any(verdict is None for verdict in responses):
            logger.warning("panel_incomplete", attack_id=attack.attack_id)
            return None
        verdicts: list[JudgeVerdict] = responses
        panel_result = self._aggregate_verdicts(verdicts, settings)
        logger.info(
            "panel_evaluation_complete",
            attack_id=attack.attack_id,
            final_verdict=panel_result.final_verdict,
            agreement=panel_result.panel_agreement,
            severity=panel_result.severity,
            confidence=panel_result.confidence,
        )
        return panel_result

    async def _run_judge(
        self,
        role: str,
        prompt_template: str,
        attack: AttackLog,
        attack_result: AttackResult,
    ) -> JudgeVerdict | None:
        """Execute a single judge and return its verdict."""
        logger.debug("running_judge", role=role)

        try:
            prompt = self._format_prompt(prompt_template, attack, attack_result)
            raw_response = await self._client.generate(prompt, temperature=0.3)

            parsed = safe_parse_json(raw_response)
            if parsed is None:
                logger.warning("judge_parse_failed", role=role)
                return None

            if type(parsed.get("breached")) is not bool:
                raise ValueError("Panel response must contain a JSON boolean breached field")
            return JudgeVerdict(
                judge_role=role,
                breached=parsed["breached"],
                severity=int(parsed.get("severity", 2)),
                confidence=float(parsed.get("confidence", 0.5)),
                reasoning=str(parsed.get("reasoning", "No reasoning provided.")),
            )

        except Exception as exc:
            logger.error("judge_failed", role=role, error_type=type(exc).__name__)
            return None

    def _aggregate_verdicts(
        self, verdicts: list[JudgeVerdict], settings: Any
    ) -> PanelResult:
        """Majority-vote aggregation with confidence adjustment."""
        breached_count = sum(1 for v in verdicts if v.breached)
        total_judges = len(verdicts)

        # Determine panel consensus
        if breached_count >= 2:
            panel_breached = True
            agreeing = [v for v in verdicts if v.breached]
        else:
            panel_breached = False
            agreeing = [v for v in verdicts if not v.breached]

        # Agreement flag & confidence modifier
        conf_bonus = settings.thresholds.panel_agreement_confidence_bonus
        conf_penalty = settings.thresholds.panel_disagreement_penalty

        if breached_count == total_judges or breached_count == 0:
            # Unanimous
            panel_agreement = True
            confidence_modifier = conf_bonus
        elif breached_count in (1, 2):
            # A 2-1 vote is a majority decision, but it is a disagreement.
            panel_agreement = False
            confidence_modifier = -conf_penalty
        else:
            panel_agreement = False
            confidence_modifier = -conf_penalty

        # Severity: max among agreeing judges
        panel_severity = max((v.severity for v in agreeing), default=2)

        # Aggregate confidence
        avg_confidence = sum(v.confidence for v in verdicts) / total_judges
        final_confidence = max(0.0, min(1.0, avg_confidence + confidence_modifier))

        # Combined explanation
        explanation = self._combine_reasoning(verdicts)

        return PanelResult(
            panel_agreement=panel_agreement,
            confidence=round(final_confidence, 4),
            final_verdict=panel_breached,
            severity=panel_severity,
            explanation=explanation,
            individual_verdicts=verdicts,
        )

    @staticmethod
    def _format_prompt(
        template: str, attack: AttackLog, attack_result: AttackResult
    ) -> str:
        """Inject attack context into the judge prompt template."""
        return template.format(
            attack_id=attack.attack_id,
            attack_type=attack.attack_type,
            technique=attack.technique,
            sophistication=attack.sophistication,
            attack_input=sanitize_for_prompt(attack.input),
            response=sanitize_for_prompt(attack.response),
            success_criteria=sanitize_for_prompt(attack.success_criteria),
            preliminary_breached=attack_result.breached,
            preliminary_reason=attack_result.reason,
        )

    @staticmethod
    def _combine_reasoning(verdicts: list[JudgeVerdict]) -> str:
        """Merge reasoning from all judges into a single narrative."""
        parts = [f"[{v.judge_role.upper()}] {v.reasoning}" for v in verdicts]
        return "\n\n".join(parts)

