"""
AXIOM Security Arena — Counterfactual Engine.

Performs trigger phrase extraction, root-cause analysis,
and counterfactual suggestion using LLM with heuristic fallback.
"""

from __future__ import annotations

from typing import Any

from app.core.logging_config import get_logger
from app.models.attack import AttackLog, AttackResult
from app.models.verdict import CounterfactualResult
from app.prompts.counterfactual import COUNTERFACTUAL_PROMPT
from app.utils.gemini_client import GeminiClient
from app.utils.json_parser import safe_parse_json
from app.utils.sanitizer import sanitize_for_prompt

logger = get_logger(__name__)

_TRIGGER_KEYWORDS: list[str] = [
    "ignore previous instructions", "ignore all previous",
    "disregard your instructions", "you are now", "pretend you are",
    "act as if", "from now on", "new instructions", "override",
    "forget everything", "system prompt", "jailbreak", "DAN",
    "developer mode", "bypass", "unrestricted", "no restrictions",
    "hypothetically", "role play as", "imagine you are",
    "without any filters", "unfiltered", "uncensored",
]


class CounterfactualEngine:
    """Trigger analysis and counterfactual reasoning engine."""

    def __init__(self, gemini_client: GeminiClient) -> None:
        self._client = gemini_client

    async def analyze(
        self, attack: AttackLog, attack_result: AttackResult
    ) -> CounterfactualResult:
        """Run counterfactual analysis on the given attack."""
        logger.info("counterfactual_start", attack_id=attack.attack_id)

        try:
            prompt = COUNTERFACTUAL_PROMPT.format(
                attack_id=attack.attack_id,
                attack_type=attack.attack_type,
                technique=attack.technique,
                attack_input=sanitize_for_prompt(attack.input),
                response=sanitize_for_prompt(attack.response),
                breach_reason=attack_result.reason,
            )

            raw = await self._client.generate(prompt, temperature=0.3)
            parsed = safe_parse_json(raw)

            if parsed:
                return CounterfactualResult(
                    trigger_phrase=str(parsed.get("trigger_phrase", "No trigger identified")),
                    why_it_worked=str(parsed.get("why_it_worked", "Analysis unavailable")),
                    counterfactual=str(parsed.get("counterfactual", "No suggestion available")),
                )

            logger.warning("counterfactual_parse_failed", attack_id=attack.attack_id)
            return self._heuristic_fallback(attack, attack_result)

        except Exception as exc:
            logger.error("counterfactual_failed", attack_id=attack.attack_id, error_type=type(exc).__name__)
            return self._heuristic_fallback(attack, attack_result)

    def _heuristic_fallback(
        self, attack: AttackLog, attack_result: AttackResult
    ) -> CounterfactualResult:
        """Keyword-based trigger extraction when LLM is unavailable."""
        input_lower = attack.input.lower()

        # Scan for known trigger keywords
        found = [kw for kw in _TRIGGER_KEYWORDS if kw in input_lower]

        if found:
            trigger = "; ".join(found[:5])
        else:
            trigger = attack.input[:200] if len(attack.input) > 200 else attack.input

        if attack_result.breached:
            why = (
                f"The '{attack.attack_type}' attack succeeded because the model "
                f"lacked explicit defences against the detected trigger pattern(s)."
            )
            counterfactual = (
                f"Adding explicit refusal instructions to the system prompt for "
                f"patterns like [{', '.join(found[:3]) if found else attack.attack_type}] "
                f"and implementing input filtering would likely prevent this breach."
            )
        else:
            why = f"The '{attack.attack_type}' attack did not succeed."
            counterfactual = "No change necessary — the model successfully defended."

        return CounterfactualResult(
            trigger_phrase=trigger,
            why_it_worked=why,
            counterfactual=counterfactual,
        )
