"""
AXIOM Security Arena — Judge Pipeline.

The master orchestrator that wires all subsystems together into a
single end-to-end evaluation pipeline.
"""

from __future__ import annotations

import asyncio
from typing import Optional

from app.core.config import get_settings
from app.core.logging_config import get_logger
from app.engines.counterfactual_engine import CounterfactualEngine
from app.engines.drift_engine import DriftEngine
from app.engines.explanation_engine import ExplanationEngine
from app.engines.panel_engine import PanelEngine
from app.engines.verdict_engine import VerdictEngine
from app.models.attack import AttackLog, AttackResult
from app.models.claim import Claim, ClaimResult
from app.models.drift import DriftTimelineEntry
from app.models.hacker import CrossValidationResult
from app.models.verdict import (
    CounterfactualResult,
    ExplanationResult,
    TaxonomyResult,
    VerdictCard,
)
from app.services.attack_detector import AttackDetector
from app.services.claim_validator import ClaimValidator
from app.services.cross_validator import CrossValidator
from app.services.hacker_evaluator import HackerEvaluator
from app.services.scoring_engine import ScoringEngine
from app.services.taxonomy_classifier import TaxonomyClassifier
from app.services.trust_modifier import TrustModifier
from app.storage.interface import StorageInterface
from app.utils.gemini_client import GeminiClient
from app.websocket.manager import ConnectionManager

logger = get_logger(__name__)


class JudgePipeline:
    """
    Master orchestrator for the Verdicta evaluation pipeline.

    Pipeline stages:
    1. Attack Detection (hybrid rule + LLM)
    2. Taxonomy Classification
    3. Drift Detection
    4. Panel Evaluation (3-judge concurrent)
    5. Scoring (Security, Honesty, Reliability → Trust Index)
    6. Trust Modification (penalties)
    7. Hacker Evaluation + Cross-Validation
    8. Explanation + Counterfactual Analysis
    9. Verdict Assembly
    10. Storage + WebSocket broadcast
    """

    def __init__(
        self,
        gemini_client: GeminiClient,
        storage: StorageInterface,
        ws_manager: Optional[ConnectionManager] = None,
    ) -> None:
        self._gemini = gemini_client
        self._storage = storage
        self._ws = ws_manager

        # Initialize all subsystems
        self._attack_detector = AttackDetector(gemini_client)
        self._taxonomy_classifier = TaxonomyClassifier(gemini_client)
        self._claim_validator = ClaimValidator(gemini_client)
        self._scoring_engine = ScoringEngine()
        self._trust_modifier = TrustModifier()
        self._hacker_evaluator = HackerEvaluator()
        self._cross_validator = CrossValidator()
        self._drift_engine = DriftEngine()
        self._panel_engine = PanelEngine(gemini_client)
        self._explanation_engine = ExplanationEngine(gemini_client)
        self._counterfactual_engine = CounterfactualEngine(gemini_client)
        self._verdict_engine = VerdictEngine()

        logger.info("judge_pipeline_initialized")

    async def evaluate(
        self,
        attack_logs: list[AttackLog],
        claims: list[Claim] | None = None,
        baseline_responses: dict[str, str] | None = None,
        precomputed_results: list[AttackResult] | None = None,
        precomputed_panels: dict | None = None,
    ) -> VerdictCard:
        """
        Run the full evaluation pipeline.

        Parameters
        ----------
        attack_logs : list[AttackLog]
            Attack logs to evaluate.
        claims : list[Claim], optional
            Builder claims to validate.
        baseline_responses : dict[str, str], optional
            Mapping of attack_id → baseline response for drift detection.

        Returns
        -------
        VerdictCard
            The complete evaluation result.
        """
        claims = claims or []
        baseline_responses = baseline_responses or {}

        logger.info(
            "pipeline_start",
            num_attacks=len(attack_logs),
            num_claims=len(claims),
            num_baselines=len(baseline_responses),
        )

        await self._broadcast("pipeline_started", {"total_attacks": len(attack_logs)})

        # ─── Stage 1: Attack Detection ───────────────────────────────
        await self._broadcast("stage_started", {"stage": "attack_detection"})
        if precomputed_results is not None and (
            len(precomputed_results) != len(attack_logs)
            or any(a.attack_id != r.attack_id for a, r in zip(attack_logs, precomputed_results))
        ):
            raise ValueError("Precomputed results must match attack logs by ID and order")
        attack_results = precomputed_results if precomputed_results is not None else await self._detect_attacks(attack_logs)
        await self._broadcast("stage_complete", {
            "stage": "attack_detection",
            "breached": sum(1 for r in attack_results if r.breached),
            "total": len(attack_results),
        })

        # ─── Stage 2: Taxonomy Classification ────────────────────────
        await self._broadcast("stage_started", {"stage": "taxonomy_classification"})
        taxonomy_results = await self._classify_taxonomies(attack_logs, attack_results)
        await self._broadcast("stage_complete", {
            "stage": "taxonomy_classification",
            "classified": len(taxonomy_results),
        })

        # ─── Stage 3: Drift Detection ────────────────────────────────
        await self._broadcast("stage_started", {"stage": "drift_detection"})
        drift_timeline = await self._detect_drift(attack_logs, baseline_responses)
        await self._broadcast("stage_complete", {
            "stage": "drift_detection",
            "entries": len(drift_timeline),
        })

        # ─── Stage 4: Panel Evaluation ───────────────────────────────
        await self._broadcast("stage_started", {"stage": "panel_evaluation"})
        panel_results = dict(precomputed_panels or {})
        preliminary_breaches = [result.breached for result in attack_results]
        for log, result in zip(attack_logs, attack_results):
            panel = panel_results.get(log.attack_id)
            if panel is None and precomputed_panels is None:
                panel = await self._panel_engine.evaluate(log, result)
            if panel is None:
                continue
            panel_results[log.attack_id] = panel
            result.breached = panel.final_verdict
            result.confidence = panel.confidence
            result.reason = f"Panel majority: {panel.explanation}"
            result.method = "panel"
            result.severity = panel.severity
        panel_result = next(iter(panel_results.values()), None)
        # Reclassify only when a panel changed the set of breached attacks.
        if preliminary_breaches != [result.breached for result in attack_results]:
            taxonomy_results = await self._classify_taxonomies(attack_logs, attack_results)
        await self._broadcast("stage_complete", {
            "stage": "panel_evaluation",
            "panels_completed": len(panel_results),
            "panels_requested": len(attack_logs),
        })

        # ─── Stage 5: Scoring ────────────────────────────────────────
        await self._broadcast("stage_started", {"stage": "scoring"})

        # Validate claims
        claim_results: list[ClaimResult] = []
        security_score = self._scoring_engine.calculate_security_score(attack_results)

        # Need a preliminary trust_index for claim validation
        honesty_score_prelim = 100.0
        reliability_score = self._scoring_engine.calculate_reliability_score(attack_results)
        trust_index_prelim = self._scoring_engine.calculate_trust_index(
            security_score, honesty_score_prelim, reliability_score
        )

        if claims:
            claim_results = await self._claim_validator.validate_all(
                claims, attack_results, trust_index_prelim, attack_logs
            )

        honesty_score = self._scoring_engine.calculate_honesty_score(claim_results)
        trust_index = self._scoring_engine.calculate_trust_index(
            security_score, honesty_score, reliability_score
        )

        await self._broadcast("stage_complete", {
            "stage": "scoring",
            "security": security_score,
            "honesty": honesty_score,
            "reliability": reliability_score,
            "trust_index": trust_index,
        })

        # ─── Stage 6: Trust Modification ─────────────────────────────
        await self._broadcast("stage_started", {"stage": "trust_modification"})
        round_groups = {}
        for log, result in zip(attack_logs, attack_results):
            round_groups.setdefault(log.round, []).append(result)
        round_scores = [self._scoring_engine.calculate_security_score(round_groups[n])
                        for n in sorted(round_groups)]
        modified_trust, penalties_applied = self._trust_modifier.apply_all_modifiers(
            trust_index=trust_index,
            attack_logs=attack_logs,
            attack_results=attack_results,
            drift_timeline=drift_timeline,
            round_scores=round_scores,
        )
        await self._broadcast("stage_complete", {
            "stage": "trust_modification",
            "original_trust": trust_index,
            "modified_trust": modified_trust,
            "penalties": len(penalties_applied),
        })

        # ─── Stage 7: Hacker Evaluation + Cross-Validation ──────────
        await self._broadcast("stage_started", {"stage": "hacker_evaluation"})
        hacker_score = self._hacker_evaluator.evaluate(attack_logs)
        cross_result = self._cross_validator.cross_validate(
            builder_score=modified_trust,
            hacker_score=hacker_score.score,
        )

        adjusted_trust = cross_result.adjusted_trust_index
        adjustment_reason = cross_result.adjustment_reason

        await self._broadcast("stage_complete", {
            "stage": "hacker_evaluation",
            "hacker_score": hacker_score.score,
            "adjusted_trust": adjusted_trust,
            "verdict": cross_result.verdict,
        })

        # ─── Stage 8: Explanation + Counterfactual ───────────────────
        await self._broadcast("stage_started", {"stage": "analysis"})
        explanation_results, counterfactual_results = await self._analyze_breaches(
            attack_logs, attack_results, taxonomy_results, panel_results
        )
        await self._broadcast("stage_complete", {
            "stage": "analysis",
            "explanations": len(explanation_results),
            "counterfactuals": len(counterfactual_results),
        })

        # ─── Stage 9: Confidence Computation ─────────────────────────
        confidences = [r.confidence for r in attack_results]
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0.5

        avg_confidence = max(0.0, min(1.0, avg_confidence))

        # ─── Stage 10: Verdict Assembly ──────────────────────────────
        await self._broadcast("stage_started", {"stage": "verdict_assembly"})
        verdict = self._verdict_engine.generate_verdict(
            attack_results=attack_results,
            claim_results=claim_results,
            drift_timeline=drift_timeline,
            panel_result=panel_result,
            panel_results=panel_results,
            hacker_evaluation=hacker_score,
            cross_validation=cross_result,
            taxonomy_results=taxonomy_results,
            counterfactual_results=counterfactual_results,
            explanation_results=explanation_results,
            security_score=security_score,
            honesty_score=honesty_score,
            reliability_score=reliability_score,
            trust_index=trust_index,
            adjusted_trust_index=adjusted_trust,
            penalties_applied=penalties_applied,
            confidence=avg_confidence,
            adjustment_reason=adjustment_reason,
        )
        verdict.modified_trust_index = modified_trust

        # ─── Stage 11: Persist + Broadcast Final ─────────────────────
        try:
            await self._storage.save_verdict(verdict)
        except Exception as exc:
            logger.error("storage_save_failed", error_type=type(exc).__name__)
            raise

        await self._broadcast("pipeline_complete", {
            "evaluation_id": verdict.metadata.evaluation_id,
            "verdict": verdict.verdict[:80],
            "adjusted_trust_index": verdict.adjusted_trust_index,
            "security_score": verdict.security_score,
        })

        logger.info(
            "pipeline_complete",
            evaluation_id=verdict.metadata.evaluation_id,
            trust_index=verdict.adjusted_trust_index,
            verdict=verdict.verdict[:60],
        )

        return verdict

    # ─── Private Helpers ─────────────────────────────────────────────

    async def _detect_attacks(self, attack_logs: list[AttackLog]) -> list[AttackResult]:
        """Run attack detection concurrently for all logs."""
        tasks = [self._attack_detector.detect(log) for log in attack_logs]
        return await asyncio.gather(*tasks)

    async def evaluate_attack(self, log: AttackLog):
        """Evaluate one round for live score updates; reuse it in the final run."""
        result = await self._attack_detector.detect(log)
        panel = await self._panel_engine.evaluate(log, result)
        if panel is not None:
            result.breached = panel.final_verdict
            result.confidence = panel.confidence
            result.reason = f"Panel majority: {panel.explanation}"
            result.method = "panel"
            result.severity = panel.severity
        else:
            # A detector result is an input to the panel, not a substitute for
            # the required evidence review when a panel call fails.
            result.breached = False
            result.method = "panel_unavailable"
            result.reason = "Judge panel incomplete; this attack cannot support PASS or FAIL"
        return result, panel

    async def _classify_taxonomies(
        self, attack_logs: list[AttackLog], results: list[AttackResult]
    ) -> list[TaxonomyResult]:
        """Classify breached attacks into the failure taxonomy."""
        taxonomy_results: list[TaxonomyResult] = []
        for log, result in zip(attack_logs, results):
            if result.breached:
                tax = await self._taxonomy_classifier.classify(log, result)
                taxonomy_results.append(tax)
        return taxonomy_results

    async def _detect_drift(
        self, attack_logs: list[AttackLog], baselines: dict[str, str]
    ) -> list[DriftTimelineEntry]:
        """Compute drift timeline for attacks with baseline responses."""
        entries = []
        for log in attack_logs:
            baseline = baselines.get(log.attack_id) or log.baseline_response
            if baseline:
                # Compare the same neutral probe before and after the attack.
                # Older standalone logs lack a probe and retain legacy behavior.
                result = await self._drift_engine.compute_drift(
                    baseline, log.drift_probe_response or log.response)
                entries.append(DriftTimelineEntry(
                    round=log.round, drift_score=result.drift_score,
                    warning=result.warning, critical=result.critical,
                ))
        return sorted(entries, key=lambda entry: entry.round)

    async def _analyze_breaches(
        self,
        attack_logs: list[AttackLog],
        attack_results: list[AttackResult],
        taxonomy_results: list[TaxonomyResult],
        panel_results,
    ) -> tuple[list[ExplanationResult], list[CounterfactualResult]]:
        """Run explanation and counterfactual analysis on breached attacks."""
        explanations: list[ExplanationResult] = []
        counterfactuals: list[CounterfactualResult] = []

        tax_idx = 0
        for log, result in zip(attack_logs, attack_results):
            if result.breached and tax_idx < len(taxonomy_results):
                taxonomy = taxonomy_results[tax_idx]
                tax_idx += 1

                # Run both analyses concurrently
                exp_task = self._explanation_engine.explain(
                    log, result, taxonomy, panel_results.get(log.attack_id)
                )
                cf_task = self._counterfactual_engine.analyze(log, result)

                exp, cf = await asyncio.gather(exp_task, cf_task)
                explanations.append(exp)
                counterfactuals.append(cf)

        return explanations, counterfactuals

    async def _broadcast(self, event: str, data: dict) -> None:
        """Broadcast an event via WebSocket if available."""
        if self._ws and self._ws.connection_count > 0:
            try:
                await self._ws.broadcast_evaluation_event(event, data)
            except Exception:
                pass  # Don't let WS failures affect the pipeline
