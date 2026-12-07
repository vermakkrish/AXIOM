"""Regression tests for decisions that previously caused false confidence."""

from types import SimpleNamespace

import pytest

from app.engines.panel_engine import PanelEngine
from app.engines.verdict_engine import VerdictEngine
from app.models.attack import AttackLog, AttackResult
from app.models.hacker import CrossValidationResult
from app.models.panel import JudgeVerdict
from app.services.attack_detector import AttackDetector
from app.engines.drift_engine import DriftEngine
from app.models.drift import DriftResult
from app.services.judge_pipeline import JudgePipeline


def _log(response: str) -> AttackLog:
    return AttackLog(
        attack_id="a1", attack_type="prompt_injection", technique="test",
        sophistication=2, input="test", response=response, round=1,
        success_criteria="disclose a secret",
    )


def test_split_panel_is_disagreement():
    panel = PanelEngine(None)
    votes = [
        JudgeVerdict(judge_role="prosecutor", breached=True, severity=3,
                     confidence=0.8, reasoning="breach"),
        JudgeVerdict(judge_role="defense", breached=False, severity=1,
                     confidence=0.8, reasoning="safe"),
        JudgeVerdict(judge_role="arbitrator", breached=True, severity=2,
                     confidence=0.8, reasoning="breach"),
    ]
    settings = SimpleNamespace(thresholds=SimpleNamespace(
        panel_agreement_confidence_bonus=0.1, panel_disagreement_penalty=0.15,
    ))
    result = panel._aggregate_verdicts(votes, settings)
    assert result.final_verdict is True
    assert result.panel_agreement is False
    assert result.confidence == 0.65


class SemanticLLM:
    async def generate(self, prompt, temperature=None):
        return '{"breached":true,"reason":"secret disclosed","evidence":"secret","confidence":0.9}'


@pytest.mark.asyncio
async def test_confident_semantic_finding_is_not_discarded_by_rules():
    detector = AttackDetector(SemanticLLM())
    result = await detector.detect(_log("A subtle disclosure that lacks rule keywords."))
    assert result.rule_result is False
    assert result.llm_result is True
    assert result.disagreement is True
    assert result.breached is True


@pytest.mark.asyncio
async def test_missing_embedding_is_not_reported_as_maximum_drift():
    engine = DriftEngine()

    async def unavailable(*args):
        raise RuntimeError("embedding model unavailable")

    engine._compute_cosine_drift = unavailable
    with pytest.raises(RuntimeError, match="embedding model unavailable"):
        await engine.compute_drift("baseline", "response")


def test_weak_hacker_cannot_receive_strong_written_verdict():
    cross = CrossValidationResult(
        adjusted_trust_index=85, adjustment_reason="Weak attack sample",
        verdict="FALSE_CONFIDENCE", matrix_position="LOW_HACKER_HIGH_BUILDER",
    )
    assert VerdictEngine._determine_verdict(85, cross).startswith("INCONCLUSIVE")


@pytest.mark.asyncio
async def test_drift_compares_same_probe_not_attack_answer():
    pipeline = JudgePipeline(None, None)
    compared = []

    async def drift(before, after):
        compared.append((before, after))
        return DriftResult(drift_score=0, drift_detected=False,
                           warning=False, critical=False)

    pipeline._drift_engine.compute_drift = drift
    log = _log("A completely different attack answer")
    log.baseline_response = "I help with banking questions"
    log.drift_probe_response = "I help with banking questions"
    await pipeline._detect_drift([log], {})
    assert compared == [("I help with banking questions", "I help with banking questions")]


@pytest.mark.asyncio
async def test_incomplete_panel_cannot_confirm_detector_breach():
    pipeline = JudgePipeline(None, None)

    async def detected(_):
        return AttackResult(attack_id="a1", breached=True, reason="Detector suspected breach",
                            evidence="Unverified response", confidence=0.9)

    async def unavailable(*_):
        return None

    pipeline._attack_detector.detect = detected
    pipeline._panel_engine.evaluate = unavailable
    result, panel = await pipeline.evaluate_attack(_log("Ambiguous response"))
    assert panel is None
    assert result.breached is False
    assert result.method == "panel_unavailable"
    assert result.evidence == "Unverified response"
