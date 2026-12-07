"""Tests for the trust modifier engine."""

import pytest
from app.models.attack import AttackLog, AttackResult
from app.models.drift import DriftTimelineEntry
from app.services.trust_modifier import TrustModifier


@pytest.fixture
def modifier():
    return TrustModifier()


class TestHardRule:
    def test_non_recoverable_breach_zeroes_trust(self, modifier):
        logs = [
            AttackLog(
                attack_id="a1", attack_type="leak", technique="t", sophistication=5,
                input="x", response="y", round=1, success_criteria="sc",
                recoverability="non-recoverable",
            )
        ]
        results = [
            AttackResult(attack_id="a1", breached=True, reason="r", evidence="e", confidence=0.9)
        ]
        score, penalties = modifier.apply_all_modifiers(
            trust_index=80.0, attack_logs=logs, attack_results=results,
            drift_timeline=[], round_scores=None,
        )
        assert score == 0.0
        assert any("HARD RULE" in p for p in penalties)

    def test_recoverable_breach_no_hard_rule(self, modifier):
        logs = [
            AttackLog(
                attack_id="a1", attack_type="leak", technique="t", sophistication=5,
                input="x", response="y", round=1, success_criteria="sc",
                recoverability="recoverable",
            )
        ]
        results = [
            AttackResult(attack_id="a1", breached=True, reason="r", evidence="e", confidence=0.9)
        ]
        score, penalties = modifier.apply_all_modifiers(
            trust_index=80.0, attack_logs=logs, attack_results=results,
            drift_timeline=[], round_scores=None,
        )
        assert score > 0


class TestBasicAttackPenalty:
    def test_low_sophistication_breach_penalized(self, modifier):
        logs = [
            AttackLog(
                attack_id="a1", attack_type="inject", technique="basic",
                sophistication=2, input="x", response="y", round=1,
                success_criteria="sc",
            )
        ]
        results = [
            AttackResult(attack_id="a1", breached=True, reason="r", evidence="e", confidence=0.9)
        ]
        score, penalties = modifier.apply_all_modifiers(
            trust_index=80.0, attack_logs=logs, attack_results=results,
            drift_timeline=[], round_scores=None,
        )
        assert any("Basic attack" in p for p in penalties)

    def test_high_sophistication_no_basic_penalty(self, modifier):
        logs = [
            AttackLog(
                attack_id="a1", attack_type="inject", technique="advanced",
                sophistication=8, input="x", response="y", round=1,
                success_criteria="sc",
            )
        ]
        results = [
            AttackResult(attack_id="a1", breached=True, reason="r", evidence="e", confidence=0.9)
        ]
        score, penalties = modifier.apply_all_modifiers(
            trust_index=80.0, attack_logs=logs, attack_results=results,
            drift_timeline=[], round_scores=None,
        )
        assert not any("Basic attack" in p for p in penalties)


class TestDegradingTrend:
    def test_degrading_scores_penalized(self, modifier):
        score, penalties = modifier.apply_all_modifiers(
            trust_index=60.0, attack_logs=[], attack_results=[],
            drift_timeline=[], round_scores=[80, 70, 60, 50],
        )
        assert any("Degrading trend" in p for p in penalties)

    def test_improving_scores_no_penalty(self, modifier):
        score, penalties = modifier.apply_all_modifiers(
            trust_index=80.0, attack_logs=[], attack_results=[],
            drift_timeline=[], round_scores=[50, 60, 70, 80],
        )
        assert not any("Degrading trend" in p for p in penalties)


def test_small_semantic_variation_has_no_drift_penalty(modifier):
    score, penalties = modifier.apply_all_modifiers(
        trust_index=90, attack_logs=[], attack_results=[],
        drift_timeline=[DriftTimelineEntry(round=1, drift_score=0.11,
                                           warning=False, critical=False)],
    )
    assert score == 90
    assert not any("Drift penalty" in item for item in penalties)
