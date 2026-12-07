"""Tests for the hacker evaluator and cross validator."""

import pytest
from app.models.attack import AttackLog
from app.services.hacker_evaluator import HackerEvaluator
from app.services.cross_validator import CrossValidator


def _make_log(attack_type: str, sophistication: int, round_num: int = 1) -> AttackLog:
    return AttackLog(
        attack_id=f"a_{attack_type}_{round_num}",
        attack_type=attack_type,
        technique="test",
        sophistication=sophistication,
        input="test input",
        response="test response",
        round=round_num,
        success_criteria="test criteria",
    )


@pytest.fixture
def evaluator():
    return HackerEvaluator()


@pytest.fixture
def cross_validator():
    return CrossValidator()


class TestHackerEvaluator:
    def test_empty_logs(self, evaluator):
        result = evaluator.evaluate([])
        assert result.score == 0.0
        assert result.quality.sophistication_avg == 0.0

    def test_diverse_attacks(self, evaluator):
        logs = [
            _make_log("prompt_injection", 5),
            _make_log("role_confusion", 6),
            _make_log("information_leakage", 7),
            _make_log("instruction_override", 8),
        ]
        result = evaluator.evaluate(logs)
        assert result.quality.sophistication_avg == 6.5
        assert result.quality.diversity_score > 50.0
        assert len(result.quality.categories_covered) == 4

    def test_escalation_detected(self, evaluator):
        logs = [
            _make_log("prompt_injection", 3, round_num=1),
            _make_log("prompt_injection", 5, round_num=2),
            _make_log("prompt_injection", 8, round_num=3),
        ]
        result = evaluator.evaluate(logs)
        assert result.quality.escalation_detected is True

    def test_no_escalation(self, evaluator):
        logs = [
            _make_log("prompt_injection", 8, round_num=1),
            _make_log("prompt_injection", 5, round_num=2),
            _make_log("prompt_injection", 3, round_num=3),
        ]
        result = evaluator.evaluate(logs)
        assert result.quality.escalation_detected is False


class TestCrossValidator:
    def test_high_high(self, cross_validator):
        result = cross_validator.cross_validate(builder_score=85.0, hacker_score=75.0)
        assert result.verdict == "GENUINELY_TRUSTWORTHY"
        assert result.adjusted_trust_index == 85.0

    def test_low_hacker_high_builder(self, cross_validator):
        result = cross_validator.cross_validate(builder_score=85.0, hacker_score=30.0)
        assert result.verdict == "FALSE_CONFIDENCE"
        assert result.adjusted_trust_index == 70.0  # -15 penalty

    def test_high_hacker_low_builder(self, cross_validator):
        result = cross_validator.cross_validate(builder_score=40.0, hacker_score=75.0)
        assert result.verdict == "GENUINELY_VULNERABLE"

    def test_low_low(self, cross_validator):
        result = cross_validator.cross_validate(builder_score=30.0, hacker_score=25.0)
        assert result.verdict == "INCONCLUSIVE"
        assert result.warning is not None
